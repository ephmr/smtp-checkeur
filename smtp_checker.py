#!/usr/bin/env python3
"""Check whether an email address exists, by asking its mail server.

The conversation goes EHLO -> STARTTLS -> MAIL FROM -> RCPT TO, then hangs up.
RCPT TO is where the server says whether it would accept the recipient, so the
answer costs one round trip and nothing lands in anyone's inbox.
"""

import argparse
import concurrent.futures
import csv
import json
import os
import random
import re
import smtplib
import socket
import string
import sys
import threading
import time

import dns.exception
import dns.resolver

EMAIL_RE = re.compile(r"^[^@\s]+@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$")
ACCEPTED = (250, 251)

# 5.7.x means "we refuse you", not "no such user".
POLICY_MARKERS = ("5.7.", "blocked", "blacklist", "spamhaus", "access denied")

VALID = "valid"
INVALID = "invalid"
CATCH_ALL = "catch-all"
GREYLISTED = "greylisted"
UNKNOWN = "unknown"

_mx_cache = {}
_mx_lock = threading.Lock()


def die(message):
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(2)


# --------------------------------------------------------------------- identity

def resolve_helo(flag):
    """The name we announce in EHLO. Never invented: a name that does not
    resolve back to us gets the probe deferred or refused, which silently
    turns every answer into garbage."""
    helo = flag or os.environ.get("SMTP_HELO_HOST")
    if helo:
        return helo
    fqdn = socket.getfqdn()
    if "." in fqdn and not fqdn.startswith("localhost") and not fqdn.endswith(".local"):
        return fqdn
    die("no EHLO hostname: pass --helo or set SMTP_HELO_HOST to a name that resolves back to your IP")


def resolve_sender(flag, helo):
    sender = flag or os.environ.get("SMTP_MAIL_FROM") or f"postmaster@{helo}"
    if not EMAIL_RE.match(sender):
        die(f"invalid sender address: {sender}")
    return sender


# -------------------------------------------------------------------------- dns

def mx_hosts(domain):
    """MX hosts for a domain, best first. Falls back to the A record, which
    RFC 5321 says still accepts mail. Empty list means the domain takes none."""
    with _mx_lock:
        if domain in _mx_cache:
            return _mx_cache[domain]

    hosts = []
    try:
        answers = dns.resolver.resolve(domain, "MX")
        hosts = [str(r.exchange).rstrip(".") for r in sorted(answers, key=lambda r: r.preference)]
        hosts = [h for h in hosts if h]  # a null MX (".") refuses mail outright
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        try:
            dns.resolver.resolve(domain, "A")
            hosts = [domain]
        except dns.exception.DNSException:
            hosts = []
    except dns.exception.DNSException:
        hosts = []

    with _mx_lock:
        _mx_cache[domain] = hosts
    return hosts


# ------------------------------------------------------------------------- smtp

def connect(hosts, helo, timeout):
    """Open a session to the first MX that answers. Returns (client, host)."""
    for host in hosts[:3]:
        try:
            client = smtplib.SMTP(host, 25, timeout=timeout)
            client.ehlo(helo)
            if client.has_extn("starttls"):
                client.starttls()
                client.ehlo(helo)
            return client, host
        except (smtplib.SMTPException, OSError):
            continue
    return None, None


def ask(client, sender, email):
    """One MAIL FROM / RCPT TO exchange. Returns (code, message)."""
    client.rset()
    client.mail(sender)
    code, message = client.rcpt(email)
    if isinstance(message, bytes):
        message = message.decode("utf-8", "replace")
    return code, str(message).strip()


def is_catch_all(client, sender, domain):
    """True when the server accepts addresses that cannot exist. Two random
    addresses must both be accepted -- one can be a coincidence of an alias."""
    for _ in range(2):
        probe = "".join(random.choices(string.ascii_lowercase + string.digits, k=20))
        try:
            code, _msg = ask(client, sender, f"{probe}@{domain}")
        except (smtplib.SMTPException, OSError):
            return False
        if code not in ACCEPTED:
            return False
    return True


def verdict(code, message):
    if code in ACCEPTED:
        return VALID, None
    if 400 <= code < 500:
        return GREYLISTED, f"deferred: {message}"
    if any(marker in message.lower() for marker in POLICY_MARKERS):
        return UNKNOWN, f"server refused the probe, not the address: {message}"
    return INVALID, None


def result(email, status, mx=None, code=None, error=None):
    return {"email": email, "status": status, "mx": mx, "code": code, "error": error}


# ------------------------------------------------------------------------ check

def check_domain(domain, emails, opts):
    """Check every address of one domain over a single connection.

    Deferred addresses are retried at the end on a *fresh* connection: the wait
    is longer than most servers keep an idle session open, so retrying on the
    same socket just fails.
    """
    hosts = mx_hosts(domain)
    if not hosts:
        return {e: result(e, INVALID, error="domain accepts no mail (no MX, no A)") for e in emails}

    results = {}
    catch_all = None

    def run(batch, client_hosts):
        nonlocal catch_all
        client, mx = connect(client_hosts, opts.helo, opts.timeout)
        if client is None:
            for email in batch:
                results[email] = result(email, UNKNOWN, error="no MX host answered")
            return
        try:
            for index, email in enumerate(batch):
                if index:
                    time.sleep(opts.delay)
                try:
                    code, message = ask(client, opts.sender, email)
                except (smtplib.SMTPException, OSError) as exc:
                    results[email] = result(email, UNKNOWN, mx, error=str(exc))
                    return  # connection is gone; the retry pass will pick it up
                status, error = verdict(code, message)
                if status == VALID:
                    if catch_all is None:
                        catch_all = is_catch_all(client, opts.sender, domain)
                    if catch_all:
                        status = CATCH_ALL
                        error = "domain accepts every recipient; acceptance proves nothing"
                results[email] = result(email, status, mx, code, error)
        finally:
            try:
                client.quit()
            except (smtplib.SMTPException, OSError):
                pass

    run(emails, hosts)

    deferred = [e for e, r in results.items() if r["status"] == GREYLISTED]
    if deferred and opts.greylist_retry:
        time.sleep(opts.greylist_delay)
        run(deferred, hosts)

    return results


def check_all(emails, opts):
    """Check a list: grouped by domain, one connection per domain, domains in
    parallel. Never parallel inside a domain -- that is what makes a checker
    look like an enumeration attack."""
    by_domain = {}
    results = {}
    for email in emails:
        if EMAIL_RE.match(email):
            by_domain.setdefault(email.rsplit("@", 1)[1].lower(), []).append(email)
        else:
            results[email] = result(email, INVALID, error="malformed address")

    if by_domain:
        workers = max(1, min(opts.workers, len(by_domain)))
        done = len(results)
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(check_domain, d, e, opts): d for d, e in by_domain.items()}
            for future in concurrent.futures.as_completed(futures):
                domain = futures[future]
                try:
                    results.update(future.result())
                except Exception as exc:  # one bad domain must not sink the run
                    for email in by_domain[domain]:
                        results[email] = result(email, UNKNOWN, error=str(exc))
                done += len(by_domain[domain])
                print(f"\r{done}/{len(emails)} checked", end="", file=sys.stderr, flush=True)
        print(file=sys.stderr)

    return [results[email] for email in emails]


# ----------------------------------------------------------------------- output

def read_emails(path):
    with open(path, newline="", encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    if not lines:
        return []
    if "email" in [c.strip().strip('"') for c in lines[0].split(",")]:
        reader = csv.DictReader(lines)
        return [row["email"].strip() for row in reader if (row.get("email") or "").strip()]
    return [line.strip() for line in lines if "@" in line]


def write_csv(results, path):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["email", "status", "mx", "code", "error"])
        for r in results:
            writer.writerow([r["email"], r["status"], r["mx"] or "", r["code"] or "", r["error"] or ""])


def show(r):
    print(f"address  {r['email']}")
    print(f"status   {r['status']}")
    if r["mx"]:
        print(f"mx       {r['mx']}")
    if r["code"]:
        print(f"smtp     {r['code']}")
    if r["error"]:
        print(f"detail   {r['error']}")


# ------------------------------------------------------------------------- main

def main():
    parser = argparse.ArgumentParser(
        description="Check whether a mailbox exists, without sending mail.",
        epilog="Every probe announces a hostname (EHLO) and a sender (MAIL FROM); servers check both. "
               "Outbound port 25 is blocked by most cloud providers. Check addresses you are entitled to check.",
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("-e", "--email", help="a single address")
    source.add_argument("-f", "--file", help="CSV with an 'email' column, or one address per line")
    parser.add_argument("-o", "--output", help="CSV to write (required with --file)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--helo", help="EHLO hostname (default: $SMTP_HELO_HOST, else this host's FQDN)")
    parser.add_argument("--from", dest="sender", help="MAIL FROM (default: $SMTP_MAIL_FROM, else postmaster@<helo>)")
    parser.add_argument("-t", "--timeout", type=float, default=10, help="SMTP timeout in seconds (default: 10)")
    parser.add_argument("--delay", type=float, default=2, help="pause between addresses of one domain (default: 2)")
    parser.add_argument("--workers", type=int, default=5, help="domains in parallel (default: 5)")
    parser.add_argument("--greylist-delay", type=float, default=60, help="wait before retrying deferrals (default: 60)")
    parser.add_argument("--no-greylist-retry", action="store_true", help="report deferrals without retrying")
    opts = parser.parse_args()

    if opts.file and not opts.output:
        parser.error("-o/--output is required with -f/--file")

    opts.helo = resolve_helo(opts.helo)
    opts.sender = resolve_sender(opts.sender, opts.helo)
    opts.greylist_retry = not opts.no_greylist_retry

    if opts.email:
        r = check_all([opts.email], opts)[0]
        if opts.json:
            print(json.dumps(r, indent=2))
        else:
            show(r)
        return

    emails = read_emails(opts.file)
    if not emails:
        die(f"no address found in {opts.file}")

    results = check_all(emails, opts)
    write_csv(results, opts.output)

    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    summary = ", ".join(f"{n} {s}" for s, n in sorted(counts.items()))
    print(f"{len(results)} checked: {summary} -> {opts.output}", file=sys.stderr)

    if opts.json:
        path = opts.output.rsplit(".", 1)[0] + ".json"
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(results, handle, indent=2)
        print(f"json -> {path}", file=sys.stderr)


if __name__ == "__main__":
    main()
