#!/usr/bin/env python3
"""Vérificateur d'emails via SMTP."""

import argparse
import collections
import concurrent.futures
import csv
import json
import logging
import os
import random
import re
import smtplib
import socket
import string
import sys
import time

import dns.resolver

FAKE_SENDER = "verify@example.com"
EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
DEFAULT_HELO = "vps-9cc500b0.vps.ovh.net"
GREYLIST_RETRY_DELAY = 35
TRANSIENT_RETRY_DELAY = 3
MX_CACHE_TTL = 300

logger = logging.getLogger("smtp_checker")

# Module-level MX cache: domain -> (mx_hosts, timestamp)
_mx_cache: dict[str, tuple[list[str], float]] = {}


def _make_result(email, valid=False, catch_all=False, error=None,
                 status="invalid", mx_host=None):
    """Construit un dict résultat standardisé."""
    return {"email": email, "valid": valid, "catch_all": catch_all,
            "status": status, "mx_host": mx_host, "error": error}


def _resolve_helo(cli_helo=None):
    """Résout le hostname EHLO : CLI flag > env > défaut."""
    if cli_helo:
        return cli_helo
    return os.environ.get("SMTP_HELO_HOST", DEFAULT_HELO)


def validate_email_format(email: str) -> bool:
    """Valide le format d'une adresse email avec une regex simple."""
    return bool(EMAIL_RE.match(email))


def get_mx_hosts(domain: str) -> list[str]:
    """Récupère les serveurs MX d'un domaine, triés par priorité. Utilise le cache."""
    now = time.monotonic()
    if domain in _mx_cache:
        hosts, ts = _mx_cache[domain]
        if now - ts < MX_CACHE_TTL:
            logger.debug("MX cache hit pour %s", domain)
            return hosts

    hosts = _get_mx_hosts_uncached(domain)
    _mx_cache[domain] = (hosts, now)
    return hosts


def _get_mx_hosts_uncached(domain: str) -> list[str]:
    """Lookup DNS MX sans cache."""
    try:
        answers = dns.resolver.resolve(domain, "MX")
        mx = sorted(answers, key=lambda r: r.preference)
        return [str(r.exchange).rstrip(".") for r in mx]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        pass
    except dns.exception.Timeout:
        logger.debug("Timeout DNS MX pour %s", domain)
    except Exception as e:
        logger.debug("Erreur DNS MX pour %s: %s", domain, e)

    # Fallback: enregistrement A
    try:
        dns.resolver.resolve(domain, "A")
        return [domain]
    except Exception:
        return []


def _connect_smtp(mx_host, helo, timeout=10):
    """Ouvre et initialise une connexion SMTP (EHLO + STARTTLS si dispo)."""
    smtp = smtplib.SMTP(mx_host, 25, timeout=timeout)
    smtp.ehlo(helo)
    if smtp.has_extn("starttls"):
        smtp.starttls()
        smtp.ehlo(helo)
    return smtp


def _check_catch_all(smtp, domain):
    """Détection catch-all avec 2 probes différentes. Retourne True si catch-all confirmé."""
    probes = [
        "".join(random.choices(string.ascii_lowercase, k=16)),
        "".join(random.choices(string.ascii_lowercase + string.digits, k=24)),
    ]
    for probe_user in probes:
        probe_email = f"{probe_user}@{domain}"
        try:
            smtp.rset()
            smtp.mail(FAKE_SENDER)
            ca_code, _ = smtp.rcpt(probe_email)
        except smtplib.SMTPException:
            return False
        if ca_code not in (250, 251):
            return False
    return True


def _handle_greylisting(smtp, email, code, no_retry=False):
    """Gère un 4xx au RCPT TO. Retourne (final_code, final_msg) après retry éventuel."""
    if no_retry or code not in range(400, 500):
        return code, None

    logger.debug("Greylisting détecté (code %d), attente %ds avant retry...", code, GREYLIST_RETRY_DELAY)
    time.sleep(GREYLIST_RETRY_DELAY)

    try:
        smtp.rset()
        smtp.mail(FAKE_SENDER)
        retry_code, retry_msg = smtp.rcpt(email)
        logger.debug("RCPT TO retry réponse: %d %s", retry_code, retry_msg)
        return retry_code, retry_msg
    except smtplib.SMTPException as e:
        logger.debug("Erreur lors du retry greylisting: %s", e)
        return code, None


def check_smtp(email: str, mx_host: str, timeout: int = 10,
               helo: str = DEFAULT_HELO, no_greylist_retry: bool = False) -> dict:
    """Vérifie une adresse email via conversation SMTP sur le serveur MX donné.

    Inclut un retry automatique sur erreurs transitoires (déconnexion, timeout, reset).
    """
    domain = email.split("@")[1]
    last_error = None

    for attempt in range(2):
        if attempt > 0:
            logger.debug("Retry tentative %d sur %s après erreur transitoire", attempt + 1, mx_host)
            time.sleep(TRANSIENT_RETRY_DELAY)

        smtp = None
        try:
            smtp = _connect_smtp(mx_host, helo, timeout)

            mail_code, mail_msg = smtp.mail(FAKE_SENDER)
            logger.debug("MAIL FROM réponse: %d %s", mail_code, mail_msg)
            code, msg = smtp.rcpt(email)
            logger.debug("RCPT TO réponse: %d %s", code, msg)

            if code in (250, 251):
                catch_all = _check_catch_all(smtp, domain)
                return _make_result(email, valid=True, catch_all=catch_all,
                                    status="valid", mx_host=mx_host)

            if 400 <= code < 500:
                retry_code, retry_msg = _handle_greylisting(smtp, email, code, no_retry=no_greylist_retry)
                if retry_code in (250, 251):
                    catch_all = _check_catch_all(smtp, domain)
                    return _make_result(email, valid=True, catch_all=catch_all,
                                        status="valid", mx_host=mx_host)
                if 400 <= retry_code < 500:
                    return _make_result(email, valid=False, catch_all=False,
                                        status="greylisted", mx_host=mx_host,
                                        error=f"Greylisted (code {retry_code})")
                # 5xx after retry → invalid, fall through

            # 5xx response
            msg_str = msg.decode(errors="replace") if isinstance(msg, bytes) else str(msg)
            if "5.7." in msg_str or "blocked" in msg_str.lower():
                return _make_result(email, valid=False, mx_host=mx_host,
                                    error=f"Blocked by server policy (code {code}): {msg_str}")
            return _make_result(email, valid=False, status="invalid", mx_host=mx_host)

        except (smtplib.SMTPServerDisconnected, socket.timeout, ConnectionResetError) as e:
            last_error = f"Erreur transitoire: {e}"
            logger.debug("%s (tentative %d)", last_error, attempt + 1)
            continue
        except smtplib.SMTPConnectError as e:
            return _make_result(email, error=f"Connexion refusée: {e}", mx_host=mx_host)
        except OSError as e:
            return _make_result(email, error=str(e), mx_host=mx_host)
        finally:
            if smtp:
                try:
                    smtp.quit()
                except Exception:
                    pass

    return _make_result(email, error=last_error, mx_host=mx_host)


def verify_email(email: str, timeout: int = 10, helo: str = DEFAULT_HELO,
                 no_greylist_retry: bool = False) -> dict:
    """Orchestre la vérification complète d'une adresse email."""
    if not validate_email_format(email):
        return _make_result(email, error="Format invalide")

    domain = email.split("@")[1]
    mx_hosts = get_mx_hosts(domain)

    if not mx_hosts:
        return _make_result(email, error="No MX records")

    last_error = None
    for mx_host in mx_hosts[:3]:
        logger.debug("Essai MX: %s", mx_host)
        result = check_smtp(email, mx_host, timeout, helo=helo,
                            no_greylist_retry=no_greylist_retry)
        if result["error"] is None or result["valid"]:
            return result
        last_error = result["error"]
        logger.debug("Échec sur %s: %s", mx_host, last_error)

    return _make_result(email, error=last_error)


def verify_domain_batch(emails, domain, mx_hosts, timeout=10, helo=DEFAULT_HELO,
                        no_greylist_retry=False, delay=2.0):
    """Vérifie un lot d'emails du même domaine en réutilisant la connexion SMTP.

    Retourne une liste de dicts résultat.
    """
    results = []
    if not mx_hosts:
        for email in emails:
            results.append(_make_result(email, error="No MX records"))
        return results

    smtp = None
    current_mx = None
    catch_all = None  # détecté une seule fois par domaine

    def _ensure_connection():
        nonlocal smtp, current_mx
        if smtp is not None:
            return smtp
        for mx_host in mx_hosts[:3]:
            try:
                smtp = _connect_smtp(mx_host, helo, timeout)
                current_mx = mx_host
                logger.debug("Connexion batch ouverte vers %s", mx_host)
                return smtp
            except (smtplib.SMTPException, OSError) as e:
                logger.debug("Échec connexion batch %s: %s", mx_host, e)
                continue
        return None

    def _close():
        nonlocal smtp
        if smtp:
            try:
                smtp.quit()
            except Exception:
                pass
            smtp = None

    for idx, email in enumerate(emails):
        if idx > 0:
            time.sleep(delay)

        conn = _ensure_connection()
        if conn is None:
            results.append(_make_result(email, error="Impossible de se connecter aux MX"))
            continue

        try:
            conn.rset()
            conn.mail(FAKE_SENDER)
            code, msg = conn.rcpt(email)
            logger.debug("[batch] RCPT TO %s: %d %s", email, code, msg)

            if code in (250, 251):
                if catch_all is None:
                    catch_all = _check_catch_all(conn, domain)
                results.append(_make_result(email, valid=True, catch_all=catch_all,
                                            status="valid", mx_host=current_mx))
                continue

            if 400 <= code < 500:
                retry_code, _ = _handle_greylisting(conn, email, code, no_retry=no_greylist_retry)
                if retry_code in (250, 251):
                    if catch_all is None:
                        catch_all = _check_catch_all(conn, domain)
                    results.append(_make_result(email, valid=True, catch_all=catch_all,
                                                status="valid", mx_host=current_mx))
                elif 400 <= retry_code < 500:
                    results.append(_make_result(email, status="greylisted", mx_host=current_mx,
                                                error=f"Greylisted (code {retry_code})"))
                else:
                    results.append(_make_result(email, status="invalid", mx_host=current_mx))
                continue

            # 5xx
            msg_str = msg.decode(errors="replace") if isinstance(msg, bytes) else str(msg)
            if "5.7." in msg_str or "blocked" in msg_str.lower():
                results.append(_make_result(email, mx_host=current_mx,
                                            error=f"Blocked by server policy (code {code}): {msg_str}"))
            else:
                results.append(_make_result(email, status="invalid", mx_host=current_mx))

        except (smtplib.SMTPServerDisconnected, socket.timeout, ConnectionResetError) as e:
            logger.debug("[batch] Connexion perdue pour %s: %s, reconnexion...", email, e)
            _close()
            # Retry avec une nouvelle connexion via verify_email
            result = verify_email(email, timeout, helo=helo, no_greylist_retry=no_greylist_retry)
            results.append(result)
        except (smtplib.SMTPException, OSError) as e:
            results.append(_make_result(email, error=str(e), mx_host=current_mx))

    _close()
    return results


def process_single(email: str, timeout: int = 10, helo: str = DEFAULT_HELO,
                   no_greylist_retry: bool = False, output_json: bool = False) -> None:
    """Mode -e : affiche le résultat pour une seule adresse."""
    result = verify_email(email, timeout, helo=helo, no_greylist_retry=no_greylist_retry)

    if output_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return

    valid_str = "oui" if result["valid"] else "non"
    catch_all_str = "oui" if result["catch_all"] else "non"
    print(f"Email:     {result['email']}")
    print(f"Valid:     {valid_str}")
    print(f"Status:    {result['status']}")
    print(f"Catch-all: {catch_all_str}")
    if result["mx_host"]:
        print(f"MX Host:   {result['mx_host']}")
    if result["error"]:
        print(f"Erreur:    {result['error']}")


def process_csv(input_path: str, output_path: str, timeout: int = 10,
                helo: str = DEFAULT_HELO, no_greylist_retry: bool = False,
                output_json: bool = False, delay: float = 2.0, workers: int = 5) -> None:
    """Mode -f/-o : traitement en lot via CSV avec parallélisation par domaine."""
    with open(input_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if "email" not in reader.fieldnames:
            print("Erreur: colonne 'email' introuvable dans le CSV.", file=sys.stderr)
            sys.exit(1)
        rows = list(reader)

    total = len(rows)

    # Grouper les emails par domaine
    domain_emails = collections.defaultdict(list)
    email_order = []
    for row in rows:
        email = row["email"].strip()
        email_order.append(email)
        if not validate_email_format(email):
            continue
        domain = email.split("@")[1]
        domain_emails[domain].append(email)

    # Pré-résoudre les MX et préparer les emails invalides
    invalid_emails = {e for e in email_order if not validate_email_format(e)}
    domain_mx = {}
    for domain in domain_emails:
        domain_mx[domain] = get_mx_hosts(domain)

    # Traitement parallèle par domaine
    all_results = {}
    done_count = 0

    def _process_domain(domain):
        emails = domain_emails[domain]
        mx_hosts = domain_mx[domain]
        return verify_domain_batch(emails, domain, mx_hosts, timeout=timeout,
                                   helo=helo, no_greylist_retry=no_greylist_retry,
                                   delay=delay)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        future_to_domain = {executor.submit(_process_domain, d): d for d in domain_emails}
        for future in concurrent.futures.as_completed(future_to_domain):
            domain = future_to_domain[future]
            try:
                results = future.result()
                for r in results:
                    all_results[r["email"]] = r
                done_count += len(results)
                print(f"\r[{done_count}/{total}] domaines traités...", end="", file=sys.stderr)
            except Exception as e:
                logger.debug("Erreur traitement domaine %s: %s", domain, e)
                for email in domain_emails[domain]:
                    all_results[email] = _make_result(email, error=str(e))

    # Résultats pour les emails au format invalide
    for email in invalid_emails:
        all_results[email] = _make_result(email, error="Format invalide")

    print(file=sys.stderr)

    # Reconstituer dans l'ordre original
    results = [all_results.get(e, _make_result(e, error="Non traité")) for e in email_order]

    if output_json:
        json_path = output_path.rsplit(".", 1)[0] + ".json" if output_path.endswith(".csv") else output_path + ".json"
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2)
        print(f"Résultats JSON écrits dans {json_path}", file=sys.stderr)

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["email", "smtp_valid", "status", "catch_all", "mx_host", "error"])
        for r in results:
            writer.writerow([
                r["email"],
                "oui" if r["valid"] else "non",
                r["status"],
                "oui" if r["catch_all"] else "non",
                r["mx_host"] or "",
                r["error"] or "",
            ])

    print(f"Résultats CSV écrits dans {output_path}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description="Vérificateur d'emails via SMTP")
    parser.add_argument("-e", "--email", help="Email unique à vérifier")
    parser.add_argument("-f", "--file", help="Fichier CSV d'entrée")
    parser.add_argument("-o", "--output", help="Fichier CSV de sortie")
    parser.add_argument("-t", "--timeout", type=int, default=10, help="Timeout SMTP en secondes (défaut: 10)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Mode verbose (debug)")
    parser.add_argument("--helo", type=str, default=None, help="Hostname EHLO (défaut: env SMTP_HELO_HOST ou vps-9cc500b0.vps.ovh.net)")
    parser.add_argument("--json", action="store_true", dest="output_json", help="Sortie JSON")
    parser.add_argument("--delay", type=float, default=2.0, help="Délai entre checks dans un domaine en secondes (défaut: 2.0)")
    parser.add_argument("--workers", type=int, default=5, help="Nombre de threads parallèles en batch (défaut: 5)")
    parser.add_argument("--no-greylist-retry", action="store_true", help="Skip le retry greylisting (plus rapide)")
    args = parser.parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")
    else:
        logging.basicConfig(level=logging.WARNING)

    helo = _resolve_helo(args.helo)

    if args.email:
        process_single(args.email, args.timeout, helo=helo,
                       no_greylist_retry=args.no_greylist_retry,
                       output_json=args.output_json)
    elif args.file:
        if not args.output:
            print("Erreur: -o/--output requis avec -f/--file.", file=sys.stderr)
            sys.exit(1)
        process_csv(args.file, args.output, args.timeout, helo=helo,
                    no_greylist_retry=args.no_greylist_retry,
                    output_json=args.output_json, delay=args.delay,
                    workers=args.workers)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
