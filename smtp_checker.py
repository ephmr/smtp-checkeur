#!/usr/bin/env python3
"""Vérificateur d'emails via SMTP."""

import argparse
import csv
import logging
import random
import re
import smtplib
import socket
import string
import sys

import dns.resolver

FAKE_SENDER = "verify@example.com"
EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

logger = logging.getLogger("smtp_checker")


def validate_email_format(email: str) -> bool:
    """Valide le format d'une adresse email avec une regex simple."""
    return bool(EMAIL_RE.match(email))


def get_mx_hosts(domain: str) -> list[str]:
    """Récupère les serveurs MX d'un domaine, triés par priorité."""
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


def check_smtp(email: str, mx_host: str, timeout: int = 10) -> dict:
    """Vérifie une adresse email via conversation SMTP sur le serveur MX donné."""
    result = {"email": email, "valid": False, "catch_all": False, "error": None}
    smtp = None
    try:
        smtp = smtplib.SMTP(timeout=timeout)
        smtp.connect(mx_host, 25)
        smtp.ehlo_or_helo_if_needed()

        smtp.mail(FAKE_SENDER)
        code, _ = smtp.rcpt(email)

        if code in (250, 251):
            result["valid"] = True
            # Détection catch-all avec une adresse aléatoire
            random_user = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
            domain = email.split("@")[1]
            random_email = f"{random_user}@{domain}"
            ca_code, _ = smtp.rcpt(random_email)
            if ca_code in (250, 251):
                result["catch_all"] = True
        else:
            result["valid"] = False

    except smtplib.SMTPServerDisconnected as e:
        result["error"] = f"Serveur déconnecté: {e}"
    except smtplib.SMTPConnectError as e:
        result["error"] = f"Connexion refusée: {e}"
    except socket.timeout:
        result["error"] = "Timeout SMTP"
    except OSError as e:
        result["error"] = str(e)
    finally:
        if smtp:
            try:
                smtp.quit()
            except Exception:
                pass

    return result


def verify_email(email: str, timeout: int = 10) -> dict:
    """Orchestre la vérification complète d'une adresse email."""
    if not validate_email_format(email):
        return {"email": email, "valid": False, "catch_all": False, "error": "Format invalide"}

    domain = email.split("@")[1]
    mx_hosts = get_mx_hosts(domain)

    if not mx_hosts:
        return {"email": email, "valid": False, "catch_all": False, "error": "No MX records"}

    last_error = None
    for mx_host in mx_hosts[:3]:
        logger.debug("Essai MX: %s", mx_host)
        result = check_smtp(email, mx_host, timeout)
        if result["error"] is None:
            return result
        last_error = result["error"]
        logger.debug("Échec sur %s: %s", mx_host, last_error)

    return {"email": email, "valid": False, "catch_all": False, "error": last_error}


def process_single(email: str, timeout: int = 10) -> None:
    """Mode -e : affiche le résultat pour une seule adresse."""
    result = verify_email(email, timeout)
    valid_str = "oui" if result["valid"] else "non"
    catch_all_str = "oui" if result["catch_all"] else "non"
    print(f"Email:     {result['email']}")
    print(f"Valid:     {valid_str}")
    print(f"Catch-all: {catch_all_str}")
    if result["error"]:
        print(f"Erreur:    {result['error']}")


def process_csv(input_path: str, output_path: str, timeout: int = 10) -> None:
    """Mode -f/-o : traitement en lot via CSV."""
    with open(input_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if "email" not in reader.fieldnames:
            print("Erreur: colonne 'email' introuvable dans le CSV.", file=sys.stderr)
            sys.exit(1)
        rows = list(reader)

    total = len(rows)
    results = []

    for i, row in enumerate(rows, 1):
        email = row["email"].strip()
        print(f"\r[{i}/{total}] Vérification de {email}...", end="", file=sys.stderr)
        result = verify_email(email, timeout)
        results.append(result)

    print(file=sys.stderr)  # Nouvelle ligne après la progression

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["email", "smtp_valid"])
        for r in results:
            writer.writerow([r["email"], "oui" if r["valid"] else "non"])

    print(f"Résultats écrits dans {output_path}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description="Vérificateur d'emails via SMTP")
    parser.add_argument("-e", "--email", help="Email unique à vérifier")
    parser.add_argument("-f", "--file", help="Fichier CSV d'entrée")
    parser.add_argument("-o", "--output", help="Fichier CSV de sortie")
    parser.add_argument("-t", "--timeout", type=int, default=10, help="Timeout SMTP en secondes (défaut: 10)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Mode verbose (debug)")
    args = parser.parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")
    else:
        logging.basicConfig(level=logging.WARNING)

    if args.email:
        process_single(args.email, args.timeout)
    elif args.file:
        if not args.output:
            print("Erreur: -o/--output requis avec -f/--file.", file=sys.stderr)
            sys.exit(1)
        process_csv(args.file, args.output, args.timeout)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
