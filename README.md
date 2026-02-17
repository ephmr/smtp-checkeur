# smtp-checkeur

Outil CLI Python pour verifier des adresses email en se connectant directement au serveur SMTP du domaine.

## Fonctionnement

1. Validation du format de l'adresse
2. Lookup DNS des enregistrements MX du domaine (avec cache TTL 300s)
3. Connexion SMTP port 25 → `EHLO` → `STARTTLS` → `MAIL FROM` → `RCPT TO`
4. Code 250/251 = valide, 450/451 = greylisting (retry automatique apres 35s), 550+ = invalide
5. Detection catch-all (double probe pour fiabilite)

## Installation

```bash
git clone https://github.com/ephmr/smtp-checkeur.git
cd smtp-checkeur
pip install -r requirements.txt
```

## Usage

### Email unique

```bash
python3 smtp_checker.py -e "user@example.com"
```

```
Email:     user@example.com
Valid:     oui
Status:    valid
Catch-all: non
MX Host:   mx1.example.com
```

### Email unique — sortie JSON

```bash
python3 smtp_checker.py -e "user@example.com" --json
```

```json
{
  "email": "user@example.com",
  "valid": true,
  "catch_all": false,
  "status": "valid",
  "mx_host": "mx1.example.com",
  "error": null
}
```

### Traitement batch CSV

```bash
python3 smtp_checker.py -f emails.csv -o results.csv
```

Le fichier d'entree doit contenir une colonne `email`. Le CSV de sortie contient :

```csv
email,smtp_valid,status,catch_all,mx_host,error
user@example.com,oui,valid,non,mx1.example.com,
bad@fake.com,non,invalid,non,,No MX records
```

En mode batch, les emails sont groupes par domaine. Chaque domaine est traite dans un thread dedie avec reutilisation de la connexion SMTP, et les domaines sont verifies en parallele.

### Batch avec options avancees

```bash
python3 smtp_checker.py -f emails.csv -o results.csv --workers 3 --delay 1 --json
```

## Options

| Option | Type | Defaut | Description |
|--------|------|--------|-------------|
| `-e` | str | — | Email unique a verifier |
| `-f` | str | — | Fichier CSV d'entree |
| `-o` | str | — | Fichier CSV de sortie (requis avec `-f`) |
| `-t` | int | `10` | Timeout SMTP en secondes |
| `-v` | flag | off | Mode verbose (debug) |
| `--helo` | str | env `SMTP_HELO_HOST` ou `vps-9cc500b0.vps.ovh.net` | Hostname EHLO |
| `--json` | flag | off | Sortie JSON (mode `-e` : stdout, mode `-f` : fichier `.json`) |
| `--delay` | float | `2.0` | Delai en secondes entre chaque verification dans un domaine |
| `--workers` | int | `5` | Nombre de threads paralleles en mode batch |
| `--no-greylist-retry` | flag | off | Skip le retry greylisting (plus rapide, moins precis) |

## Robustesse

- **Greylisting** : sur un code 4xx au `RCPT TO`, le script attend 35s puis retente (`RSET` → `MAIL FROM` → `RCPT TO`). Desactivable avec `--no-greylist-retry`.
- **Retry transitoire** : sur deconnexion, timeout ou reset, retry automatique (1 retry, 3s de delai) avant de passer au MX suivant.
- **Cache DNS MX** : les lookups MX sont caches 300s pour eviter les requetes repetees en batch.
- **Double probe catch-all** : 2 adresses aleatoires avec des patterns differents doivent etre acceptees pour confirmer un serveur catch-all.
- **Reutilisation de connexion** : en mode batch, une seule connexion SMTP par domaine avec `RSET` entre chaque email. Reconnexion automatique si la connexion tombe.

## Limitations

- **Port 25** : la plupart des providers cloud (AWS, GCP, Azure) bloquent le port 25 sortant. L'outil doit tourner sur un serveur qui autorise les connexions SMTP sortantes.
- **Rate limiting** : la verification en masse peut declencher des limites cote serveur.
- **Faux negatifs** : certains serveurs (Gmail) rejettent le `RCPT TO` d'expediteurs inconnus, ce qui peut retourner `non` pour des adresses valides.

## Dependances

- [dnspython](https://www.dnspython.org/) — requetes DNS MX
- Python standard library : `smtplib`, `argparse`, `csv`, `socket`, `time`, `os`, `json`, `collections`, `concurrent.futures`

## License

[MIT](LICENSE)
