# smtp-checkeur

Python CLI tool to verify email addresses by connecting directly to the domain's SMTP server.

## How it works

1. Validates the email format
2. DNS lookup for the domain's MX records
3. SMTP connection on port 25 → `EHLO` → `MAIL FROM` → `RCPT TO`
4. Response code 250/251 = valid, 550+ = invalid
5. Catch-all server detection (accepts any address)

## Installation

```bash
git clone https://github.com/ephmr/smtp-checkeur.git
cd smtp-checkeur
pip install -r requirements.txt
```

## Usage

### Single email

```bash
python3 smtp_checker.py -e "user@example.com"
```

```
Email:     user@example.com
Valid:     oui
Catch-all: non
```

### CSV batch processing

```bash
python3 smtp_checker.py -f emails.csv -o results.csv
```

The input file must contain an `email` column. The output file will contain:

```csv
email,smtp_valid
user@example.com,oui
bad@fake.com,non
```

### Options

| Option | Description |
|--------|-------------|
| `-e` | Single email to verify |
| `-f` | Input CSV file |
| `-o` | Output CSV file (required with `-f`) |
| `-t` | SMTP timeout in seconds (default: 10) |
| `-v` | Verbose mode (debug) |

## Limitations

- **Port 25**: Most cloud providers (AWS, GCP, Azure) block outbound port 25. The tool must run on a server that allows outgoing SMTP connections.
- **Greylisting**: Some servers temporarily reject the first connection attempt (code 450).
- **Rate limiting**: Bulk verification may trigger server-side rate limits.
- **False negatives**: Servers like Gmail reject `RCPT TO` from unknown senders, which may return `non` even for valid addresses.

## Dependencies

- [dnspython](https://www.dnspython.org/) — DNS MX queries
- Python standard library: `smtplib`, `argparse`, `csv`, `socket`

## License

[MIT](LICENSE)
