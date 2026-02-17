# smtp-checkeur

Python CLI tool to verify email addresses by connecting directly to the domain's SMTP server.

## How it works

1. Email format validation
2. DNS lookup for MX records (cached with 300s TTL)
3. SMTP connection on port 25 → `EHLO` → `STARTTLS` → `MAIL FROM` → `RCPT TO`
4. Response code 250/251 = valid, 450/451 = greylisting (automatic retry after 35s), 550+ = invalid
5. Catch-all detection (dual probe for reliability)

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
Status:    valid
Catch-all: non
MX Host:   mx1.example.com
```

### Single email — JSON output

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

### CSV batch processing

```bash
python3 smtp_checker.py -f emails.csv -o results.csv
```

The input file must contain an `email` column. The output CSV contains:

```csv
email,smtp_valid,status,catch_all,mx_host,error
user@example.com,oui,valid,non,mx1.example.com,
bad@fake.com,non,invalid,non,,No MX records
```

In batch mode, emails are grouped by domain. Each domain is processed in a dedicated thread with SMTP connection reuse, and domains are verified in parallel.

### Batch with advanced options

```bash
python3 smtp_checker.py -f emails.csv -o results.csv --workers 3 --delay 1 --json
```

## Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `-e` | str | — | Single email to verify |
| `-f` | str | — | Input CSV file |
| `-o` | str | — | Output CSV file (required with `-f`) |
| `-t` | int | `10` | SMTP timeout in seconds |
| `-v` | flag | off | Verbose mode (debug) |
| `--helo` | str | env `SMTP_HELO_HOST` or `vps-9cc500b0.vps.ovh.net` | EHLO hostname |
| `--json` | flag | off | JSON output (`-e`: stdout, `-f`: `.json` file) |
| `--delay` | float | `2.0` | Delay in seconds between checks within a domain |
| `--workers` | int | `5` | Parallel threads in batch mode |
| `--no-greylist-retry` | flag | off | Skip greylisting retry (faster, less accurate) |

## Reliability

- **Greylisting**: on a 4xx response to `RCPT TO`, the script waits 35s then retries (`RSET` → `MAIL FROM` → `RCPT TO`). Can be disabled with `--no-greylist-retry`.
- **Transient retry**: on disconnect, timeout or connection reset, automatic retry (1 retry, 3s delay) before moving to the next MX.
- **DNS MX cache**: MX lookups are cached for 300s to avoid repeated queries in batch mode.
- **Dual catch-all probe**: 2 random addresses with different patterns must both be accepted to confirm a catch-all server.
- **Connection reuse**: in batch mode, a single SMTP connection per domain with `RSET` between each email. Automatic reconnection if the connection drops.

## Limitations

- **Port 25**: most cloud providers (AWS, GCP, Azure) block outbound port 25. The tool must run on a server that allows outgoing SMTP connections.
- **Rate limiting**: bulk verification may trigger server-side rate limits.
- **False negatives**: some servers (Gmail) reject `RCPT TO` from unknown senders, which may return invalid for addresses that actually exist.

## Dependencies

- [dnspython](https://www.dnspython.org/) — DNS MX queries
- Python standard library: `smtplib`, `argparse`, `csv`, `socket`, `time`, `os`, `json`, `collections`, `concurrent.futures`

## License

[MIT](LICENSE)
