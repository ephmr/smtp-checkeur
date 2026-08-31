# smtp-checkeur

Ask a domain's mail server whether a mailbox exists, and stop before sending anything.

The conversation goes `EHLO` → `STARTTLS` → `MAIL FROM` → `RCPT TO`, then hangs up. `RCPT TO`
is where the server says whether it would accept the recipient, so the answer costs one
round trip and nothing lands in anyone's inbox.

```console
$ smtp_checker.py -e postmaster@example.org
address  postmaster@example.org
status   valid
mx       mx.example.org
smtp     250
```

## Verdicts

| Status | Meaning |
|---|---|
| `valid` | The server accepted the recipient, and the domain is not catch-all. |
| `invalid` | The server refused the recipient, the address is malformed, or the domain takes no mail. |
| `catch-all` | The server accepts *every* recipient, so accepting this one proves nothing. |
| `greylisted` | The server deferred us, and was still deferring on retry. No verdict. |
| `unknown` | The server refused *us* — policy block, blocklist, timeout. Says nothing about the address. |

The last two are not failures to report as `invalid`. A checker that says "invalid" when it
was actually blocked is worse than one that admits it does not know.

## Install

```bash
git clone https://github.com/ephmr/smtp-checkeur.git
cd smtp-checkeur
pip install -r requirements.txt
```

## Set your identity first

Every probe announces who is calling, and receiving servers check it. A checker that
introduces itself badly gets deferred or blocklisted, and returns wrong answers while it does.

```bash
export SMTP_HELO_HOST="mail.your-domain.example"   # must resolve back to your IP
export SMTP_MAIL_FROM="postmaster@your-domain.example"
```

There is no built-in default hostname. Without the flag or the variable the script uses this
machine's FQDN, and if it has none it stops rather than announcing a name you do not control.

## Use

```bash
./smtp_checker.py -e user@example.com
./smtp_checker.py -e user@example.com --json

./smtp_checker.py -f contacts.csv -o results.csv
./smtp_checker.py -f contacts.csv -o results.csv --workers 3 --delay 5
```

The input is a CSV with an `email` column, or a plain file with one address per line.

```csv
email,status,mx,code,error
ada@example.com,valid,mx.example.com,250,
ghost@example.com,invalid,mx.example.com,550,
```

| Option | Default | |
|---|---|---|
| `-e, --email` | — | one address |
| `-f, --file` | — | a CSV column or a plain list |
| `-o, --output` | — | CSV to write (required with `--file`) |
| `--json` | off | print JSON; with `--file`, also write `<output>.json` |
| `--helo` | `$SMTP_HELO_HOST`, else FQDN | name announced in `EHLO` |
| `--from` | `$SMTP_MAIL_FROM`, else `postmaster@<helo>` | envelope sender |
| `-t, --timeout` | `10` | seconds |
| `--delay` | `2` | pause between addresses of one domain |
| `--workers` | `5` | domains in parallel |
| `--greylist-delay` | `60` | wait before retrying deferrals |
| `--no-greylist-retry` | off | report deferrals without retrying |

## How it behaves

**One connection per domain, several domains at once.** Addresses on the same domain share a
connection and are spaced by `--delay`; domains run in parallel. Hammering one server with
parallel recipients is what makes a checker look like an enumeration attack.

**Greylisting is waited out with the connection closed.** A 4xx on `RCPT TO` means "come back
later". Deferred addresses are collected, the session closed, and they are retried on a fresh
connection. Sleeping on an open socket — the obvious implementation — fails, because most
servers drop an idle session well before the retry is due.

**Catch-all is probed once per domain, with two random addresses.** Both must be accepted; one
can be accepted by an alias rule without the domain being catch-all.

**MX answers are cached**, negative ones too, so a list full of one dead domain does not
re-query DNS for every row. Null MX records are honoured.

## Limits

- **Outbound port 25 is blocked by AWS, GCP, Azure and most consumer ISPs.** This has to run
  somewhere that allows it, or everything comes back `unknown`.
- **Large providers do not answer truthfully.** Gmail and Outlook accept every `RCPT TO` from
  an unknown sender, or refuse the probe. Expect `catch-all` or `unknown` there.
- **`valid` is a snapshot** — the server would have accepted the recipient at that moment, not
  that a human reads the mailbox.
- **Verification is visible.** Connections are logged at the receiving end, and the source IP
  builds a reputation.

## Intended use

Cleaning a list you already own: bounce reduction on your own mailing list, addresses collected
through your own forms, a domain you administer. Not for harvesting addresses on a domain you
have no relationship with.

## License

[MIT](LICENSE)
