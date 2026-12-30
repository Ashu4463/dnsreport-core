# Contributing

Thanks for helping. Small, focused pull requests are easiest to review.

## Setup

```sh
git clone <repo-url>
cd dnsreport-core
python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m dnsreport_core.cli example.com
```

No dependencies to install — the tool uses only the Python standard library.
Please keep it that way unless there is a strong reason.

## Rules that protect users

- Never commit real client domains, ticket text, credentials, API keys,
  server IPs from private infrastructure, or screenshots with customer data.
  Use `example.com` / `example.org` in tests and examples.
- Every new check needs: a plain-language summary, a concrete fix step,
  and a unit test that does not depend on live DNS.
- Hindi/Marathi translations: keep technical terms (DNS, SPF, DKIM, DMARC,
  SSL) in English, explain the rest in simple words.

## Reporting bugs

Open an issue with the command you ran, the domain type (not a client's
private domain — reproduce on a public domain if possible), expected vs
actual output, and your Python version.
