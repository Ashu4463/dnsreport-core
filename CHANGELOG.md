# Changelog

## 0.1.0 — Unreleased

- CLI: `dnsreport <domain> [--json] [--lang en|hi|mr]`
- Checks: NS, A, AAAA, MX, SPF (10-lookup limit), DKIM common selectors,
  DMARC, CAA, DNSSEC presence, SSL expiry/validity
- Plain-language verdict + fix step per check; exit code 1 when broken
- Zero dependencies (Python 3.10+ standard library, DNS-over-HTTPS)
