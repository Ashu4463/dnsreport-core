# DNSReport Core

A free, self-hostable DNS + email-authentication diagnostic tool that gives
support engineers a **client-ready report in plain language** — English,
Hindi and Marathi. No signup. No API key. Zero dependencies.

Existing tools tell you *what the records are*. DNSReport Core tells you
**what is broken, what to tell the client, and the exact fix** (including
cPanel/WHM steps) — the three things a support ticket actually needs.

## Quick start

```sh
git clone <repo-url>
cd dnsreport-core
pip install .
dnsreport example.com
dnsreport example.com --json
dnsreport example.com --lang mr
```

Example output:

```
DNS Report: example.com
=======================

[OK]   Nameservers: 2 nameservers: a.iana-servers.net, b.iana-servers.net
[OK]   A record: Website points to 93.184.215.14.
[FAIL] MX record: No MX record. Incoming email to this domain will bounce.
       Fix: Add MX records from the mail provider (cPanel > Email Routing / Zone Editor).
...
```

Exit code is `1` when something is broken, so scripts and CI can gate on it.

## What it checks (v0.1)

Nameservers, A, AAAA, MX, SPF (including the 10-DNS-lookup limit),
DKIM (common selectors), DMARC policy, CAA, DNSSEC presence, and
SSL certificate expiry/validity.

DNS answers come from DNS-over-HTTPS (Google/Cloudflare) — nothing is
logged by this tool, and no account or API key is needed.

## Roadmap

- **v0.2** — Docker self-host web UI, full Hindi/Marathi explanation packs,
  client-ready report export (copy-paste text + HTML)
- **v1.0** — Batch CSV checking for domain migrations, multi-resolver
  propagation view, scheduled SSL/domain-expiry alerts (self-host)
- **Later** — BIMI/MTA-STS checks, DKIM selector discovery, accessibility pass

## Who maintains this

Ashish Badwaik (Nashik, India) — Linux/hosting support engineer.
Part-time maintainer; issues and pull requests welcome. This project grew
out of [mydnsreport.com](https://mydnsreport.com), which remains a separate
website; this repository is the open-source core tool only.

## Licence

MIT — see [LICENSE](LICENSE). The MyDNSReport name, logo, domain, website
design and website content are not covered by this licence.
