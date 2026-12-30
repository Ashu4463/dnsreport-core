"""Core DNS / email-authentication checks.

Zero dependencies: DNS answers come from DNS-over-HTTPS JSON endpoints
(Google / Cloudflare), so the tool runs anywhere Python 3.10+ runs,
with no API key and no signup.

Every check returns a Finding with a plain-language verdict, because the
goal is a report a support engineer can paste into a client ticket —
not a raw record dump.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone

DOH_ENDPOINTS = [
    "https://dns.google/resolve",
    "https://cloudflare-dns.com/dns-query",
]

# Common DKIM selectors used by popular mail providers / control panels.
DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2",
    "mail", "dkim", "s1", "s2", "smtp", "zoho", "protonmail",
]

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)

OK = "ok"
WARN = "warning"
FAIL = "broken"
INFO = "info"


@dataclass
class Finding:
    check: str
    status: str  # ok | warning | broken | info
    summary: str
    fix: str = ""
    records: list = field(default_factory=list)

    def to_dict(self):
        return {
            "check": self.check,
            "status": self.status,
            "summary": self.summary,
            "fix": self.fix,
            "records": self.records,
        }


def clean_domain(raw: str) -> str:
    """Accept a domain, URL or email-ish input and return a bare domain."""
    value = raw.strip().lower()
    value = re.sub(r"^https?://", "", value)
    value = value.split("/")[0].split(":")[0].split("@")[-1].strip(".")
    if not DOMAIN_RE.match(value):
        raise ValueError(f"Not a valid domain: {raw!r}")
    return value


def doh_query(name: str, record_type: str, timeout: float = 6.0) -> list:
    """Return answer data strings for name/type via DoH, [] if none."""
    query = urllib.parse.urlencode({"name": name, "type": record_type})
    last_error = None
    for endpoint in DOH_ENDPOINTS:
        request = urllib.request.Request(
            f"{endpoint}?{query}",
            headers={"accept": "application/dns-json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
            answers = payload.get("Answer") or []
            return [str(a.get("data", "")).strip() for a in answers if a.get("data")]
        except Exception as exc:  # try next resolver
            last_error = exc
            continue
    raise RuntimeError(f"DNS lookup failed for {name} {record_type}: {last_error}")


def _txt_values(records):
    return [r.strip('"').replace('" "', "") for r in records]


def check_a(domain):
    records = doh_query(domain, "A")
    if records:
        return Finding("A record", OK,
                       f"Website points to {', '.join(records)}.",
                       records=records)
    return Finding("A record", FAIL,
                   "No A record found. The website cannot open by domain name.",
                   "Add an A record in the DNS zone pointing to the hosting server IP. "
                   "In cPanel: Zone Editor > Add Record > A. Then allow time for propagation.")


def check_aaaa(domain):
    records = doh_query(domain, "AAAA")
    if records:
        return Finding("AAAA record", OK,
                       f"IPv6 address set: {', '.join(records)}.", records=records)
    return Finding("AAAA record", INFO,
                   "No AAAA (IPv6) record. This is fine if the server has no IPv6.",
                   "Only add AAAA if the hosting provider gave an IPv6 address; "
                   "a wrong AAAA breaks the site for IPv6 visitors.")


def check_ns(domain):
    records = [r.rstrip(".") for r in doh_query(domain, "NS")]
    if len(records) >= 2:
        return Finding("Nameservers", OK,
                       f"{len(records)} nameservers: {', '.join(records)}.",
                       records=records)
    if records:
        return Finding("Nameservers", WARN,
                       "Only one nameserver found. If it goes down, the domain stops resolving.",
                       "Use at least two nameservers from the DNS provider.",
                       records=records)
    return Finding("Nameservers", FAIL,
                   "No nameservers found. The domain is not delegated correctly.",
                   "Set the nameservers at the domain registrar to the values your hosting/DNS provider gave.")


def check_mx(domain):
    records = doh_query(domain, "MX")
    if records:
        return Finding("MX record", OK,
                       f"Mail is delivered to: {', '.join(records)}.", records=records)
    return Finding("MX record", FAIL,
                   "No MX record. Incoming email to this domain will bounce.",
                   "Add MX records from the mail provider (cPanel > Email Routing / Zone Editor).")


SPF_LOOKUP_MECHANISMS = ("include:", "a", "mx", "ptr", "exists:", "redirect=")


def count_spf_lookups(spf: str) -> int:
    """Count DNS-lookup mechanisms in an SPF record (RFC 7208 limit is 10).

    This counts the mechanisms written in this record only; nested includes
    add more, so treat the result as a minimum.
    """
    count = 0
    for token in spf.split():
        token = token.lower().lstrip("+-~?")
        if token in ("a", "mx", "ptr") or token.startswith(
            ("include:", "exists:", "redirect=", "a:", "mx:", "ptr:")
        ):
            count += 1
    return count


def check_spf(domain):
    txt = _txt_values(doh_query(domain, "TXT"))
    spf_records = [t for t in txt if t.lower().startswith("v=spf1")]
    if not spf_records:
        return Finding("SPF", FAIL,
                       "No SPF record. Receivers cannot verify who may send mail for this domain; mail may go to spam.",
                       "Add one TXT record starting with v=spf1, using the mail provider's value. "
                       "Example shape: v=spf1 include:_spf.google.com ~all")
    if len(spf_records) > 1:
        return Finding("SPF", FAIL,
                       f"{len(spf_records)} SPF records found. Only one SPF record is allowed; receivers may ignore all of them.",
                       "Merge everything into a single v=spf1 TXT record and delete the extras.",
                       records=spf_records)
    spf = spf_records[0]
    lookups = count_spf_lookups(spf)
    if lookups > 10:
        return Finding("SPF", FAIL,
                       f"SPF uses at least {lookups} DNS lookups. The limit is 10, so SPF evaluation fails (PermError).",
                       "Remove unused include: entries and flatten carefully; keep total lookups at or under 10.",
                       records=[spf])
    if lookups >= 8:
        return Finding("SPF", WARN,
                       f"SPF uses at least {lookups} of the 10 allowed DNS lookups. Adding more senders may break it.",
                       "Remove unused senders before adding new ones.",
                       records=[spf])
    return Finding("SPF", OK,
                   f"SPF record present, at least {lookups} of 10 lookups used.",
                   records=[spf])


def parse_dmarc(record: str) -> dict:
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    return tags


def check_dmarc(domain):
    txt = _txt_values(doh_query(f"_dmarc.{domain}", "TXT"))
    dmarc = [t for t in txt if t.lower().startswith("v=dmarc1")]
    if not dmarc:
        return Finding("DMARC", WARN,
                       "No DMARC record. Anyone can spoof this domain more easily, and you get no reports.",
                       "Add a TXT record at _dmarc with: v=DMARC1; p=none; rua=mailto:you@example.com "
                       "then tighten p= to quarantine/reject after checking reports.")
    tags = parse_dmarc(dmarc[0])
    policy = tags.get("p", "none")
    if policy == "none":
        return Finding("DMARC", WARN,
                       "DMARC is in monitor mode (p=none). Spoofed mail is not blocked yet.",
                       "After 2-4 weeks of clean reports, move to p=quarantine, then p=reject.",
                       records=dmarc)
    return Finding("DMARC", OK,
                   f"DMARC policy is p={policy}. Spoofed mail is handled by receivers.",
                   records=dmarc)


def check_dkim(domain):
    found = []
    for selector in DKIM_SELECTORS:
        txt = _txt_values(doh_query(f"{selector}._domainkey.{domain}", "TXT"))
        for value in txt:
            if "v=dkim1" in value.lower() or "p=" in value.lower():
                found.append(selector)
                break
    if found:
        return Finding("DKIM", OK,
                       f"DKIM key found for selector(s): {', '.join(found)}.",
                       records=found)
    return Finding("DKIM", WARN,
                   "No DKIM key found on common selectors. The real selector may be different, "
                   "or DKIM is not enabled; unsigned mail is more likely to land in spam.",
                   "Enable DKIM in the mail provider / cPanel Email Deliverability, "
                   "and publish the exact selector record it gives.")


def check_caa(domain):
    records = doh_query(domain, "CAA")
    if records:
        return Finding("CAA record", OK,
                       "CAA record controls which certificate authorities may issue SSL for this domain.",
                       records=records)
    return Finding("CAA record", INFO,
                   "No CAA record. Any certificate authority may issue SSL for this domain.",
                   "Optional: add a CAA record naming your SSL provider, e.g. 0 issue \"letsencrypt.org\".")


def check_dnssec(domain):
    records = doh_query(domain, "DNSKEY")
    if records:
        return Finding("DNSSEC", OK,
                       "DNSKEY present; DNSSEC signing is set up at the zone.",
                       records=[f"{len(records)} DNSKEY record(s)"])
    return Finding("DNSSEC", INFO,
                   "No DNSKEY found; DNSSEC is not enabled for this domain.",
                   "Optional: enable DNSSEC at the DNS provider and add the DS record at the registrar. "
                   "Do both steps together or resolution can break.")


def check_ssl(domain, timeout: float = 6.0):
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert()
        not_after = cert.get("notAfter")
        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc)
        days = (expiry - datetime.now(timezone.utc)).days
        if days < 0:
            return Finding("SSL certificate", FAIL,
                           f"SSL certificate expired {-days} day(s) ago ({expiry.date()}). "
                           "Visitors see a security warning.",
                           "Renew/reissue the certificate (cPanel > SSL/TLS Status > Run AutoSSL) "
                           "and confirm the domain points to this server.")
        if days <= 21:
            return Finding("SSL certificate", WARN,
                           f"SSL certificate expires in {days} day(s) ({expiry.date()}).",
                           "Renew now; do not wait for auto-renew on the last day.")
        return Finding("SSL certificate", OK,
                       f"SSL valid, expires {expiry.date()} ({days} days left).")
    except ssl.SSLCertVerificationError as exc:
        return Finding("SSL certificate", FAIL,
                       f"SSL verification failed: {exc.verify_message or exc}.",
                       "Check the certificate matches this exact domain (www vs non-www) "
                       "and that the full chain is installed.")
    except Exception as exc:
        return Finding("SSL certificate", WARN,
                       f"Could not check SSL on port 443: {exc}.",
                       "Confirm the site is reachable over HTTPS and the A record points to the right server.")


ALL_CHECKS = [
    check_ns, check_a, check_aaaa, check_mx,
    check_spf, check_dkim, check_dmarc,
    check_caa, check_dnssec, check_ssl,
]


def run_all(domain: str) -> list:
    findings = []
    for check in ALL_CHECKS:
        try:
            findings.append(check(domain))
        except Exception as exc:
            findings.append(Finding(check.__name__, WARN,
                                    f"Check could not complete: {exc}"))
    return findings
