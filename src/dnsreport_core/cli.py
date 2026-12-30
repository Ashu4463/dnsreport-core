"""Command-line interface: dnsreport example.com [--json] [--lang en|hi|mr]"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .checks import FAIL, OK, WARN, clean_domain, run_all
from .i18n import strings

ICONS = {"ok": "[OK]  ", "warning": "[WARN]", "broken": "[FAIL]", "info": "[INFO]"}


def render_text(domain, findings, lang):
    text = strings(lang)
    lines = [f"{text['title']}: {domain}", "=" * (len(domain) + 12), ""]
    for finding in findings:
        lines.append(f"{ICONS[finding.status]} {finding.check}: {finding.summary}")
        if finding.fix and finding.status in (FAIL, WARN):
            lines.append(f"       {text['fix']}: {finding.fix}")
    counts = {
        "broken": sum(1 for f in findings if f.status == FAIL),
        "warning": sum(1 for f in findings if f.status == WARN),
        "ok": sum(1 for f in findings if f.status == OK),
    }
    lines += ["", text["summary_line"].format(**counts)]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="dnsreport",
        description="Plain-language DNS + email-authentication report. "
                    "No signup, no API key.",
    )
    parser.add_argument("domain", help="Domain to check, e.g. example.com")
    parser.add_argument("--json", action="store_true",
                        help="Output JSON instead of text")
    parser.add_argument("--lang", choices=["en", "hi", "mr"], default="en",
                        help="Report language (headings; full packs coming)")
    parser.add_argument("--version", action="version",
                        version=f"dnsreport-core {__version__}")
    args = parser.parse_args(argv)

    try:
        domain = clean_domain(args.domain)
    except ValueError as exc:
        parser.error(str(exc))

    findings = run_all(domain)

    if args.json:
        print(json.dumps(
            {"domain": domain,
             "findings": [f.to_dict() for f in findings]},
            indent=2, ensure_ascii=False))
    else:
        print(render_text(domain, findings, args.lang))

    # Exit 1 when something is broken, so scripts/CI can gate on it.
    return 1 if any(f.status == FAIL for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
