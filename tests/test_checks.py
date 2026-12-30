import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dnsreport_core.checks import clean_domain, count_spf_lookups, parse_dmarc


class CleanDomainTests(unittest.TestCase):
    def test_plain_domain(self):
        self.assertEqual(clean_domain("Example.COM"), "example.com")

    def test_url_input(self):
        self.assertEqual(
            clean_domain("https://www.example.com/path?x=1"),
            "www.example.com")

    def test_email_input(self):
        self.assertEqual(clean_domain("user@example.com"), "example.com")

    def test_invalid(self):
        with self.assertRaises(ValueError):
            clean_domain("not a domain")


class SpfTests(unittest.TestCase):
    def test_no_lookups(self):
        self.assertEqual(count_spf_lookups("v=spf1 ip4:192.0.2.1 -all"), 0)

    def test_include_and_mx(self):
        spf = "v=spf1 include:_spf.google.com include:sendgrid.net mx ~all"
        self.assertEqual(count_spf_lookups(spf), 3)

    def test_qualifiers(self):
        self.assertEqual(count_spf_lookups("v=spf1 +a -mx ?include:x.example ~all"), 3)


class DmarcTests(unittest.TestCase):
    def test_parse(self):
        tags = parse_dmarc("v=DMARC1; p=reject; rua=mailto:a@example.com")
        self.assertEqual(tags["p"], "reject")
        self.assertEqual(tags["rua"], "mailto:a@example.com")


if __name__ == "__main__":
    unittest.main()
