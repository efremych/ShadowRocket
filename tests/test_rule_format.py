import os
from pathlib import Path
import tempfile
import unittest
from scripts.rule_format import parse_rules, decode_rules, render_rules, RuleError
from scripts.rule_sources import Source

class FormatTests(unittest.TestCase):
    def test_domains(self):
        self.assertEqual(parse_rules("example.org\n+.example.net\n# comment\n", "domain"),
                         {"DOMAIN,example.org","DOMAIN-SUFFIX,example.net"})

    def test_unrepresentable_pattern(self):
        for line in ["*.example.org",".example.org","regexp:bad"]:
            with self.subTest(line=line), self.assertRaises(RuleError):
                parse_rules(line, "domain")

    def test_error_page_single_label_rejected(self):
        for line in ["NotFound", "Unauthorized", "faß.de"]:
            with self.subTest(line=line), self.assertRaises(RuleError):
                parse_rules(line, "domain")

    def test_cidrs(self):
        self.assertEqual(parse_rules("192.0.2.0/24\n2001:db8::/32", "ipcidr"),
                         {"IP-CIDR,192.0.2.0/24","IP-CIDR6,2001:db8::/32"})

    def test_invalid_or_empty_input(self):
        for data, kind in [("<html>502</html>","domain"),("# none\n","domain"),
                           ("192.0.2.4/24","ipcidr"),("1.2.3.4/99","ipcidr"),
                           ("IP-CIDR,192.0.2.0/24,no-resolve","ipcidr")]:
            with self.subTest(data=data), self.assertRaises(RuleError):
                parse_rules(data,kind)

    def test_dedup_and_stability(self):
        a=parse_rules("example.org\n+.x.net\nexample.org","domain")
        b=parse_rules("+.x.net\nexample.org","domain")
        self.assertEqual(len(a),2)
        self.assertEqual(render_rules("test",a),render_rules("test",b))
        self.assertIn("DOMAIN-SUFFIX,x.net",render_rules("test",a))

    def test_decoder_failure(self):
        with tempfile.TemporaryDirectory() as d:
            inp=Path(d)/"input.mrs"
            inp.write_bytes(b"not mrs")
            source=Source("x@domain","https://example.org/a","domain","mrs")
            with self.assertRaises(RuleError):
                decode_rules(source,inp,Path("/usr/bin/false"))

    def test_decode_text(self):
        with tempfile.TemporaryDirectory() as d:
            inp=Path(d)/"input.txt"
            inp.write_text("example.org")
            source=Source("x@domain","https://example.org/a","domain","text")
            self.assertEqual(decode_rules(source,inp,Path("/usr/bin/false")),{"DOMAIN,example.org"})

    def test_decoder_contract(self):
        # Fake only the external Mihomo process; validate argument contract and real output parser.
        with tempfile.TemporaryDirectory() as d:
            inp=Path(d)/"input.mrs"
            inp.write_bytes(b"fixture")
            exe=Path(d)/"mihomo"
            exe.write_text('#!/bin/sh\n[ "$1 $2 $3" = "convert-ruleset domain mrs" ] || exit 4\nprintf "+.example.org\\n" > "$5"\n')
            exe.chmod(0o755)
            source=Source("x@domain","https://example.org/a","domain","mrs")
            self.assertEqual(decode_rules(source,inp,exe),{"DOMAIN-SUFFIX,example.org"})
