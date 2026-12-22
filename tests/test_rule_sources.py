import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from scripts.rule_sources import load_sources, validate_url, public_addresses, fetch_https, SourceError

MAP = """outputs:
  sample: [sample@domain]
independent:
  local@ipcidr:
    url: https://raw.githubusercontent.com/a/b/main/ips.txt
    behavior: ipcidr
    format: text
"""
STASH = """anchors:
  domain: &domain {behavior: domain, format: mrs, type: http}
rule-providers:
  sample@domain: {<<: *domain, url: 'https://github.com/a/b/releases/latest/download/sample.mrs'}
"""
class SourcesTests(unittest.TestCase):
    def test_anchor_and_url_change(self):
        a = load_sources(STASH, MAP)
        b = load_sources(STASH.replace('github.com/a/b', 'github.com/c/d'), MAP)
        self.assertEqual(a['sample@domain'].format, 'mrs')
        self.assertEqual(b['sample@domain'].url, 'https://github.com/c/d/releases/latest/download/sample.mrs')
        self.assertEqual(b['local@ipcidr'].behavior, 'ipcidr')

    def test_missing_key(self):
        with self.assertRaises(SourceError):
            load_sources(STASH.replace('sample@domain:', 'other@domain:'), MAP)

    def test_wrong_type(self):
        with self.assertRaises(SourceError):
            load_sources(STASH.replace('behavior: domain', 'behavior: classical'), MAP)

    def test_invalid_urls(self):
        for url in ['http://example.org/a','https://user:pw@example.org/a','https://localhost/a',
                    'https://127.0.0.1/a','https://[::1]/a','https://example.org:8443/a',
                    'https://example.org/a?token=secret']:
            with self.subTest(url=url), self.assertRaises(SourceError):
                validate_url(url)

    def test_private_dns(self):
        with patch('scripts.rule_sources.socket.getaddrinfo', return_value=[(2,1,6,'',('10.0.0.1',443))]):
            with self.assertRaises(SourceError):
                public_addresses('example.org')

    def test_redirect_to_private_is_rejected(self):
        with self.assertRaises(SourceError):
            validate_url('https://169.254.169.254/a', redirect=True)

    def test_empty_http_failure(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'data'
            with patch('scripts.rule_sources._request', return_value=(200, {}, [b''])):
                with self.assertRaises(SourceError):
                    fetch_https('https://example.org/a', p)
            self.assertFalse(p.exists())

    def test_http_failure(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'data'
            with patch('scripts.rule_sources._request', return_value=(404, {}, [b'not found'])):
                with self.assertRaises(SourceError):
                    fetch_https('https://example.org/a', p)
            self.assertFalse(p.exists())

    def test_byte_limit(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'data'
            with patch('scripts.rule_sources._request', return_value=(200, {}, [b'12345'])):
                with self.assertRaises(SourceError):
                    fetch_https('https://example.org/a', p, max_bytes=4)
            self.assertFalse(p.exists())

    def test_fetch_digest(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'data'
            with patch('scripts.rule_sources._request', return_value=(200, {}, [b'abc'])):
                self.assertEqual(fetch_https('https://example.org/a', p),
                    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
            self.assertEqual(p.read_bytes(), b'abc')
