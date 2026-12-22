from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import hashlib
import yaml
from scripts.build_rules import compatibility_ads, assemble, validate_counts, build, BuildError

class BuildTests(unittest.TestCase):
    def test_full_and_compat_ads(self):
        full={"DOMAIN-SUFFIX,example.org","DOMAIN,notexample.org","DOMAIN,a.example.net","DOMAIN,a.example.com"}
        exceptions={"DOMAIN,allow.example.org","DOMAIN-SUFFIX,example.net","DOMAIN,other.example.com"}
        compat, collisions=compatibility_ads(full,exceptions)
        self.assertEqual(full,{"DOMAIN-SUFFIX,example.org","DOMAIN,notexample.org","DOMAIN,a.example.net","DOMAIN,a.example.com"})
        self.assertEqual(compat,{"DOMAIN,notexample.org","DOMAIN,a.example.com"})
        self.assertIn("DOMAIN-SUFFIX,example.org",collisions)

    def test_cdn_merge(self):
        m={"outputs":{"a":["a@domain"],"b":["b@ipcidr"],
           "adlist_full":["ad@domain"],"exclude_ads":["e@domain"]},
           "cdn":["a","b"],"asn":[39572]}
        raw={"a@domain":{"DOMAIN,a.org"},"b@ipcidr":{"IP-CIDR,192.0.2.0/24"},
             "ad@domain":{"DOMAIN,ad.org"},"e@domain":{"DOMAIN,allow.org"}}
        result, _=assemble(m,raw)
        self.assertEqual(result["cdn_merged"],{"DOMAIN,a.org","IP-CIDR,192.0.2.0/24","IP-ASN,39572"})

    def test_per_source_drop(self):
        with self.assertRaises(BuildError):
            validate_counts({"a@domain":74,"b@domain":1000},{"a@domain":100,"b@domain":100},.25)
        self.assertTrue(validate_counts({"a@domain":74},{"a@domain":100},.25,True))
        self.assertFalse(validate_counts({"a@domain":75},{"a@domain":100},.25))

    def test_all_outputs(self):
        m=yaml.safe_load(Path("scripts/rules-map.yaml").read_text())
        raw={k:{"DOMAIN,ad.org"} if k.endswith("@domain") else {"IP-CIDR,192.0.2.0/24"}
             for keys in m["outputs"].values() for k in keys}
        raw["exclude_ads@domain"]={"DOMAIN,allow.org"}
        result,_=assemble(m,raw)
        self.assertEqual(set(result),set(m["outputs"])|{"adlist","cdn_merged"})
        self.assertIn("leaseweb",result)
        self.assertIn("ru",result)

    def _fixture(self, d):
        d=Path(d)
        stash=d/"stash.yaml"; mapping=d/"map.yaml"; baseline=d/"rules"
        baseline.mkdir()
        (baseline/"adlist.list").write_text("DOMAIN,old.example.org\n")
        stash.write_text(yaml.safe_dump({"rule-providers":{k:{"behavior":"domain","format":"text",
          "url":f"https://example.org/{v}"} for k,v in [("a@domain","a"),("e@domain","e")]}}))
        mapping.write_text(yaml.safe_dump({"outputs":{"adlist_full":["a@domain"],"exclude_ads":["e@domain"]},
             "cdn":["adlist_full"],"asn":[39572]}))
        return stash,mapping,baseline

    def _download(self,url,path):
        data=b"ad.example.org\n" if url.endswith("/a") else b"allow.example.org\n"
        path.write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def test_no_partial_result(self):
        with tempfile.TemporaryDirectory() as d:
            stash,mapping,baseline=self._fixture(d)
            out=Path(d)/"candidate"
            def fail_second(url,path):
                if url.endswith("/e"): raise BuildError("failed")
                return self._download(url,path)
            with patch("scripts.build_rules.fetch_https",side_effect=fail_second),self.assertRaises(BuildError):
                build(stash,mapping,baseline,out,Path("/usr/bin/false"))
            self.assertFalse(out.exists())
            self.assertEqual((baseline/"adlist.list").read_text(),"DOMAIN,old.example.org\n")

    def test_deterministic_and_first_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            stash,mapping,baseline=self._fixture(d)
            a,b=Path(d)/"a",Path(d)/"b"
            with patch("scripts.build_rules.fetch_https",side_effect=self._download):
                report=build(stash,mapping,baseline,a,Path("/usr/bin/false"))
                build(stash,mapping,baseline,b,Path("/usr/bin/false"))
            self.assertFalse(report["verified_source_baseline"])
            self.assertEqual((a/"rules/adlist.list").read_bytes(),(b/"rules/adlist.list").read_bytes())
            self.assertTrue((a/"source-counts.json").exists())
            self.assertTrue((a/"report.json").exists())
