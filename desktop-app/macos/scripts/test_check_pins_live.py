#!/usr/bin/env python3
"""check_pins_live.py oflayn testlari (tarmoqsiz): manzillar ro'yxati va pin/zanjir baholash qoidasi."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_pins_live as c  # noqa: E402

P = {k: "sha256/" + k * 43 for k in "LIRXY"}
CHAIN = [("subject=CN=demo.example.uz", P["L"], "issuer=C=US, O=Let's Encrypt, CN=YE2"),
         ("subject=C=US, O=Let's Encrypt, CN=YE2", P["I"], "issuer=C=US, O=ISRG, CN=Root YE"),
         ("subject=C=US, O=ISRG, CN=Root YE", P["R"], "issuer=C=US, O=ISRG, CN=ISRG Root X2")]
ANCHOR = ("ISRG Root X2", P["X"])


class Evaluate(unittest.TestCase):
    def test_ca_pins_match(self):
        self.assertEqual(c.evaluate(CHAIN, ANCHOR, [P["I"], P["X"]]), ("ok", ["YE2", "ISRG Root X2"]))

    def test_anchor_only_from_system_store(self):
        self.assertEqual(c.evaluate(CHAIN, ANCHOR, [P["X"], P["Y"]])[0], "ok")
        self.assertEqual(c.evaluate(CHAIN, None, [P["X"], P["Y"]])[0], "mismatch", "anchor topilmasa ildiz pini sanalmaydi")

    def test_leaf_only_warns(self):
        self.assertEqual(c.evaluate(CHAIN, ANCHOR, [P["L"], P["Y"]]), ("leaf_only", ["demo.example.uz"]))
        self.assertEqual(c.evaluate(CHAIN, ANCHOR, [P["L"], P["I"]])[0], "ok")

    def test_mismatch(self):
        self.assertEqual(c.evaluate(CHAIN, ANCHOR, [P["Y"]]), ("mismatch", []))
        self.assertEqual(c.evaluate(CHAIN, ANCHOR, []), ("mismatch", []))


class Targets(unittest.TestCase):
    def test_https_only(self):
        boot = {"base_url": "https://a.uz", "pins": [P["I"]],
                "alt_bases": [{"base_url": "https://b.uz", "tls_pins": [P["X"]]}, {"base_url": "http://10.0.0.1:8090", "tls_pins": []}, "bad"]}
        self.assertEqual(c.targets(boot), [("base_url", "https://a.uz", [P["I"]]), ("alt_bases[0]", "https://b.uz", [P["X"]])])
        self.assertEqual(c.targets({"base_url": "http://10.0.0.1:8090"}), [])

    def test_real_dev_bootstrap_has_targets(self):
        import json
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Resources", "bootstrap.dev.json"), encoding="utf-8") as f:
            t = c.targets(json.load(f))
        self.assertEqual(t[0][0], "base_url")
        self.assertGreaterEqual(len(t[0][2]), 2)


if __name__ == "__main__":
    unittest.main()
