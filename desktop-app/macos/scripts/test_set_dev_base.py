#!/usr/bin/env python3
"""set_dev_base.py oflayn testlari: alt_bases blokini qayta yozish faylning boshqa qismlariga tegmaydi va idempotent."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import set_dev_base as s  # noqa: E402


class SetDevBase(unittest.TestCase):
    def setUp(self):
        self.text = s.BOOT.read_text()
        self.cur = json.loads(self.text)

    def rewrite(self, url, pins):
        new, n = s.ALT_BLOCK.subn(lambda m: m.group(1) + s.render_alt(url, pins) + m.group(2), self.text, count=1)
        self.assertEqual(n, 1)
        return new

    def test_same_values_are_byte_identical(self):
        a = self.cur["alt_bases"][0]
        self.assertEqual(self.rewrite(a["base_url"], a["tls_pins"]), self.text)

    def test_only_alt_bases_change(self):
        new = json.loads(self.rewrite("https://ob-dev.example.uz", ["sha256/" + "A" * 43]))
        self.assertEqual(new["alt_bases"], [{"base_url": "https://ob-dev.example.uz", "tls_pins": ["sha256/" + "A" * 43]}])
        for k in self.cur:
            if k != "alt_bases":
                self.assertEqual(new[k], self.cur[k], k)

    def test_url_rule(self):
        for ok in ["https://ob-dev.example.uz", "https://a-b.trycloudflare.com"]:
            self.assertIsNotNone(s.URL_RE.fullmatch(ok), ok)
        for bad in ["http://a.uz", "https://a.uz/x", "https://a.uz:8443", "https://A.uz", "https://localhost", "https://a.uz?x=1"]:
            self.assertIsNone(s.URL_RE.fullmatch(bad), bad)


if __name__ == "__main__":
    unittest.main()
