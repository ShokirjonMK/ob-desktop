#!/usr/bin/env python3
"""set_dev_base.py oflayn testlari: alt_bases blokini qayta yozish faylning boshqa qismlariga tegmaydi va idempotent."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import set_dev_base as s  # noqa: E402


class SetDevBase(unittest.TestCase):
    # 1.1.10: haqiqiy bootstrap.dev.json da alt_bases yo'q (demo bosqichi), shuning uchun blok formati sintetik faylda tekshiriladi
    TEXT = """{
  "profile": "dev",
  "base_url": "https://demo.example.uz",
  "pins": ["sha256/%s", "sha256/%s"],
  "alt_bases": [
    {
      "base_url": "https://t.example.uz",
      "tls_pins": [
        "sha256/%s"
      ]
    },
    {
      "base_url": "http://10.0.0.5:8090",
      "tls_pins": []
    }
  ],
  "channel": "stable"
}
""" % ("C" * 43, "D" * 43, "E" * 43)

    def setUp(self):
        self.text = self.TEXT
        self.cur = json.loads(self.text)

    def rewrite(self, url, pins):
        rest = self.cur["alt_bases"][1:]
        new, n = s.ALT_BLOCK.subn(lambda m: m.group(1) + s.render_alt(url, pins, rest) + m.group(2), self.text, count=1)
        self.assertEqual(n, 1)
        return new

    def test_same_values_are_byte_identical(self):
        a = self.cur["alt_bases"][0]
        self.assertEqual(self.rewrite(a["base_url"], a["tls_pins"]), self.text)

    def test_only_alt_bases_change(self):
        new = json.loads(self.rewrite("https://ob-dev.example.uz", ["sha256/" + "A" * 43]))
        self.assertEqual(new["alt_bases"][0], {"base_url": "https://ob-dev.example.uz", "tls_pins": ["sha256/" + "A" * 43]})
        self.assertEqual(new["alt_bases"][1:], self.cur["alt_bases"][1:], "1.1.9: alt_bases[1:] (LAN zaxira) saqlanadi")
        for k in self.cur:
            if k != "alt_bases":
                self.assertEqual(new[k], self.cur[k], k)

    def test_rest_entries_rendered(self):
        rest = [{"base_url": "http://10.0.0.5:8090", "tls_pins": []}, {"base_url": "https://b.example.uz", "tls_pins": ["sha256/" + "B" * 43]}]
        out = json.loads(s.render_alt("https://a.example.uz", ["sha256/" + "A" * 43], rest))
        self.assertEqual(out, [{"base_url": "https://a.example.uz", "tls_pins": ["sha256/" + "A" * 43]}] + rest)

    def test_refuses_when_demo_only(self):
        self.assertNotIn("alt_bases", json.loads(s.BOOT.read_text()), "demo bosqichi: haqiqiy dev bootstrap'da alt_bases yo'q")
        self.assertEqual(s.main(["set_dev_base.py", "https://ob-dev.example.uz", "--dry-run"]), 1, "tunnel qo'shilmaydi")

    def test_url_rule(self):
        for ok in ["https://ob-dev.example.uz", "https://a-b.trycloudflare.com"]:
            self.assertIsNotNone(s.URL_RE.fullmatch(ok), ok)
        for bad in ["http://a.uz", "https://a.uz/x", "https://a.uz:8443", "https://A.uz", "https://localhost", "https://a.uz?x=1"]:
            self.assertIsNone(s.URL_RE.fullmatch(bad), bad)


class RootPins(unittest.TestCase):
    """MAC-JAVOBLAR-2 §5: yangi CA'ga o'tishda kamida 2 ta turli ildiz pin, kamida bittasi zanjirga bog'langan."""
    A = ("SSL.com TLS ECC Root CA 2022", "sha256/" + "A" * 43)
    B = ("GTS Root R4", "sha256/" + "B" * 43)
    chain = {"example.com", "Cloudflare TLS Issuing ECC CA 3", "SSL.com TLS ECC Root CA 2022"}

    def test_two_roots_one_anchored(self):
        pins, err = s.choose_root_pins(self.chain, [self.A, self.B])
        self.assertIsNone(err)
        self.assertEqual(pins, [self.A[1], self.B[1]])

    def test_single_root_refused(self):
        self.assertIsNotNone(s.choose_root_pins(self.chain, [self.A])[1])
        self.assertIsNotNone(s.choose_root_pins(self.chain, [self.A, ("dup", self.A[1])])[1], "bir xil pin ikki marta = bitta")

    def test_unanchored_refused(self):
        self.assertIsNotNone(s.choose_root_pins(self.chain, [self.B, ("ISRG Root X1", "sha256/" + "C" * 43)])[1])

    def test_cn(self):
        self.assertEqual(s.cn("subject=C=US, O=Google Trust Services, CN=WE1"), "WE1")
        self.assertEqual(s.cn("issuer=C=US, O=X, CN=GTS Root R4"), "GTS Root R4")


if __name__ == "__main__":
    unittest.main()
