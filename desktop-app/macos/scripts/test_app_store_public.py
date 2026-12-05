#!/usr/bin/env python3
"""1.1.10: App Store uchun ommaviy statik sahifalar (docs/app-store/public/{privacy,support}/index.html), oflayn tekshiruv.

Mustaqil EN/UZ bo'limlar, mobil viewport, tashqi resurs yo'q, ochiq kontaktlar, shaxsiy kontakt yo'q, joy ushlagich yo'q,
saqlash muddatlari spec/PANEL-SETTINGS.md §11 bilan bir xil, joriy yig'ma 1.1.10 (12) va demo konfiguratsiya, va'da/chiqib bo'lgan gaplar yo'q.
"""
import os
import plistlib
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGES = ("docs/app-store/public/privacy/index.html", "docs/app-store/public/support/index.html")
CONTACT_URL = "https://openbudget.uz/portal/connect"


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def sections(html):
    out = {}
    for lang in ("en", "uz"):
        m = re.search(r'<section id="%s" lang="%s">(.*?)</section>' % (lang, lang), html, re.S)
        out[lang] = m.group(1) if m else ""
    return out


def retention():
    """PANEL-SETTINGS §11 jadvali: kalit -> (standart, min, max)."""
    s = read("spec/PANEL-SETTINGS.md")
    part = s[s.index("## 11."):s.index("## 12.")]
    rows = re.findall(r"\| `desktop\.retention\.(\w+)` \| (\d+) \| (\d+)\.\.(\d+) \|", part)
    return {k: (int(d), int(a), int(b)) for k, d, a, b in rows}, part


class PublicPages(unittest.TestCase):
    def test_static_mobile_bilingual(self):
        for rel in PAGES:
            h = read(rel)
            self.assertTrue(h.startswith("<!doctype html>"), rel)
            self.assertIn('<meta charset="utf-8">', h)
            self.assertIn('name="viewport" content="width=device-width, initial-scale=1"', h)
            sec = sections(h)
            for lang, body in sec.items():
                self.assertGreater(len(body), 2000, "%s: %s bo'limi mustaqil va to'liq" % (rel, lang))
                self.assertIn(CONTACT_URL, body, (rel, lang))
                self.assertIn("tel:+998712035050", body, (rel, lang))
                self.assertIn("+998 (71) 203-50-50", body, (rel, lang))
                for ext in ("01116", "01117", "Davron Bazarov", "1.1.10 (12)", "https://demo.openbudget.uz"):
                    self.assertIn(ext, body, (rel, lang, ext))
            self.assertIn("2026-12-05", h, rel)
            self.assertIn("5 December 2026", sec["en"], rel)
            self.assertIn("2026-yil 5-dekabr", sec["uz"], rel)

    def test_no_external_resources(self):
        for rel in PAGES:
            h = read(rel)
            for bad in ("<script", "<link", "<iframe", "<img", "@import", "url(", " src="):
                self.assertNotIn(bad, h.lower(), (rel, bad))
            for href in re.findall(r'href="([^"]+)"', h):
                ok = href.startswith("#") or href.startswith("../") or href.startswith("tel:") or href == CONTACT_URL
                self.assertTrue(ok, (rel, href))

    def test_no_private_contacts_or_placeholders(self):
        for rel in PAGES:
            h = read(rel)
            self.assertIsNone(re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", h), "%s: e-pochta yo'q (shaxsiy Review kontakti ishlatilmaydi)" % rel)
            for bad in ("mailto:", "gmail", "OPEN QUESTION", "OCHIQ SAVOL", "TODO", "[P-", "[S-"):
                self.assertNotIn(bad, h, (rel, bad))

    def test_no_released_or_promised_wording(self):
        """1.1.10 (12) release candidate, do'konga chiqmagan: 'App Store'dagi versiya' va keyingi yangilanish va'dasi yo'q."""
        for rel in PAGES:
            h = read(rel)
            for bad in ("from the Mac App Store</strong>", "later App Store update", "will be turned on", "will be enabled",
                        "Mac App Storeʼdagi 1.1.10", "keyingi App Store yangilanish", "yoqiladi."):
                self.assertNotIn(bad, h, (rel, bad))
            self.assertIn("release candidate", h, rel)

    def test_retention_matches_panel_settings(self):
        r, part = retention()
        self.assertEqual(set(r), {"lan_ip_days", "public_ip_days", "inventory_days", "downloads_days", "sessions_days"})
        self.assertIn("Registr qatori va jurnali o'zgarmas (muddatsiz)", part)
        sec = sections(read(PAGES[0]))
        for lang, unit, forever in (("en", "days", "No time limit"), ("uz", "kun", "Muddatsiz")):
            cells = re.findall(r"<td>(\d+) %s \((\d+)–(\d+)\)</td>" % unit, sec[lang])
            got = sorted((int(d), int(a), int(b)) for d, a, b in cells)
            self.assertEqual(got, sorted(r.values()), lang)
            self.assertIn("<td>%s</td>" % forever, sec[lang], lang)

    def test_privacy_matches_manifest_and_flow(self):
        man = plistlib.loads(read("Resources/PrivacyInfo.xcprivacy").encode())
        self.assertFalse(man["NSPrivacyTracking"])
        types = {d["NSPrivacyCollectedDataType"] for d in man["NSPrivacyCollectedDataTypes"]}
        self.assertEqual(types, {"NSPrivacyCollectedDataTypeDeviceID", "NSPrivacyCollectedDataTypeOtherDiagnosticData",
                                 "NSPrivacyCollectedDataTypeOtherDataTypes"})
        sec = sections(read(PAGES[0]))
        for needle in ("no tracking", "Device ID", "Diagnostics (optional)", "Vote confirmation", "Account linking", "App Attest",
                       "Keychain", "127.0.0.1", "sends nothing", "DK-CFG-1"):
            self.assertIn(needle, sec["en"], needle)
        for needle in ("Kuzatuv (tracking) yoʻq", "Qurilma identifikatori", "Diagnostika (ixtiyoriy)", "Ovoz tasdigʻi", "Hisobni ulash",
                       "App Attest", "Keychain", "127.0.0.1", "hech narsa yubormaydi", "DK-CFG-1"):
            self.assertIn(needle, sec["uz"], needle)
        # Store yig'masi fail-closed (gate dvigatel, Keychain va lokal portdan oldin): sahifa shuni aytadi
        main = read("Sources/ObOvozApp/main.swift")
        self.assertLess(main.index("AppStoreChannel.gate("), main.index("LocalListener("))

    def test_support_update_path_matches_menu(self):
        strings = read("Sources/ObCore/Strings110.swift")
        self.assertIn('"store_auto_update": "Automatic updates: App Store > Settings > Automatic Updates"', strings)
        sec = sections(read(PAGES[1]))
        for lang in ("en", "uz"):
            self.assertIn("App Store &gt; Settings", sec[lang], lang)
            self.assertIn("Automatic Updates", sec[lang], lang)
            for dk in ("DK-RUN-1", "DK-CFG-1", "DK-NET-", "DK-TIME-1", "DK-OS-1", "DK-VER-1"):
                self.assertIn(dk, sec[lang], (lang, dk))
            self.assertIn("Login Items", sec[lang], lang)


if __name__ == "__main__":
    unittest.main(verbosity=1)
