#!/usr/bin/env python3
"""1.1.10: App Store materiallari (docs/APP-STORE.md, docs/app-store/*) va privacy manifest izchilligi (oflayn)."""
import os
import plistlib
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


class Drafts(unittest.TestCase):
    def test_drafts_bilingual_and_marked(self):
        for rel, keys in (("docs/app-store/SUPPORT.md", ["S-1", "S-2", "S-3", "S-4"]),
                          ("docs/app-store/PRIVACY-POLICY.md", ["P-1", "P-2", "P-3", "P-4", "P-5", "P-6", "P-7"])):
            s = read(rel)
            self.assertIn("QORALAMA", s)
            self.assertIn("internetga joylanmagan", s)
            self.assertIn("## O'zbekcha", s)
            self.assertIn("## English", s)
            for k in keys:
                self.assertRegex(s, r"\[OCHIQ SAVOL [^\]]*" + k, rel + " " + k)
                self.assertRegex(s, r"\[OPEN QUESTION [^\]]*" + k, rel + " " + k)
            # tasdiqlanmagan kontakt/domen to'qilmasin: e-pochta, telefon, prod URL yo'q; demo faqat "prod emas" izohida
            self.assertNotRegex(s, r"[\w.+-]+@[\w-]+\.[\w.]+", rel)
            self.assertNotRegex(s, r"\+998", rel)
            for m in re.finditer(r"https?://[^\s)\]`]+", s):
                self.fail(rel + ": tasdiqlanmagan URL: " + m.group(0))
            for line in s.splitlines():
                if "demo.openbudget.uz" in line:
                    self.assertTrue("prod emas" in line or "not prod" in line, line)

    def test_privacy_matches_manifest(self):
        pm = plistlib.loads(read("Resources/PrivacyInfo.xcprivacy").encode())
        types = {d["NSPrivacyCollectedDataType"] for d in pm["NSPrivacyCollectedDataTypes"]}
        self.assertEqual(types, {"NSPrivacyCollectedDataTypeDeviceID", "NSPrivacyCollectedDataTypeOtherDiagnosticData",
                                 "NSPrivacyCollectedDataTypeOtherDataTypes"})
        for d in pm["NSPrivacyCollectedDataTypes"]:
            self.assertFalse(d["NSPrivacyCollectedDataTypeTracking"])
            self.assertEqual(d["NSPrivacyCollectedDataTypePurposes"], ["NSPrivacyCollectedDataTypePurposeAppFunctionality"])
        en = read("docs/app-store/PRIVACY-POLICY.md")
        for needle in ("Device information", "Diagnostics", "Vote confirmation", "No** advertising", "Keychain"):
            self.assertIn(needle, en)

    def test_app_store_doc_covers_review_points(self):
        s = read("docs/APP-STORE.md")
        for needle in ("store_identity_pending", "Login item", "startStaleWatch", "6842790469", "serial_hash", "DeviceCheck",
                       "validation_categories", "os_unsupported", "build 12", "Review'ga **topshirilmagan**", "174"):
            self.assertIn(needle, s)


if __name__ == "__main__":
    unittest.main()
