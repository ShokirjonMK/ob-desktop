#!/usr/bin/env python3
"""build_diag.py oflayn testlari: xcodebuild xatolari aniq sababga bog'lanadi, toolchain (Xcode/SDK >= 26) tekshiruvi."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_diag as b  # noqa: E402


class Explain(unittest.TestCase):
    def reasons(self, log):
        return [w for w, _ in b.explain(log)]

    def test_known_messages(self):
        cases = {
            "error: No Accounts: Add a new account in Accounts settings. (in target 'ObOvoz' from project 'ObOvoz')": "Apple hisobi yo'q",
            'error: No Account for Team "V845339WXU".': "Team V845339WXU yo'q",
            "error: Provisioning profile \"Mac Team Provisioning Profile: uz.openbudget.desktop\" doesn't support the App Attest capability.": "App Attest",
            "error: No profiles for 'uz.openbudget.desktop' were found: Xcode couldn't find any Mac App Development provisioning profiles": "provisioning profile topilmadi",
            "error: Your team has no devices from which to generate a provisioning profile.": "qurilmalarida",
            'error: No signing certificate "Mac Development" found': "sertifikati keychain'da yo'q",
            "errSecInternalComponent": "keychain qulflangan",
            'error: Signing for "ObOvoz" requires a development team.': "DEVELOPMENT_TEAM",
            "error: An App ID with Identifier 'uz.openbudget.desktop' is not available.": "boshqa jamoada",
        }
        for log, want in cases.items():
            r = self.reasons(log)
            self.assertTrue(any(want in x for x in r), f"{log} -> {r}")

    def test_multiple_and_unknown(self):
        r = self.reasons("error: No Accounts\nerror: No profiles for 'uz.openbudget.desktop' were found")
        self.assertEqual(len(r), 2)
        self.assertEqual(self.reasons("** BUILD FAILED **\nerror: cannot find 'Foo' in scope"), [])

    def test_no_log_text_echoed(self):
        secret = "tok_ABC123SECRET"
        for why, fix in b.explain(f"error: No Accounts {secret}"):
            self.assertNotIn(secret, why + fix)


class Toolchain(unittest.TestCase):
    def test_ok(self):
        self.assertEqual(b.toolchain_errors("/Applications/Xcode.app/Contents/Developer", "27.2", True), [])
        self.assertEqual(b.toolchain_errors("/Applications/Xcode.app/Contents/Developer", "26.2", True), [], "Xcode 26.2 yetarli")

    def test_errors(self):
        self.assertTrue(b.toolchain_errors("/Library/Developer/CommandLineTools", "27.2", True))
        self.assertTrue(b.toolchain_errors("/Applications/Xcode.app/Contents/Developer", "25.4", True), "macOS 25 SDK juda eski")
        self.assertTrue(b.toolchain_errors("/Applications/Xcode.app/Contents/Developer", "", True))
        self.assertTrue(b.toolchain_errors("/Applications/Xcode.app/Contents/Developer", "27.0", False))


if __name__ == "__main__":
    unittest.main()
