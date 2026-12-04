#!/usr/bin/env python3
"""scripts/check-release.py testi (Linux/istalgan python3 >= 3.8):  python3 -I scripts/test_check_release.py
Haqiqiy daraxt o'tadi; so'ng vaqtinchalik nusxada har xil buzilish (development entitlement Release'da, OB_DEV, ATS, hardened runtime yo'q, notarizatsiyani
chetlab o'tish...) aniq qoida bilan rad etiladi."""
import importlib.util, os, re, shutil, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
spec = importlib.util.spec_from_file_location("cr", os.path.join(HERE, "check-release.py"))
cr = importlib.util.module_from_spec(spec); spec.loader.exec_module(cr)
FILES = ["project.yml", "Resources/Info.plist", "Resources/Info-Dev.plist", "Resources/ObOvoz.entitlements", "Resources/ObOvoz-Dev.entitlements",
         "Resources/bootstrap.prod.json.example", "Sources/ObMac/BuildConfig.swift", "Sources/ObMac/MacNetwork.swift", "Sources/ObOvozApp/main.swift",
         "scripts/build-mac.sh", "RELEASED-BUILDS.txt"]
with open(os.path.join(ROOT, "project.yml"), encoding="utf-8") as _f:
    BUILD = int(re.search(r'CURRENT_PROJECT_VERSION: "(\d+)"', _f.read()).group(1))  # joriy build (har relizda oshadi)
CUR = 'CURRENT_PROJECT_VERSION: "%d"' % BUILD


class T(unittest.TestCase):
    def tree(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for f in FILES:
            os.makedirs(os.path.dirname(os.path.join(d, f)), exist_ok=True)
            shutil.copy(os.path.join(ROOT, f), os.path.join(d, f))
        return d

    def edit(self, d, rel, old, new, count=1):
        p = os.path.join(d, rel)
        with open(p, encoding="utf-8", newline="") as f: s = f.read()
        self.assertIn(old, s, "test sozlamasi: %r topilmadi" % old)
        with open(p, "w", encoding="utf-8", newline="") as f: f.write(s.replace(old, new, count))

    def bad(self, d, frag, which="all"):
        errs = cr.run(d, which)
        self.assertTrue(any(frag in e for e in errs), "%r kutilgan; xatolar: %r" % (frag, errs))

    def test_build_number_must_grow(self):
        d = self.tree()
        with open(os.path.join(d, "RELEASED-BUILDS.txt"), "a", encoding="utf-8") as f: f.write("%d 1.x 2026-12-10\n" % BUILD)
        self.bad(d, "oxirgi tarqatilgan builddan katta emas")
        self.edit(d, "project.yml", CUR, 'CURRENT_PROJECT_VERSION: "%d"' % (BUILD + 1))
        self.assertFalse(any(e.startswith("build:") for e in cr.run(d, "all")))

    def test_build_number_format_and_ledger(self):
        d = self.tree()
        self.edit(d, "project.yml", CUR, 'CURRENT_PROJECT_VERSION: "1.1"')
        self.bad(d, "musbat butun son emas")
        d = self.tree()
        with open(os.path.join(d, "RELEASED-BUILDS.txt"), "a", encoding="utf-8") as f: f.write("9 1.1.7 2026-12-01\n8 1.1.6 2026-11-30\n")
        self.bad(d, "monoton emas")
        d = self.tree()
        self.edit(d, "Resources/Info.plist", "<string>$(CURRENT_PROJECT_VERSION)</string>", "<string>10</string>")
        self.bad(d, "CFBundleVersion")

    def test_real_tree_ok(self):
        self.assertEqual(cr.run(ROOT, "all"), [])

    def test_release_must_be_production_appattest(self):
        d = self.tree()
        self.edit(d, "Resources/ObOvoz.entitlements", "<string>production</string>", "<string>development</string>")
        self.bad(d, "appattest-environment 'production'", "Release")

    def test_dev_must_not_be_production(self):
        d = self.tree()
        self.edit(d, "Resources/ObOvoz-Dev.entitlements", "<string>development</string>", "<string>production</string>")
        self.bad(d, "appattest-environment 'development'", "Dev")

    def test_release_entitlement_exceptions_rejected(self):
        for k in ("com.apple.security.get-task-allow", "com.apple.security.cs.disable-library-validation", "com.apple.security.app-sandbox",
                  "com.apple.security.cs.allow-jit", "com.apple.security.network.client"):
            d = self.tree()
            self.edit(d, "Resources/ObOvoz.entitlements", "<key>keychain-access-groups</key>", "<key>%s</key><true/>\n\t<key>keychain-access-groups</key>" % k)
            self.bad(d, "entitlement", "Release")

    def test_release_project_settings(self):
        cases = [
            ("ENABLE_HARDENED_RUNTIME: YES", "ENABLE_HARDENED_RUNTIME: NO", "ENABLE_HARDENED_RUNTIME"),
            ('OTHER_CODE_SIGN_FLAGS: "--timestamp --options runtime"', 'OTHER_CODE_SIGN_FLAGS: "--timestamp"', "--options runtime"),
            ("CODE_SIGN_STYLE: Manual", "CODE_SIGN_STYLE: Automatic", "Manual"),
            ("CODE_SIGN_INJECT_BASE_ENTITLEMENTS: NO               # get-task-allow release'da yo'q", "CODE_SIGN_INJECT_BASE_ENTITLEMENTS: YES", "INJECT_BASE_ENTITLEMENTS"),
            ('          SWIFT_ACTIVE_COMPILATION_CONDITIONS: ""\n          INFOPLIST_FILE: Resources/Info.plist', '          SWIFT_ACTIVE_COMPILATION_CONDITIONS: "OB_DEV"\n          INFOPLIST_FILE: Resources/Info.plist', "OB_DEV"),
            ("          CODE_SIGN_ENTITLEMENTS: Resources/ObOvoz.entitlements", "          CODE_SIGN_ENTITLEMENTS: Resources/ObOvoz-Dev.entitlements", "CODE_SIGN_ENTITLEMENTS"),
            ("          INFOPLIST_FILE: Resources/Info.plist", "          INFOPLIST_FILE: Resources/Info-Dev.plist", "INFOPLIST_FILE"),
            ("          OB_BOOTSTRAP_FILE: bootstrap.prod.json", "          OB_BOOTSTRAP_FILE: bootstrap.dev.json", "bootstrap.prod.json"),
            ('          CODE_SIGN_IDENTITY: "Developer ID Application"\n          PROVISIONING_PROFILE_SPECIFIER: ${OB_PROFILE}\n          OB_BOOTSTRAP_FILE: bootstrap.prod.json',
             '          CODE_SIGN_IDENTITY: "Apple Development"\n          PROVISIONING_PROFILE_SPECIFIER: ${OB_PROFILE}\n          OB_BOOTSTRAP_FILE: bootstrap.prod.json', "Developer ID Application"),
            ("  Release: release           # prod", "  Release: debug           # prod", "release' turida"),
        ]
        for old, new, frag in cases:
            d = self.tree()
            self.edit(d, "project.yml", old, new)
            self.bad(d, frag, "Release")

    def test_release_plist_no_ats(self):
        d = self.tree()
        self.edit(d, "Resources/Info.plist", "<key>OBTeamID</key>", "<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>\n\t<key>OBTeamID</key>")
        self.bad(d, "NSAppTransportSecurity", "Release")

    def test_http_sources_guarded(self):
        d = self.tree()
        self.edit(d, "Sources/ObMac/BuildConfig.swift", "allowHTTP: dev, allowHTTPOrigins: dev", "allowHTTP: true, allowHTTPOrigins: true")
        self.bad(d, "prod: !dev, allowHTTP: dev", "Release")
        d = self.tree()
        self.edit(d, "Sources/ObOvozApp/main.swift", "let obDevBuild = false", "let obDevBuild = true")
        self.bad(d, "obDevBuild", "Release")
        d = self.tree()
        self.edit(d, "Resources/bootstrap.prod.json.example", "https://", "http://", 1)
        self.bad(d, "http://", "Release")

    def test_build_script_requirements(self):
        for old, frag in [("EXPECT_ENV=production", "production App Attest"), ("notarytool submit", "notarytool"), ("stapler staple", "stapler"),
                          ("OB_NOTARY_PROFILE shart", "notarizatsiya majburiy"), ("check-release.py", "check-release"),
                          ("Authority=Developer ID Application", "Developer ID imzo")]:
            d = self.tree()
            self.edit(d, "scripts/build-mac.sh", old, "XXX", count=100)
            self.bad(d, frag)
        # Release'da OB_ALLOW_UNNOTARIZED to'sig'i olib tashlansa
        d = self.tree()
        self.edit(d, "scripts/build-mac.sh", 'if [ "$OB_CONFIG" = "Release" ] && [ "${OB_ALLOW_UNNOTARIZED:-0}" = "1" ]; then', 'if false; then')
        self.bad(d, "OB_ALLOW_UNNOTARIZED")

    def test_cli(self):
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "check-release.py"), "--root", ROOT, "Release"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        d = self.tree()
        self.edit(d, "Resources/ObOvoz.entitlements", "<string>production</string>", "<string>development</string>")
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "check-release.py"), "--root", d], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("TEAMID", r.stderr)
        self.assertEqual(subprocess.run([sys.executable, "-I", os.path.join(HERE, "check-release.py"), "bogus"], capture_output=True).returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=1)
