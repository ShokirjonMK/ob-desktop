#!/usr/bin/env python3
"""scripts/check-release.py testi (Linux/istalgan python3 >= 3.8):  python3 -I scripts/test_check_release.py
Haqiqiy daraxt o'tadi; so'ng vaqtinchalik nusxada har xil buzilish (development entitlement Release'da, OB_DEV, ATS, hardened runtime yo'q, notarizatsiyani
chetlab o'tish...) aniq qoida bilan rad etiladi."""
import importlib.util
import json, os, re, shutil, subprocess, sys, tempfile, unittest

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
        # 1.1.10: AppStore va umumiy qoidalar (login item, ikonka, privacy manifest) butun manba va resurslarni o'qiydi
        for sub in ("Sources", "Resources"):
            shutil.copytree(os.path.join(ROOT, sub), os.path.join(d, sub), dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("bootstrap.prod.json"))
        shutil.copy(os.path.join(ROOT, "scripts/build-appstore.sh"), os.path.join(d, "scripts/build-appstore.sh"))
        shutil.copytree(os.path.join(ROOT, "spec/test-vectors"), os.path.join(d, "spec/test-vectors"))  # CRYPTO-v2 3.5.7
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
        self.assertEqual(cr.run(ROOT, "AppStore"), [])
        self.assertEqual(cr.run(self.tree(), "all"), [], "vaqtinchalik nusxa ham toza bo'lishi shart")

    # 1.1.10: Mac App Store konfiguratsiyasi
    def test_appstore_config_rules(self):
        cases = [
            ("project.yml", 'CODE_SIGN_IDENTITY: "Apple Distribution"', 'CODE_SIGN_IDENTITY: "Developer ID Application"', "CODE_SIGN_IDENTITY = Apple Distribution"),
            ("project.yml", "          ENABLE_APP_SANDBOX: YES\n", "          ENABLE_APP_SANDBOX: NO\n", "ENABLE_APP_SANDBOX = YES"),
            ("project.yml", 'SWIFT_ACTIVE_COMPILATION_CONDITIONS: "OB_MAS"', 'SWIFT_ACTIVE_COMPILATION_CONDITIONS: "OB_MAS OB_DEV"', "aynan OB_MAS"),
            ("project.yml", "PRODUCT_BUNDLE_IDENTIFIER: uz.openbudget.desktop   # qat'iy", "PRODUCT_BUNDLE_IDENTIFIER: uz.openbudget.desktop.mas   # qat'iy", "PRODUCT_BUNDLE_IDENTIFIER"),
            ("project.yml", 'MACOSX_DEPLOYMENT_TARGET: "27.0"', 'MACOSX_DEPLOYMENT_TARGET: "14.0"', "MACOSX_DEPLOYMENT_TARGET = 27.0"),
            ("project.yml", "    archive:\n      config: AppStore", "    archive:\n      config: Release", "Organizer Release'ni tanlamasin"),
            ("Resources/ObOvoz-AppStore.entitlements", "<key>com.apple.security.network.client</key><true/>",
             "<key>com.apple.security.network.client</key><true/>\n\t<key>com.apple.security.files.user-selected.read-write</key><true/>", "minimal to'plam"),
            ("Resources/ObOvoz-AppStore.entitlements", "<string>production</string>", "<string>development</string>", "minimal to'plam"),
            ("Sources/ObCore/AppStoreChannel.swift", "identityContractConfirmed = true", "identityContractConfirmed = false", "§4.7"),
            ("Sources/ObCore/AppStoreChannel.swift", 'appID = "6842790469"', 'appID = "1"', "6842790469"),
            ("Sources/ObOvozApp/main.swift", "storeChannel: obMasBuild", "storeChannel: false", "updatePage = Store"),
            ("scripts/build-appstore.sh", "<key>destination</key><string>export</string>", "<key>destination</key><string>upload</string>", "yuklash"),
            ("Sources/ObOvozApp/main.swift", "#if !OB_MAS\n// `ObOvoz --uninstall`", "// `ObOvoz --uninstall`", "#if !OB_MAS"),
            ("scripts/build-appstore.sh", '"$APP" --identity app-store --env production', '"$APP" --identity developer-id --env production', "verify_signed_app app-store"),
        ]
        for rel, old, new, frag in cases:
            d = self.tree()
            self.edit(d, rel, old, new)
            self.bad(d, frag, "AppStore")

    def test_store_rejects_server_entitlement(self):
        d = self.tree()
        self.edit(d, "Resources/ObOvoz-AppStore.entitlements", "</dict>",
                  "<key>com.apple.security.network.server</key><true/></dict>")
        self.bad(d, "minimal to'plam", "AppStore")

    def test_appstore_does_not_touch_release_dev(self):
        d = self.tree()
        self.edit(d, "project.yml", 'CODE_SIGN_IDENTITY: "Apple Distribution"', 'CODE_SIGN_IDENTITY: "Developer ID Application"')
        self.assertEqual([e for e in cr.run(d, "Release") + cr.run(d, "Dev") if not e.startswith("AppStore")], [])

    def test_common_login_item_icon_privacy(self):
        d = self.tree()
        self.edit(d, "Sources/ObOvozApp/main.swift", "LoginItem.applyOnLaunch()", "LoginItem.ensureEnabled()")
        self.bad(d, "applyOnLaunch", "Dev")
        d = self.tree()
        self.edit(d, "Sources/ObMac/StatusMenu.swift", "case .register: try SMAppService.mainApp.register()", "case .register: try? SMAppService.mainApp.register()")
        self.bad(d, "xato jim yutilmaydi", "Release")
        d = self.tree()
        self.edit(d, "Resources/PrivacyInfo.xcprivacy", "<key>NSPrivacyTracking</key><false/>", "<key>NSPrivacyTracking</key><true/>")
        self.bad(d, "NSPrivacyTracking", "Release")
        d = self.tree()
        os.remove(os.path.join(d, "Resources/Assets.xcassets/AppIcon.appiconset/Contents.json"))
        self.bad(d, "AppIcon", "Release")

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

    def test_final_rejects_test_vector_keys_by_bytes(self):
        """CRYPTO-v2 3.5.7: kid nomi 'toza' bo'lsa ham, kalit baytlari test-vectors'dagiga teng bo'lsa prod build to'xtaydi (Release va Store --final)."""
        cr = os.path.join(HERE, "check-release.py")
        def run(d, *a): return subprocess.run([sys.executable, "-I", cr, "--root", d, *a], capture_output=True, text=True)
        d = self.tree()
        kc = json.load(open(os.path.join(d, "spec/test-vectors/v2-kcert.json")))
        test_pub = kc["roots"]["prod"][0]["pub"]
        prod = {"profile": "prod", "base_url": "https://openbudget.uz", "pins": ["x"], "srv_keys": {"dk-srv-1": test_pub}, "rel_keys": {"dk-rel-1": "b"}, "local_origins": ["https://openbudget.uz"], "channel": "stable"}
        with open(os.path.join(d, "Resources/bootstrap.prod.json"), "w") as f: json.dump(prod, f)
        for a in (("AppStore", "--final"), ("Release",)):
            r = run(d, *a); self.assertEqual(r.returncode, 1, a); self.assertIn("3.5.7", r.stderr); self.assertIn("dk-srv-1", r.stderr)
            self.assertNotIn(test_pub, r.stderr)
        prod["srv_keys"] = {"dk-srv-1": "j" * 43}
        with open(os.path.join(d, "Resources/bootstrap.prod.json"), "w") as f: json.dump(prod, f)
        self.assertEqual(run(d, "AppStore", "--final").returncode, 0)
        shutil.rmtree(os.path.join(d, "spec/test-vectors"))
        r = run(d, "AppStore", "--final"); self.assertEqual(r.returncode, 1); self.assertIn("fail-closed", r.stderr)

    def test_final_rejects_dev_and_test_update_roots(self):
        """CRYPTO-v2 3.5.7: prod/Store final bootstrap'da update.roots MKdev-* yoki test-vectors ROOT kaliti baytlari bo'lsa build to'xtaydi."""
        cr = os.path.join(HERE, "check-release.py")
        def run(d, *a): return subprocess.run([sys.executable, "-I", cr, "--root", d, *a], capture_output=True, text=True)
        d = self.tree()
        with open(os.path.join(d, "spec/test-vectors/v2-kcert.json")) as f: kc = json.load(f)
        test_pub = kc["roots"]["prod"][0]["pub"]
        prod = {"profile": "prod", "base_url": "https://openbudget.uz", "pins": ["x"], "srv_keys": {"dk-srv-1": "a" * 43}, "rel_keys": {"dk-rel-1": "b" * 43},
                "local_origins": ["https://openbudget.uz"], "channel": "stable",
                "update": {"enabled": True, "roots": [{"kid": "MKdev-root-2026", "pub": "c" * 43}], "signers": ["V845339WXU"]}}
        def put(): 
            with open(os.path.join(d, "Resources/bootstrap.prod.json"), "w") as f: json.dump(prod, f)
        put(); r = run(d, "AppStore", "--final"); self.assertEqual(r.returncode, 1); self.assertIn("MKdev-root-2026", r.stderr)
        prod["update"]["roots"] = [{"kid": "ShokirjonMK-root-2026", "pub": test_pub}]; put()
        r = run(d, "AppStore", "--final"); self.assertEqual(r.returncode, 1); self.assertIn("3.5.7", r.stderr); self.assertNotIn(test_pub, r.stderr)
        prod["update"]["roots"] = [{"kid": "ShokirjonMK-root-2026", "pub": "d" * 43}]; put()
        self.assertEqual(run(d, "AppStore", "--final").returncode, 0, run(d, "AppStore", "--final").stderr)

    def test_final_blocks_renamed_demo_material(self):
        d = self.tree()
        with open(os.path.join(d, "Resources/bootstrap.prod-demo.json")) as f:
            demo = json.load(f)
        doc = dict(demo, profile="prod",
                   srv_keys={"dk-srv-1": next(iter(demo["srv_keys"].values()))},
                   rel_keys={"dk-rel-1": next(iter(demo["rel_keys"].values()))},
                   update={"roots": [{"kid": "ShokirjonMK-root-2026", "pub": demo["update"]["roots"][0]["pub"]}]})
        path = os.path.join(d, "Resources/bootstrap.prod.json")
        with open(path, "w") as f:
            json.dump(doc, f)
        self.assertTrue(any("demo kaliti" in e for e in cr.run(d, "AppStore", final=True)))
        doc["profile"] = "prod-demo"
        with open(path, "w") as f:
            json.dump(doc, f)
        self.assertTrue(any("profile=prod" in e for e in cr.run(d, "AppStore", final=True)))

    def test_final_store_rejects_dev_kids(self):
        """Store'ga yuborish (--final): demo bootstrap (-dev kalit) rad; prod bootstrap -dev'siz bo'lsa o'tadi. Release'da ham -dev kalit rad."""
        cr = os.path.join(HERE, "check-release.py")
        def run(d, *a): return subprocess.run([sys.executable, "-I", cr, "--root", d, *a], capture_output=True, text=True)
        d = self.tree()
        r = run(d, "AppStore", "--final")
        self.assertEqual(r.returncode, 1)
        self.assertIn("bootstrap.prod.json yo'q", r.stderr)
        prod = {"profile": "prod", "base_url": "https://openbudget.uz", "pins": ["x"], "srv_keys": {"dk-srv-1": "a"}, "rel_keys": {"dk-rel-1": "b"}, "local_origins": ["https://openbudget.uz"], "channel": "stable"}
        with open(os.path.join(d, "Resources/bootstrap.prod.json"), "w") as f: json.dump(prod, f)
        self.assertEqual(run(d, "AppStore", "--final").returncode, 0, run(d, "AppStore", "--final").stderr)
        prod["srv_keys"] = {"dk-srv-1-dev": "a"}
        with open(os.path.join(d, "Resources/bootstrap.prod.json"), "w") as f: json.dump(prod, f)
        r = run(d, "AppStore", "--final"); self.assertEqual(r.returncode, 1); self.assertIn("-dev", r.stderr)
        r = run(d, "Release"); self.assertEqual(r.returncode, 1); self.assertIn("-dev", r.stderr)
        self.assertEqual(subprocess.run([sys.executable, "-I", cr, "--root", ROOT, "Release", "--final"], capture_output=True).returncode, 2)

    def test_demo_release_exception(self):
        """Demo istisnosi (egasi qarori 2026-12-16): Release'da -dev kalit FAQAT base_url=demo, local_origins=[demo], alt_bases yo'q bo'lsa ogohlantirish bilan o'tadi.
        Boshqa domen/origin/alt_bases = rad. AppStore --final istisnosiz qat'iy; spec TEST kalitlari (3.5.7) har doim rad."""
        cr = os.path.join(HERE, "check-release.py")
        def run(d, *a): return subprocess.run([sys.executable, "-I", cr, "--root", d, *a], capture_output=True, text=True)
        demo = "https://demo.openbudget.uz"
        d = self.tree()
        def put(**over):
            b = {"profile": "prod-demo", "base_url": demo, "pins": ["x"], "srv_keys": {"dk-srv-1-dev": "a" * 43}, "rel_keys": {"dk-rel-1-dev": "b" * 43},
                 "local_origins": [demo], "channel": "stable",
                 "update": {"enabled": True, "roots": [{"kid": "MKdev-root-2026", "pub": "c" * 43}], "signers": ["V845339WXU"]}}
            b.update(over)
            with open(os.path.join(d, "Resources/bootstrap.prod.json"), "w") as f: json.dump(b, f)
        put(); r = run(d, "Release")
        self.assertEqual(r.returncode, 0, r.stderr); self.assertIn("DEMO Release: -dev kalitlar", r.stderr)
        put(base_url="https://openbudget.uz", local_origins=["https://openbudget.uz"])
        r = run(d, "Release"); self.assertEqual(r.returncode, 1); self.assertIn("-dev", r.stderr)
        put(alt_bases=[{"base_url": "https://x.example", "tls_pins": ["y"]}])
        r = run(d, "Release"); self.assertEqual(r.returncode, 1); self.assertIn("-dev", r.stderr)
        put(local_origins=[demo, "https://openbudget.uz"])
        r = run(d, "Release"); self.assertEqual(r.returncode, 1); self.assertIn("-dev", r.stderr)
        put(); r = run(d, "AppStore", "--final"); self.assertEqual(r.returncode, 1); self.assertIn("-dev", r.stderr)
        with open(os.path.join(d, "spec/test-vectors/v2-kcert.json")) as f: test_pub = json.load(f)["roots"]["prod"][0]["pub"]
        put(update={"enabled": True, "roots": [{"kid": "ShokirjonMK-root-2026", "pub": test_pub}], "signers": ["V845339WXU"]})
        r = run(d, "Release"); self.assertEqual(r.returncode, 1); self.assertIn("3.5.7", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=1)
