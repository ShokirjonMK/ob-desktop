#!/usr/bin/env python3
"""verify_signed_app.py oflayn testlari (Mac/sertifikat kerak emas): imzo, entitlement va profil tekshiruvi strukturaviy, regressiyalar bilan.
Regressiya: eski build-dev-signed.sh `grep -q "$TEAM.$BUNDLE"` keychain guruhini matn bo'yicha qidirardi — boshqa qiymat ichidagi satr ham o'tardi."""
import datetime
import os
import plistlib
import sys
import unittest
from unittest.mock import patch
from pathlib import Path
import tempfile
import hashlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify_signed_app as v  # noqa: E402

GROUP = f"{v.TEAM}.{v.BUNDLE}"
NOW = datetime.datetime(2026, 12, 3, tzinfo=datetime.timezone.utc)
LEAF = b"leaf-der"
UDID = "00008132-000A00000000001E"

SIGINFO = f"""Executable=/x/ObOvoz.app/Contents/MacOS/ObOvoz
Identifier={v.BUNDLE}
Format=app bundle with Mach-O thin (arm64)
CodeDirectory v=20500 size=9000 flags=0x10000(runtime) hashes=270+7 location=embedded
Signature size=4790
Authority=Apple Development: Dev Person (ABCDE12345)
Authority=Apple Worldwide Developer Relations Certification Authority
Authority=Apple Root CA
TeamIdentifier={v.TEAM}
"""


def ent(**over):
    e = {v.APPATTEST: "development", v.KEYCHAIN: [GROUP], v.APP_ID: GROUP, v.TEAM_ID: v.TEAM, v.GET_TASK: True}
    e.update(over)
    return {k: x for k, x in e.items() if x is not None}


def profile(**over):
    p = {"Name": "iOS Team Provisioning Profile: uz.openbudget.desktop", "TeamIdentifier": [v.TEAM], "Platform": ["OSX"],
         "ExpirationDate": datetime.datetime(2027, 12, 1), "ProvisionedDevices": [UDID], "DeveloperCertificates": [LEAF],
         "Entitlements": {v.APP_ID: GROUP, v.TEAM_ID: v.TEAM, v.KEYCHAIN: [f"{v.TEAM}.*"], v.APPATTEST: "development", v.GET_TASK: True}}
    p.update(over)
    return {k: x for k, x in p.items() if x is not None}


def old_grep_check(ent_dict):
    """build-dev-signed.sh dagi eski tekshiruv (taqqoslash uchun)."""
    return GROUP in plistlib.dumps(ent_dict).decode()


class Signature(unittest.TestCase):
    def test_good(self):
        info = v.parse_codesign_info(SIGINFO)
        self.assertEqual(info["flags"], 0x10000)
        self.assertEqual(v.check_signature(info, "apple-development"), [])

    def test_no_runtime_flag(self):
        s = SIGINFO.replace("flags=0x10000(runtime)", "flags=0x0(none)")
        self.assertTrue(v.check_signature(v.parse_codesign_info(s), "apple-development"))
        # "runtime" so'zi boshqa joyda bo'lsa ham bit yo'q = xato (matn emas, bit tekshiriladi)
        s2 = SIGINFO.replace("flags=0x10000(runtime)", "flags=0x2(adhoc) runtime")
        self.assertTrue(v.check_signature(v.parse_codesign_info(s2), "apple-development"))

    def test_wrong_identifier_team_authority(self):
        for old, new in [(f"Identifier={v.BUNDLE}", f"Identifier={v.BUNDLE}.evil"), (f"TeamIdentifier={v.TEAM}", "TeamIdentifier=AAAAAAAAAA"),
                         ("Authority=Apple Development: Dev Person", "Authority=Developer ID Application: X")]:
            self.assertTrue(v.check_signature(v.parse_codesign_info(SIGINFO.replace(old, new)), "apple-development"), new)
        self.assertTrue(v.check_signature(v.parse_codesign_info(SIGINFO), "developer-id"), "Apple Development imzosi Release'da o'tmaydi")
        adhoc = SIGINFO.replace("Authority=Apple Development: Dev Person (ABCDE12345)\n", "").replace("Authority=Apple Worldwide Developer Relations Certification Authority\nAuthority=Apple Root CA\n", "")
        self.assertTrue(v.check_signature(v.parse_codesign_info(adhoc), "apple-development"), "ad-hoc (Authority yo'q)")


class Entitlements(unittest.TestCase):
    def test_good_dev_and_release(self):
        self.assertEqual(v.check_entitlements(ent(), "apple-development", "development"), [])
        rel = ent(**{v.APPATTEST: "production", v.GET_TASK: None})
        self.assertEqual(v.check_entitlements(rel, "developer-id", "production"), [])

    def test_keychain_group_regression(self):
        """Eski grep o'tkazgan, yangi tekshiruv rad etadigan qiymatlar."""
        bad = [[GROUP + ".evil"], ["X" + GROUP], [GROUP, f"{v.TEAM}.other"], [f"{v.TEAM}.other"], GROUP, [], [GROUP, GROUP]]
        for g in bad:
            e = ent(**{v.KEYCHAIN: g})
            self.assertTrue(v.check_entitlements(e, "apple-development", "development"), g)
        # eski grep: guruh boshqa kalitda bo'lsa ham (masalan application-identifier) o'tardi
        e = ent(**{v.KEYCHAIN: [f"{v.TEAM}.other"]})
        self.assertTrue(old_grep_check(e), "eski tekshiruv buni o'tkazardi")
        self.assertTrue(v.check_entitlements(e, "apple-development", "development"))

    def test_appattest_env_exact(self):
        for val in ["production", "Development", ["development"], None, "development "]:
            self.assertTrue(v.check_entitlements(ent(**{v.APPATTEST: val}), "apple-development", "development"), val)

    def test_app_id_team_and_extras(self):
        self.assertTrue(v.check_entitlements(ent(**{v.APP_ID: f"{v.TEAM}.*"}), "apple-development", "development"))
        self.assertTrue(v.check_entitlements(ent(**{v.TEAM_ID: "AAAAAAAAAA"}), "apple-development", "development"))
        for k in ["com.apple.security.cs.allow-jit", "com.apple.security.app-sandbox", "com.apple.security.cs.disable-library-validation"]:
            self.assertTrue(v.check_entitlements(ent(**{k: True}), "apple-development", "development"), k)
        self.assertTrue(v.check_entitlements(ent(**{v.APPATTEST: "production"}), "developer-id", "production"), "get-task-allow Release'da taqiq")
        self.assertTrue(v.check_entitlements(ent(**{v.GET_TASK: "yes"}), "apple-development", "development"))
        self.assertTrue(v.check_entitlements(None, "apple-development", "development"))



class AppStore(unittest.TestCase):
    """1.1.10: build-appstore.sh arxivi (--identity app-store). keychain/application-identifier/team-identifier MAJBURIY va aynan."""
    SB = {k: True for k in v.MAS_SANDBOX}

    def mas(self, **over):
        e = {v.APPATTEST: "production", v.KEYCHAIN: [GROUP], v.APP_ID: GROUP, v.TEAM_ID: v.TEAM, **self.SB}
        e.update(over)
        return {k: x for k, x in e.items() if x is not None}

    def test_good(self):
        self.assertEqual(v.check_entitlements(self.mas(), "app-store", "production"), [])
        info = v.parse_codesign_info(SIGINFO.replace("Authority=Apple Development: Dev Person (ABCDE12345)", "Authority=Apple Distribution: Org (V845339WXU)"))
        self.assertEqual(v.check_signature(info, "app-store"), [])
        self.assertTrue(v.check_signature(v.parse_codesign_info(SIGINFO), "app-store"), "Apple Development imzosi Store arxivida emas")

    def test_required_identity_keys_missing_or_wrong(self):
        cases = [
            {v.KEYCHAIN: None}, {v.KEYCHAIN: []}, {v.KEYCHAIN: [GROUP, f"{v.TEAM}.other"]}, {v.KEYCHAIN: [f"{v.TEAM}.other"]}, {v.KEYCHAIN: GROUP},
            {v.KEYCHAIN: [GROUP + ".x"]},
            {v.APP_ID: None}, {v.APP_ID: f"{v.TEAM}.*"}, {v.APP_ID: f"AAAAAAAAAA.{v.BUNDLE}"}, {v.APP_ID: f"{v.TEAM}.uz.openbudget.desktop.dev"},
            {v.TEAM_ID: None}, {v.TEAM_ID: "AAAAAAAAAA"}, {v.TEAM_ID: [v.TEAM]},
        ]
        for over in cases:
            self.assertTrue(v.check_entitlements(self.mas(**over), "app-store", "production"), over)

    def test_store_rejects_incoming_network(self):
        key = "com.apple.security.network.server"
        self.assertNotIn(key, v.MAS_SANDBOX)
        self.assertTrue(v.check_entitlements(self.mas(**{key: True}), "app-store", "production"))

    def test_sandbox_exact(self):
        for k in v.MAS_SANDBOX:
            self.assertTrue(v.check_entitlements(self.mas(**{k: None}), "app-store", "production"), "yo'q: " + k)
            self.assertTrue(v.check_entitlements(self.mas(**{k: False}), "app-store", "production"), "false: " + k)
            self.assertTrue(v.check_entitlements(self.mas(**{k: "true"}), "app-store", "production"), "satr: " + k)
        for k in ["com.apple.security.files.user-selected.read-write", "com.apple.security.temporary-exception.mach-lookup.global-name",
                  v.GET_TASK, "com.apple.security.cs.allow-jit"]:
            self.assertTrue(v.check_entitlements(self.mas(**{k: True}), "app-store", "production"), k)
        self.assertTrue(v.check_entitlements(self.mas(**{v.APPATTEST: "development"}), "app-store", "production"))
        # Developer ID yo'lida sandbox kalitlari hamon taqiq
        rel = {v.APPATTEST: "production", v.KEYCHAIN: [GROUP], v.APP_ID: GROUP, v.TEAM_ID: v.TEAM, **self.SB}
        self.assertTrue(v.check_entitlements(rel, "developer-id", "production"))

    def test_profile_kind(self):
        pe = {**profile()["Entitlements"], v.APPATTEST: "production"}
        pe.pop(v.GET_TASK)
        good = profile(ProvisionedDevices=None, Entitlements=pe)
        self.assertEqual(v.check_profile(good, "app-store", "production", now=NOW), [])
        self.assertTrue(v.check_profile(profile(ProvisionedDevices=None, ProvisionsAllDevices=True, Entitlements=pe), "app-store", "production", now=NOW),
                        "Developer ID profili Store'da emas")
        self.assertTrue(v.check_profile(profile(Entitlements=pe), "app-store", "production", now=NOW), "development profili Store'da emas")

    def test_build_appstore_reuses_verifier(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "build-appstore.sh"), encoding="utf-8") as f:
            s = f.read()
        self.assertIn('verify_signed_app.py "$APP" --identity app-store --env production', s)

class Profile(unittest.TestCase):
    def test_native_distribution_pair_may_defer_environment(self):
        signed = {v.APP_ID: GROUP, v.TEAM_ID: v.TEAM, v.KEYCHAIN: [GROUP]}
        for identity in ("developer-id", "app-store"):
            p = profile(ProvisionedDevices=None, ProvisionsAllDevices=True if identity == "developer-id" else None,
                        Entitlements=signed, ExpirationDate=datetime.datetime(2099, 1, 1))
            e = {**signed, **({k: True for k in v.MAS_SANDBOX} if identity == "app-store" else {})}
            def errors(prof=p, ent=e, env="production", leaf=LEAF):
                return v.check_signed_pair(prof, ent, identity, env, leaf)
            self.assertEqual(v.check_preflight_profile(p, identity, "production"), [])
            self.assertEqual(errors(), [])
            self.assertTrue(errors(env="development"))
            self.assertTrue(errors(leaf=None))
            self.assertTrue(errors(leaf=b"other"))
            self.assertTrue(errors(ent={**e, v.KEYCHAIN: [GROUP + ".other"]}))
            for value in ("production", "development", None):
                self.assertTrue(errors(ent={**e, v.APPATTEST: value}))
                self.assertTrue(errors(prof={**p, "Entitlements": {**signed, v.APPATTEST: value}}))
            for bad in ({"TeamIdentifier": ["other"]}, {"Platform": ["iOS"]}, {"ProvisionedDevices": [UDID]},
                        {"Entitlements": {**signed, v.GET_TASK: True}}, {"ExpirationDate": datetime.datetime(2000, 1, 1)}):
                self.assertTrue(errors(prof={**p, **bad}), bad)
            self.assertTrue(v.check_signed_pair(p, e, "apple-development", "production", LEAF))

    def test_developer_id_missing_attest_in_profile_and_signature(self):
        signed = {v.APP_ID: GROUP, v.TEAM_ID: v.TEAM, v.KEYCHAIN: [GROUP]}
        p = profile(ProvisionedDevices=None, ProvisionsAllDevices=True,
                    Entitlements={**signed, v.KEYCHAIN: [v.TEAM + ".*"]})
        for place, errors in [
            ("Profil", v.check_profile(p, "developer-id", "production", ent=signed, leaf_der=LEAF, now=NOW)),
            ("Ilova imzosida", v.check_entitlements(signed, "developer-id", "production")),
        ]:
            self.assertEqual(len(errors), 1, errors)
            self.assertIn(place, errors[0])
            self.assertIn(v.APPATTEST, errors[0])
            self.assertIn("production", errors[0])

    def check(self, p, **kw):
        return v.check_profile(p, kw.pop("identity", "apple-development"), kw.pop("env", "development"), ent=ent(), leaf_der=LEAF,
                               device_udid=kw.pop("udid", UDID), now=NOW)

    def test_good(self):
        self.assertEqual(self.check(profile()), [])

    def test_mismatches(self):
        pe = profile()["Entitlements"]
        cases = {
            "team": profile(TeamIdentifier=["AAAAAAAAAA"]),
            "wildcard": profile(Entitlements={**pe, v.APP_ID: f"{v.TEAM}.*"}),
            "expired": profile(ExpirationDate=datetime.datetime(2026, 12, 1)),
            "ios": profile(Platform=["iOS"]),
            "no appattest": profile(Entitlements={k: x for k, x in pe.items() if k != v.APPATTEST}),
            "prod appattest": profile(Entitlements={**pe, v.APPATTEST: "production"}),
            "keychain": profile(Entitlements={**pe, v.KEYCHAIN: [f"{v.TEAM}.other"]}),
            "cert": profile(DeveloperCertificates=[b"other"]),
            "device": profile(ProvisionedDevices=["00008132-FFFF"]),
            "no devices": profile(ProvisionedDevices=None),
            "developer id": profile(ProvisionsAllDevices=True),
        }
        for name, p in cases.items():
            self.assertTrue(self.check(p), name)
        self.assertTrue(v.check_profile(None, "apple-development", "development"))

    def test_appattest_list_and_release(self):
        pe = profile()["Entitlements"]
        self.assertEqual(self.check(profile(Entitlements={**pe, v.APPATTEST: ["development", "production"]})), [])
        rel = profile(ProvisionedDevices=None, ProvisionsAllDevices=True, Entitlements={**pe, v.APPATTEST: "production"})
        self.assertEqual(v.check_profile(rel, "developer-id", "production", now=NOW), [])
        self.assertTrue(v.check_profile(profile(), "developer-id", "production", now=NOW), "development profili Release'da")

    def test_find_profile(self):
        a = ("a", profile(Name="ObOvoz Developer ID", ExpirationDate=datetime.datetime(2027, 1, 1)))
        b = ("b", profile(Name="ObOvoz Developer ID", ExpirationDate=datetime.datetime(2028, 1, 1)))
        self.assertEqual(v.find_profile([a, b, ("c", None)], "ObOvoz Developer ID")[0], "b")
        self.assertIsNone(v.find_profile([a], "boshqa"))


class StagedProfile(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.src = self.home / "test.provisionprofile"
        self.src.write_bytes(b"verified-snapshot")
        self.p = profile(ProvisionedDevices=None, ProvisionsAllDevices=True, Name="ObOvoz Developer ID",
                         UUID="11111111-2222-3333-4444-555555555555", ExpirationDate=datetime.datetime(2099, 1, 1),
                         Entitlements={v.APP_ID: GROUP, v.TEAM_ID: v.TEAM, v.KEYCHAIN: [GROUP]})
        self.identity = '1) ' + hashlib.sha1(LEAF).hexdigest().upper() + ' "Developer ID Application: Test (' + v.TEAM + ')"'

    def stage(self, source=None):
        with patch.object(v, "verified_mac_profile", return_value=self.p), patch.object(v, "run") as run:
            run.return_value.stdout = self.identity.encode()
            run.return_value.returncode = 0
            v.stage_profile(self.home, "developer-id", "ObOvoz Developer ID", source)

    def test_staging_prefers_correct_installed_profile(self):
        with patch.object(v, "installed_profiles", return_value=[(str(self.src), self.p)]):
            self.stage()
        for rel in v.PROFILE_DIRS:
            copy = self.home / rel[2:] / (self.p["UUID"] + ".provisionprofile")
            self.assertEqual(copy.read_bytes(), self.src.read_bytes())

    def test_wrong_certificate_or_team_stops_staging(self):
        for bad in (self.identity.replace(v.TEAM, "0000000000"),
                    self.identity.replace("Developer ID Application", "Apple Distribution"),
                    self.identity.replace(hashlib.sha1(LEAF).hexdigest().upper(), "0" * 40)):
            with patch.object(self, "identity", bad), self.assertRaises(ValueError):
                self.stage(self.src)
        self.assertFalse((self.home / "Library").exists())

    def test_invalid_profile_or_uuid_never_copied(self):
        for overrides in ({"Name": "Different"}, {"UUID": "../other"}, {"Platform": ["iOS"]}):
            with patch.dict(self.p, overrides), self.assertRaises(ValueError):
                self.stage(self.src)
        self.assertFalse((self.home / "Library").exists())


class Wiring(unittest.TestCase):
    """build-dev-signed.sh / build-mac.sh shu skriptni chaqiradi va eski matn grep'i qaytmagan."""
    def read(self, name):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), name)) as f:
            return f.read()

    def test_dev_script_uses_structured_check(self):
        s = self.read("build-dev-signed.sh")
        self.assertIn("verify_signed_app.py", s)
        self.assertIn("--identity apple-development --env development", s)
        self.assertNotIn('grep -q "$TEAM.$BUNDLE"', s)
        self.assertNotIn("checkout -- Package.resolved", s)

    def test_release_script_uses_structured_check(self):
        s = self.read("build-mac.sh")
        self.assertIn("verify_signed_app.py", s)
        self.assertIn("--preflight-release", s)
        self.assertIn("--identity developer-id", s)
        self.assertIn("build_diag.py explain", s)
        self.assertIn("build_diag.py toolchain", self.read("build-dev-signed.sh"))

    def test_local_script_keeps_user_package_resolved(self):
        self.assertNotIn("checkout -- Package.resolved", self.read("build-local.sh"))


if __name__ == "__main__":
    unittest.main()
