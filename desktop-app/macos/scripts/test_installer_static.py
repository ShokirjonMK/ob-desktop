#!/usr/bin/env python3
"""Installer va yig'ma skriptlarining STATIK tekshiruvi (Linux/Mac, imzo kerak emas): sintaksis (bash -n), postinstall bajariladigan va
o'rnatishni hech qachon to'xtatmaydi, distribution.xml tuzilmasi (build-mac.sh `version="0"` almashtiradi), plist/entitlement'lar o'qiladi,
Python skriptlari kompilyatsiya bo'ladi. Regressiya: postinstall git'da 100644 edi (pkgbuild skriptni bajarib bo'lmasdi)."""
import glob
import os
import plistlib
import re
import subprocess
import unittest
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUNDLE = "uz.openbudget.desktop"


def p(*a):
    return os.path.join(ROOT, *a)


def text(*a):
    with open(p(*a), encoding="utf-8") as f:
        return f.read()


def git_mode(rel):
    r = subprocess.run(["git", "-C", ROOT, "ls-files", "-s", rel], capture_output=True, text=True)
    return r.stdout.split()[0] if r.returncode == 0 and r.stdout else None


class Shell(unittest.TestCase):
    SCRIPTS = sorted(glob.glob(p("scripts", "*.sh")) + [p("installer", "scripts", "postinstall"), p("installer", "uninstall.sh")])

    def test_bash_syntax(self):
        for f in self.SCRIPTS:
            r = subprocess.run(["bash", "-n", f], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{os.path.relpath(f, ROOT)}: {r.stderr}")

    def test_shebang(self):
        for f in self.SCRIPTS:
            if f.endswith("lib-resolved.sh"):
                continue  # source qilinadi
            with open(f, encoding="utf-8") as fh:
                self.assertTrue(fh.readline().startswith("#!/"), os.path.relpath(f, ROOT))

    def test_installer_scripts_executable(self):
        for rel in ["installer/scripts/postinstall", "installer/uninstall.sh"]:
            self.assertTrue(os.access(p(rel), os.X_OK), f"{rel} bajariladigan emas (chmod 755)")
            mode = git_mode(rel)
            if mode:
                self.assertEqual(mode, "100755", f"{rel} git'da {mode} (git update-index --chmod=+x)")
        self.assertIn('install -m 0755 installer/scripts/postinstall', text("scripts", "build-mac.sh"))

    def test_postinstall_never_fails_install(self):
        s = text("installer", "scripts", "postinstall")
        self.assertNotRegex(s, r"(?m)^\s*set\s+-[a-z]*e", "set -e postinstall'ni muvaffaqiyatsiz qilishi mumkin")
        self.assertEqual(s.rstrip().splitlines()[-1].strip(), "exit 0")
        self.assertNotRegex(s, r"\b(curl|wget|nc)\b", "postinstall tarmoqqa chiqmaydi")
        # tashqi buyruqlar absolute yo'l bilan (PATH almashtirilishiga chidamli; root ostida ishlaydi)
        for cmd in ["stat", "id", "launchctl", "pkill", "pgrep", "sleep", "sudo", "open"]:
            self.assertNotRegex(s, rf"(?<![/\w-]){cmd}\s", f"{cmd} absolute yo'lsiz")

    def test_postinstall_does_not_strip_quarantine(self):
        """Audit M4: imzolangan va notarizatsiyalangan pkg'da karantin atributi olib tashlanmaydi (Gatekeeper aylanib o'tilmaydi)."""
        code = "\n".join(l for l in text("installer", "scripts", "postinstall").splitlines() if not l.lstrip().startswith("#"))
        self.assertNotIn("xattr", code)
        self.assertNotIn("quarantine", code)

    def test_uninstall_requires_root_and_absolute_paths(self):
        s = text("installer", "uninstall.sh")
        self.assertIn('[ "$(/usr/bin/id -u)" = "0" ]', s)
        self.assertIn('APP="/Applications/ObOvoz.app"', s)
        for ln in s.splitlines():
            if re.search(r"\brm -r?f", ln):
                self.assertRegex(ln, r'/bin/rm -r?f\s+"', f"rm qo'shtirnoqli absolute yo'l bilan: {ln.strip()}")


class Distribution(unittest.TestCase):
    def test_structure(self):
        root = ET.parse(p("installer", "distribution.xml")).getroot()
        self.assertEqual(root.tag, "installer-gui-script")
        opt = root.find("options")
        self.assertEqual(opt.get("hostArchitectures"), "arm64")
        self.assertEqual(opt.get("customize"), "never")
        refs = root.findall("pkg-ref")
        self.assertEqual([r.get("id") for r in refs], [BUNDLE])
        self.assertEqual(refs[0].get("version"), "0", "build-mac.sh sed 's/version=\"0\"/' shu qiymatni almashtiradi")
        self.assertEqual((refs[0].text or "").strip(), "ObOvoz-component.pkg")
        self.assertIn('"$BUILD/ObOvoz-component.pkg"', text("scripts", "build-mac.sh"))
        self.assertEqual(text("installer", "distribution.xml").count('version="0"'), 1)


class Plists(unittest.TestCase):
    def test_parse(self):
        for f in sorted(glob.glob(p("Resources", "*.plist")) + glob.glob(p("Resources", "*.entitlements"))):
            with open(f, "rb") as fh:
                self.assertIsInstance(plistlib.load(fh), dict, f)

    def test_entitlement_files(self):
        def load(n):
            with open(p("Resources", n), "rb") as fh:
                return plistlib.load(fh)
        grp = ["$(AppIdentifierPrefix)" + BUNDLE]
        self.assertEqual(load("ObOvoz.entitlements"), {"com.apple.developer.devicecheck.appattest-environment": "production", "keychain-access-groups": grp})
        self.assertEqual(load("ObOvoz-Dev.entitlements"), {"com.apple.developer.devicecheck.appattest-environment": "development", "keychain-access-groups": grp})
        self.assertEqual(load("ObOvoz-Local.entitlements"), {}, "ad-hoc: cheklangan entitlement yo'q (AMFI)")


class Python(unittest.TestCase):
    def test_compile(self):
        for f in sorted(glob.glob(p("scripts", "*.py"))):
            with open(f, encoding="utf-8") as fh:
                compile(fh.read(), f, "exec")


if __name__ == "__main__":
    unittest.main()
