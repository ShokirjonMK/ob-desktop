#!/usr/bin/env python3
"""lib-resolved.sh testi: yig'ish Package.resolved ni o'chirsa yoki o'zgartirsa, yig'ishdan OLDINGI holat (foydalanuvchining commit
qilinmagan o'zgarishi ham) tiklanadi, xato bilan chiqishda ham. Eski `git checkout -- Package.resolved` foydalanuvchi o'zgarishini yo'q qilardi."""
import os
import subprocess
import tempfile
import unittest

LIB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib-resolved.sh")


def run(d, body):
    return subprocess.run(["bash", "-c", f'set -euo pipefail; . "{LIB}"; ob_resolved_guard "{d}"; {body}'], capture_output=True, text=True)


class Guard(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = self.t.name
        self.f = os.path.join(self.d, "Package.resolved")

    def tearDown(self):
        self.t.cleanup()

    def write(self, s):
        with open(self.f, "w") as fh:
            fh.write(s)

    def read(self):
        with open(self.f) as fh:
            return fh.read()

    def test_deleted_file_restored_with_user_change(self):
        self.write("foydalanuvchi o'zgarishi")
        r = run(self.d, f'rm "{self.f}"')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read(), "foydalanuvchi o'zgarishi")

    def test_rewritten_file_restored_on_failure(self):
        self.write("asl")
        r = run(self.d, f'echo swiftpm > "{self.f}"; false')
        self.assertNotEqual(r.returncode, 0, "xato kodi saqlanadi")
        self.assertEqual(self.read(), "asl")

    def test_untouched_file_not_rewritten(self):
        self.write("asl")
        before = os.stat(self.f).st_mtime_ns
        r = run(self.d, "true")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(os.stat(self.f).st_mtime_ns, before)
        self.assertNotIn("qaytarildi", r.stderr)

    def test_absent_before_left_absent(self):
        r = run(self.d, "true")
        self.assertEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.f))
        self.assertIn("git checkout -- Package.resolved", r.stderr)


if __name__ == "__main__":
    unittest.main()
