import sys
import unittest
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "scripts"))
import store_native
import build_diag


class NativeSpec(unittest.TestCase):
    spec = (root / "project.yml").read_text()
    manifest = (root / "Package.swift").read_text()

    def test_only_packaging_changes(self):
        native = store_native.generate(self.spec, self.manifest)
        self.assertNotIn("ObOvozPkg", native)
        self.assertEqual(native.count("type: library.static"), 2)
        self.assertEqual(native.count("      - target: ObCore"), 2)
        self.assertEqual(native.count("      - target: ObMac"), 1)
        self.assertEqual(native.split("      - sdk: DeviceCheck.framework")[1],
                         self.spec.split("      - sdk: DeviceCheck.framework")[1])
        self.assertEqual(native.split("\nsettings:")[1].split("\ntargets:")[0],
                         self.spec.split("\nsettings:")[1].split("\ntargets:")[0])

    def test_change_requires_review(self):
        with self.assertRaises(ValueError):
            store_native.generate(self.spec.replace("path: . ", "path: other "), self.manifest)
        with self.assertRaises(ValueError):
            store_native.generate(self.spec, self.manifest.replace(".v6", ".v5"))

    def test_diagnostics(self):
        self.assertFalse(build_diag.explain("sandbox-exec: sandbox_apply: Operation not permitted\nwarning: macro"))
        for problem in ("Could not resolve package dependencies\nsandbox-exec: sandbox_apply: Operation not permitted",
                        "A timestamp was expected but was not found."):
            self.assertEqual(len(build_diag.explain(problem)), 1)


if __name__ == "__main__":
    unittest.main()
