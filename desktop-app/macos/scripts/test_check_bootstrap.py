#!/usr/bin/env python3
"""scripts/check-bootstrap.py testi (Linux/istalgan python3 >= 3.8; Mac kerak emas):  python3 -I scripts/test_check_bootstrap.py
Haqiqiy Resources/bootstrap.dev.json ni ham tekshiradi; Windows bootstrap.lan.json mavjud bo'lsa (monorepo'da) tunnel yozuvi va LAN manzili Mac halqasida borligini ham."""
import importlib.util, json, os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
spec = importlib.util.spec_from_file_location("cb", os.path.join(HERE, "check-bootstrap.py"))
cb = importlib.util.module_from_spec(spec); spec.loader.exec_module(cb)

A = "sha256/" + "A" * 43
B = "sha256/" + "B" * 43
C = "sha256/" + "C-_" + "c" * 40


def boot(**kw):
    d = {"base_url": "https://ob.example.com", "pins": [A, B], "srv_keys": {"k": "x"}, "rel_keys": {"k": "x"}}
    d.update(kw)
    return d


def alt(url="https://pub.example.com", pins=(C,)):
    return {"base_url": url, "tls_pins": list(pins)}


class T(unittest.TestCase):
    def ok(self, j, prod=True):
        e, w = cb.check(j, prod); self.assertEqual(e, [], e); return w

    def bad(self, j, prod=True, frag=""):
        e, _ = cb.check(j, prod); self.assertTrue(e, "yaroqsiz bo'lishi kerak: %r" % (j,)); self.assertIn(frag, " ".join(e)); return e

    def test_valid(self):
        self.ok(boot()); self.ok(boot(alt_bases=[alt()])); self.ok(boot(alt_bases=[alt(pins=[A, B])]))
        self.ok(boot(alt_bases=[])); self.ok(boot(alt_bases=[alt(url="https://a.example.com:8443/p1")]))

    def test_primary_rules_unchanged(self):
        self.bad(boot(pins=[A]), frag="2 ta"); self.bad(boot(pins=[A, A]), frag="2 ta"); self.bad(boot(pins=[]), frag="2 ta")
        self.bad(boot(base_url="http://ob.example.com"), frag="prodda faqat https")
        self.bad(boot(pins=[A, "sha256/short"]), frag="2 ta")
        self.ok(boot(base_url="http://10.0.0.5:8090", pins=[]), prod=False)   # dev: http LAN
        self.bad(boot(base_url="https://10.0.0.5:8090"), prod=False, frag="host_forbidden")

    def test_alt_https_needs_pin(self):
        for pins in ([], ["sha256/short"], ["nope"], [5], ["sha256/" + "A" * 44]):
            self.bad(boot(alt_bases=[alt(pins=pins)]), frag="alt_bases[0]")
        self.bad(boot(alt_bases=[{"base_url": "https://pub.example.com"}]), frag="alt_bases[0]")
        self.bad(boot(alt_bases=[{"base_url": "https://pub.example.com", "tls_pins": "x"}]), frag="alt_bases[0]")

    def test_alt_http_only_dev(self):
        self.bad(boot(alt_bases=[{"base_url": "http://10.0.0.6:8090"}]), frag="prodda http taqiqlangan")
        self.bad(boot(alt_bases=[{"base_url": "http://pub.example.com"}]), frag="prodda http taqiqlangan")
        self.ok(boot(base_url="http://10.0.0.5:8090", pins=[], alt_bases=[{"base_url": "http://10.0.0.6:8090"}]), prod=False)

    def test_alt_shape_and_url(self):
        self.bad(boot(alt_bases={"a": 1}), frag="massiv emas")
        for el in (5, "x", None, [], {"nourl": 1}, {"base_url": 5}, alt(url="pub.example.com"), alt(url="https://Pub.example.com"),
                   alt(url="https://pub.example.com/"), alt(url="https://pub.example.com:443"), alt(url="https://10.0.0.6"),
                   alt(url="https://localhost"), alt(url="https://pub.example.com/../x"), alt(url="https://x.local")):
            self.bad(boot(alt_bases=[alt(), el]), frag="alt_bases[1]")

    def test_duplicates_silent_and_limit(self):
        self.assertEqual(self.ok(boot(alt_bases=[alt(), alt(), alt(url="https://ob.example.com")])), [])
        # takror, lekin noto'g'ri pin = baribir xato (parser takrorni tekshiruvdan keyin tashlaydi)
        self.bad(boot(alt_bases=[alt(), alt(pins=[])]), frag="alt_bases[1]")
        four = [alt(url="https://a%d.example.com" % i) for i in range(4)]
        self.assertEqual(self.ok(boot(alt_bases=four)), [])
        self.bad(boot(alt_bases=four + [alt(url="https://a5.example.com")]), frag="xom yozuv")   # spec 3e721c6: > 4 xom yozuv = yaroqsiz
        self.bad(boot(alt_bases=four + [alt(url="https://a0.example.com")]), frag="xom yozuv")    # 5-si takror bo'lsa ham xom son sanaladi
        self.ok(boot(alt_bases=[alt(), alt(), alt(), alt()]))                                     # 4 xom (takrorlar) yaroqli

    def test_no_secret_values_in_messages(self):
        j = boot(base_url="https://secret-host.example.com", pins=[A], alt_bases=[alt(url="http://secret-alt.example.com", pins=[C])])
        e, w = cb.check(j, True)
        text = "\n".join(e + w)
        for s in ("secret-host", "secret-alt", A, C, "AAAA"):
            self.assertNotIn(s, text)

    def test_cli_exit_codes_and_real_files(self):
        def run(obj, flavour, raw=None):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "b.json")
                with open(p, "w", encoding="utf-8") as f:
                    f.write(raw if raw is not None else json.dumps(obj))
                r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "check-bootstrap.py"), p, flavour], capture_output=True, text=True)
                return r.returncode, r.stderr
        self.assertEqual(run(boot(), "prod")[0], 0)
        rc, err = run(boot(alt_bases=[alt(pins=[])]), "prod"); self.assertEqual(rc, 1); self.assertIn("alt_bases[0]", err)
        self.assertEqual(run(None, "prod", raw="{not json")[0], 1)
        self.assertEqual(subprocess.run([sys.executable, "-I", os.path.join(HERE, "check-bootstrap.py")], capture_output=True).returncode, 2)
        # haqiqiy fayllar
        dev = os.path.join(ROOT, "Resources", "bootstrap.dev.json")
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "check-bootstrap.py"), dev, "dev"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        # Dev bootstrap prodda yaroqsiz bo'lishi shart (http base): dev fayl reliz'ga tushib qolmasin
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "check-bootstrap.py"), dev, "prod"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        # namuna joy ushlagichlar bilan: prodda yaroqsiz (haqiqiy qiymatlar qo'yilmaguncha reliz to'xtaydi)
        ex = os.path.join(ROOT, "Resources", "bootstrap.prod.json.example")
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "check-bootstrap.py"), ex, "prod"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)

    def test_prod_demo_matches_dev(self):
        """1.1.9: Release (demo domen) namunasi prod qoidasidan o'tadi va dev fayldan ajralib qolmaydi (set_dev_base faqat dev'ni yozadi)."""
        demo = os.path.join(ROOT, "Resources", "bootstrap.prod-demo.json")
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "check-bootstrap.py"), demo, "prod"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(demo, encoding="utf-8") as f: p = json.load(f)
        with open(os.path.join(ROOT, "Resources", "bootstrap.dev.json"), encoding="utf-8") as f: d = json.load(f)
        for k in ("base_url", "pins", "srv_keys", "rel_keys"):
            self.assertEqual(p[k], d[k], k)
        self.assertEqual(p["alt_bases"], [e for e in d["alt_bases"] if e["base_url"].startswith("https://")], "tunnel yozuvi bir xil, http yo'q")
        self.assertTrue(all(o.startswith("https://") for o in p["local_origins"]))

    def test_dev_alt_matches_windows_lan_if_present(self):
        win = os.path.abspath(os.path.join(ROOT, "..", "windows", "build", "bootstrap.lan.json"))
        if not os.path.isfile(win):
            self.skipTest("windows/build/bootstrap.lan.json yo'q (monorepo tashqarisi / Docker mount)")
        with open(win, encoding="utf-8") as f: w = json.load(f)
        with open(os.path.join(ROOT, "Resources", "bootstrap.dev.json"), encoding="utf-8") as f: m = json.load(f)
        # 1.1.9: Mac asosiy base = demo domen; Windows LAN fayli tunnel yozuvlari aynan bir xil va LAN manzili Mac halqasida (alt_bases)
        # Tunnel URL platformalarda turli vaqtda almashadi (set_dev_base.py); CA pinlari (GTS WE1 + Root R4) bir xil bo'lishi shart
        mac_https = [e for e in m["alt_bases"] if e["base_url"].startswith("https://")]
        for e in w["alt_bases"]:
            if e["base_url"].startswith("https://"):
                self.assertTrue(any(sorted(x["tls_pins"]) == sorted(e["tls_pins"]) for x in mac_https), e["base_url"])
        self.assertIn(w["base_url"], [m["base_url"]] + [e["base_url"] for e in m["alt_bases"]])


if __name__ == "__main__":
    unittest.main(verbosity=1)
