#!/usr/bin/env python3
"""time_probe.py va field-test.sh /time tekshiruvi (1.1.10): 200 HTML/bo'sh/buzuq/server_time'siz javob OK emas."""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import time_probe as t  # noqa: E402


class Check(unittest.TestCase):
    def test_ok(self):
        self.assertEqual(t.check('{"data":{"server_time":1796386998502}}\n200'), (True, "1796386998502"))

    def test_bad(self):
        html = "<!doctype html><html><body>Tayyorlanmoqda</body></html>"
        cases = {html + "\n200": "not_json", "\n200": "empty", "{\n200": "not_json", "[]\n200": "no_server_time",
                 '{"server_time":1796386998502}\n200': "no_server_time", '{"data":{}}\n200': "no_server_time",
                 '{"data":{"server_time":"1796386998502"}}\n200': "no_server_time", '{"data":{"server_time":true}}\n200': "no_server_time",
                 '{"data":{"server_time":1796386998}}\n200': "server_time_range", '{"data":{"server_time":1796386998502}}\n502': "http_502",
                 html + "\n503": "http_503", "": "http_0"}
        for raw, why in cases.items():
            self.assertEqual(t.check(raw), (False, why), raw)


class FieldTest(unittest.TestCase):
    def test_field_test_uses_probe(self):
        with open(os.path.join(HERE, "field-test.sh"), encoding="utf-8") as f:
            s = f.read()
        self.assertIn("time_probe.py", s)
        self.assertIn("X-DK-Proto: 1", s)
        self.assertIn("Accept: application/json", s)
        # faqat HTTP kodiga qarab sog'lom deyish qolmasin
        self.assertNotRegex(s, re.compile(r"-w '%\{http_code\}' \"\$\{?b"))
        self.assertNotIn('-o /dev/null -m 8 -w', s)


if __name__ == "__main__":
    unittest.main()
