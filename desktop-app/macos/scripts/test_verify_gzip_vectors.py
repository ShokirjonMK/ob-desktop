#!/usr/bin/env python3
"""verify_gzip_vectors.py testlari: to'g'ri, buzilgan va noto'g'ri sarlavhali vektorlar."""
import gzip
import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify_gzip_vectors as v  # noqa: E402


def stored(data):
    """Swift Gzip.wrap shakli: deterministik sarlavha (mtime 0, OS 255)."""
    return b'\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff' + gzip.compress(data, compresslevel=0, mtime=0)[10:]


class VerifyGzipVectors(unittest.TestCase):
    def write(self, d, i, gz, raw):
        (pathlib.Path(d) / f'{i}.gz').write_bytes(gz)
        (pathlib.Path(d) / f'{i}.raw').write_bytes(raw)

    def test_ok(self):
        with tempfile.TemporaryDirectory() as d:
            for i, raw in enumerate([b'', b'hello', bytes(range(256)) * 300]):
                self.write(d, i, stored(raw), raw)
            self.assertEqual(v.verify(d), [])

    def test_mismatch_and_corrupt(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, 0, stored(b'abc'), b'abd')
            bad = bytearray(stored(b'hello')); bad[-8] ^= 1
            self.write(d, 1, bytes(bad), b'hello')
            errs = v.verify(d)
            self.assertTrue(any(e.startswith('0.gz') for e in errs))
            self.assertTrue(any(e.startswith('1.gz') for e in errs))

    def test_header_must_be_deterministic(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, 0, gzip.compress(b'x', mtime=12345), b'x')
            self.assertTrue(any('sarlavha' in e for e in v.verify(d)))

    def test_empty_dir(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(len(v.verify(d)), 1)


if __name__ == '__main__':
    unittest.main()
