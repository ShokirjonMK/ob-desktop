#!/usr/bin/env python3
"""Swift `Gzip.wrap` chiqishini mustaqil (Python gzip) tekshirish: <dir>/<i>.gz -> gzip.decompress == <dir>/<i>.raw.

ObCoreTests.ReadinessTests.testWriteGzipVectorsForPython har ishga tushganda vektorlarni yozadi va shu skriptni chaqiradi
(OB_GZIP_OUT berilsa o'sha katalogga, aks holda vaqtinchalik katalogga). Chiqish kodi 0 = hammasi mos.
"""
import gzip
import pathlib
import sys
import zlib


def verify(directory):
    d = pathlib.Path(directory)
    gz_files = sorted(d.glob('*.gz'), key=lambda p: int(p.stem))
    if not gz_files:
        return ['vektor yo\'q: ' + str(d)]
    errors = []
    for gz in gz_files:
        raw = gz.with_suffix('.raw')
        data = gz.read_bytes()
        try:
            out = gzip.decompress(data)
        except (OSError, EOFError, zlib.error) as e:
            errors.append(f'{gz.name}: decompress xato: {type(e).__name__}')
            continue
        if not raw.exists():
            errors.append(f'{raw.name}: yo\'q')
        elif out != raw.read_bytes():
            errors.append(f'{gz.name}: asl baytlarga teng emas')
        # sarlavha: sehrli bayt, deflate, bayroqlarsiz, mtime 0 (deterministik), OS 255
        if data[:10] != b'\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff':
            errors.append(f'{gz.name}: sarlavha kutilganidek emas')
    return errors


def main(argv):
    if len(argv) != 2:
        print('ishlatish: verify_gzip_vectors.py <katalog>')
        return 2
    errors = verify(argv[1])
    for e in errors:
        print(e)
    print('gzip vektorlari: ' + ('OK' if not errors else f'{len(errors)} xato'))
    return 0 if not errors else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
