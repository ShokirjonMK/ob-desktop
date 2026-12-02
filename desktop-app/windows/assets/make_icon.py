"""ObOvoz.ico generatori (tashqi kutubxonasiz). Dizayn: ko'k yumaloq kvadrat, oq "tasdiq" belgisi (ovoz/tasdiq).
Ishlatish: python -I make_icon.py <chiqish.ico>
O'lchamlar: 16, 20, 24, 32, 40, 48, 64, 256 (256 PNG, qolganlari ham PNG: Windows Vista+ qo'llab-quvvatlaydi).
"""
import struct
import sys
import zlib

BLUE = (30, 90, 168)
BLUE2 = (20, 66, 130)
WHITE = (255, 255, 255)


def render(n):
    ss = 4  # supersampling
    N = n * ss
    r = 0.22 * N  # burchak radiusi
    px = []
    # tasdiq chizig'i nuqtalari (0..1)
    pts = [(0.27, 0.53), (0.44, 0.70), (0.75, 0.33)]
    w = 0.11 * N if n >= 24 else 0.14 * N

    def seg_dist(x, y, a, b):
        ax, ay = a[0] * N, a[1] * N
        bx, by = b[0] * N, b[1] * N
        dx, dy = bx - ax, by - ay
        t = max(0.0, min(1.0, ((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)))
        cx, cy = ax + t * dx, ay + t * dy
        return ((x - cx) ** 2 + (y - cy) ** 2) ** 0.5

    out = []
    for py in range(n):
        row = []
        for pxl in range(n):
            acc = [0.0, 0.0, 0.0, 0.0]
            for sy in range(ss):
                for sx in range(ss):
                    x = pxl * ss + sx + 0.5
                    y = py * ss + sy + 0.5
                    # yumaloq kvadrat ichidami
                    qx = min(x, N - x)
                    qy = min(y, N - y)
                    inside = True
                    if qx < r and qy < r:
                        inside = (r - qx) ** 2 + (r - qy) ** 2 <= r * r
                    if not inside:
                        continue
                    t = y / N
                    col = tuple(BLUE[i] * (1 - t) + BLUE2[i] * t for i in range(3))
                    d = min(seg_dist(x, y, pts[0], pts[1]), seg_dist(x, y, pts[1], pts[2]))
                    if d <= w / 2:
                        col = WHITE
                    acc[0] += col[0]
                    acc[1] += col[1]
                    acc[2] += col[2]
                    acc[3] += 255
            cnt = ss * ss
            a = acc[3] / cnt
            if a > 0:
                k = 255 / acc[3] * cnt / cnt
                row.append((int(acc[0] / (acc[3] / 255)), int(acc[1] / (acc[3] / 255)), int(acc[2] / (acc[3] / 255)), int(a)))
            else:
                row.append((0, 0, 0, 0))
        out.append(row)
    return out


def png(n, pixels):
    raw = b"".join(b"\x00" + bytes(c for p in row for c in p) for row in pixels)

    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def main(path):
    sizes = [16, 20, 24, 32, 40, 48, 64, 256]
    images = [png(s, render(s)) for s in sizes]
    header = struct.pack("<HHH", 0, 1, len(sizes))
    off = 6 + 16 * len(sizes)
    dirs = b""
    for s, img in zip(sizes, images):
        dirs += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(img), off)
        off += len(img)
    with open(path, "wb") as f:
        f.write(header + dirs + b"".join(images))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "ObOvoz.ico")
