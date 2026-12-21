"""Gera o ícone do Vigia (escudo com olho) em PNG e ICO, só com a biblioteca padrão.

Uso: python tools/gerar_icone.py   (grava em electron/assets/)
"""
import math
import os
import struct
import zlib

AQUI = os.path.dirname(os.path.abspath(__file__))
SAIDA = os.path.join(os.path.dirname(AQUI), "assets")

FUNDO = (21, 25, 32)
ACENTO = (63, 208, 160)
ESCURO = (14, 16, 20)


def cubic(p0, p1, p2, p3, n=24):
    pts = []
    for i in range(1, n + 1):
        t = i / n
        u = 1 - t
        pts.append((u ** 3 * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t ** 3 * p3[0],
                    u ** 3 * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t ** 3 * p3[1]))
    return pts


# Formas no sistema de 24x24 do ícone SVG da interface.
ESCUDO = [(12, 2), (4, 5), (4, 11)] + cubic((4, 11), (4, 16), (7.4, 20.4), (12, 22)) \
    + cubic((12, 22), (16.6, 20.4), (20, 16), (20, 11)) + [(20, 5)]
OLHO = [(6.8, 11)] + cubic((6.8, 11), (8.2, 8.6), (10, 7.4), (12, 7.4)) \
    + cubic((12, 7.4), (14, 7.4), (15.8, 8.6), (17.2, 11)) \
    + cubic((17.2, 11), (15.8, 13.4), (14, 14.6), (12, 14.6)) \
    + cubic((12, 14.6), (10, 14.6), (8.2, 13.4), (6.8, 11))
PUPILA = [(12 + 2.3 * math.cos(a / 48 * 2 * math.pi), 11 + 2.3 * math.sin(a / 48 * 2 * math.pi)) for a in range(48)]


def rounded_rect(w, h, r, n=12):
    pts = []
    for cx, cy, a0 in ((w - r, r, -90), (w - r, h - r, 0), (r, h - r, 90), (r, r, 180)):
        for i in range(n + 1):
            a = math.radians(a0 + 90 * i / n)
            pts.append((cx + r * math.cos(a), cy + r * math.sin(a)))
    return pts


def raster(poly, W):
    """Máscara binária WxW (lista de bytearray) do polígono, por varredura de linhas."""
    rows = [bytearray(W) for _ in range(W)]
    n = len(poly)
    for y in range(W):
        yc = y + 0.5
        xs = []
        for i in range(n):
            x1, y1 = poly[i]
            x2, y2 = poly[(i + 1) % n]
            if (y1 <= yc < y2) or (y2 <= yc < y1):
                xs.append(x1 + (yc - y1) * (x2 - x1) / (y2 - y1))
        xs.sort()
        for a, b in zip(xs[0::2], xs[1::2]):
            a, b = max(0, int(round(a))), min(W, int(round(b)))
            if b > a:
                rows[y][a:b] = b"\x01" * (b - a)
    return rows


def render(size, ss=4):
    W = size * ss
    esc = W * 0.80 / 20.0  # escudo tem 20 unidades de altura -> 80% do ícone
    tr = lambda pts: [((x - 12) * esc + W / 2, (y - 12) * esc + W / 2) for x, y in pts]
    camadas = [
        (raster(rounded_rect(W, W, W * 0.22), W), FUNDO),
        (raster(tr(ESCUDO), W), ACENTO),
        (raster(tr(OLHO), W), ESCURO),
        (raster(tr(PUPILA), W), ACENTO),
    ]
    out = bytearray()
    area = ss * ss
    for py in range(size):
        out.append(0)  # filtro PNG
        for px in range(size):
            r = g = b = a = 0.0
            for (mask, cor) in camadas:
                cov = 0
                for sy in range(py * ss, py * ss + ss):
                    row = mask[sy]
                    cov += sum(row[px * ss:px * ss + ss])
                if not cov:
                    continue
                c = cov / area
                # "over" com alfa pré-multiplicado
                r = cor[0] * c + r * (1 - c)
                g = cor[1] * c + g * (1 - c)
                b = cor[2] * c + b * (1 - c)
                a = c + a * (1 - c)
            if a > 0:
                out += bytes((min(255, int(r / a + .5)), min(255, int(g / a + .5)), min(255, int(b / a + .5)),
                              min(255, int(a * 255 + .5))))
            else:
                out += b"\0\0\0\0"
    return png(size, size, bytes(out))


def png(w, h, raw):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def ico(pngs):
    """ICO com imagens PNG dentro (aceito pelo Windows Vista em diante)."""
    head = struct.pack("<HHH", 0, 1, len(pngs))
    off = 6 + 16 * len(pngs)
    dirs, data = b"", b""
    for size, blob in pngs:
        s = 0 if size >= 256 else size
        dirs += struct.pack("<BBBBHHII", s, s, 0, 0, 1, 32, len(blob), off + len(data))
        data += blob
    return head + dirs + data


if __name__ == "__main__":
    os.makedirs(SAIDA, exist_ok=True)
    tamanhos = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    imgs = {s: render(s) for s in tamanhos}
    with open(os.path.join(SAIDA, "icon.ico"), "wb") as f:
        f.write(ico([(s, imgs[s]) for s in tamanhos]))
    for s in (128, 256):
        with open(os.path.join(SAIDA, f"icon-{s}.png"), "wb") as f:
            f.write(imgs[s])
    print("ícones gerados em", SAIDA)
