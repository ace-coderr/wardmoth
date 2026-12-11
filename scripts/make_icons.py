"""Generate the Wardmoth mark as SVG and PNG icons from one geometry definition.

    python scripts/make_icons.py            (needs Pillow; writes into web/)
"""
from __future__ import annotations

import json
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

OUT = Path(__file__).resolve().parents[1] / "web"
INK, AMBER, HOT, EMBER = (8, 10, 17), (255, 180, 58), (255, 214, 124), (255, 122, 58)

# Cubic Bezier outlines in a 64x64 box: (start, [(c1, c2, end), ...]). Left half; the right is mirrored.
UPPER = ((31, 27), [((22, 21), (12, 15), (3, 19)), ((5, 29), (11, 39), (20, 43)), ((25, 44), (29, 41), (31, 38))])
LOWER = ((31, 37), [((24, 38), (18, 43), (18, 51)), ((25, 53), (30, 47), (31, 42))])
ANT = [((31, 21), (27, 13), (20, 9)), ((33, 21), (37, 13), (44, 9))]
SPOT = (14, 27, 2.6)   # wing eye-spot: x, y, r (left; mirrored on the right)


def mirror(shape):
    (sx, sy), segs = shape
    return ((64 - sx, sy), [((64 - a, b), (64 - c, d), (64 - e, f)) for (a, b), (c, d), (e, f) in segs])


def path_d(shape) -> str:
    (sx, sy), segs = shape
    return f"M{sx} {sy}" + "".join(f"C{a} {b} {c} {d} {e} {f}" for (a, b), (c, d), (e, f) in segs) + "Z"


def sample(shape, n=24):
    (x0, y0), segs = shape
    pts, cur = [(x0, y0)], (x0, y0)
    for c1, c2, end in segs:
        for i in range(1, n + 1):
            t = i / n
            u = 1 - t
            x = u**3 * cur[0] + 3 * u * u * t * c1[0] + 3 * u * t * t * c2[0] + t**3 * end[0]
            y = u**3 * cur[1] + 3 * u * u * t * c1[1] + 3 * u * t * t * c2[1] + t**3 * end[1]
            pts.append((x, y))
        cur = end
    return pts


def svg() -> str:
    wings = "".join(f'<path d="{path_d(s)}" fill="url(#w)"/>' for s in (UPPER, mirror(UPPER)))
    low = "".join(f'<path d="{path_d(s)}" fill="url(#l)"/>' for s in (LOWER, mirror(LOWER)))
    SPOT_ = SPOT
    ants = "".join(f'<path d="M{a[0]} {a[1]}C{b[0]} {b[1]} {c[0]} {c[1]} {c[0]} {c[1]}" fill="none" stroke="#ffd47c" stroke-width="1.4" stroke-linecap="round"/>'
                   for a, b, c in ANT)
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
<defs>
<radialGradient id="g" cx="50%" cy="46%" r="52%"><stop offset="0" stop-color="#ffb43a" stop-opacity=".55"/><stop offset=".55" stop-color="#ffb43a" stop-opacity=".12"/><stop offset="1" stop-color="#ffb43a" stop-opacity="0"/></radialGradient>
<linearGradient id="w" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ffd47c"/><stop offset="1" stop-color="#ff7a3a"/></linearGradient>
<linearGradient id="l" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ffb43a"/><stop offset="1" stop-color="#c8501e"/></linearGradient>
</defs>
<rect width="64" height="64" rx="14" fill="#080a11"/>
<circle cx="32" cy="30" r="30" fill="url(#g)"/>
{low}{wings}
<circle cx="{SPOT[0]}" cy="{SPOT[1]}" r="{SPOT[2]}" fill="#7a2f12"/><circle cx="{64 - SPOT[0]}" cy="{SPOT[1]}" r="{SPOT[2]}" fill="#7a2f12"/>
<circle cx="{SPOT[0]}" cy="{SPOT[1]}" r="1.1" fill="#ffd47c"/><circle cx="{64 - SPOT[0]}" cy="{SPOT[1]}" r="1.1" fill="#ffd47c"/>
<ellipse cx="32" cy="35" rx="3.6" ry="12.5" fill="#1b1308"/><ellipse cx="32" cy="35" rx="2.7" ry="11.6" fill="#ffe9b0"/>
<circle cx="32" cy="21.5" r="2.8" fill="#ffe9b0"/>
{ants}
</svg>
'''


def png(size: int, maskable: bool = False) -> Image.Image:
    S = 4
    big = size * S
    img = Image.new("RGBA", (big, big), INK + (255,))
    pad = 0.0 if not maskable else 0.12
    k = big / 64 * (1 - 2 * pad)
    ox = oy = big * pad

    def T(p):
        return (ox + p[0] * k, oy + p[1] * k)

    glow = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    cx, cy = T((32, 30))
    for r in range(int(30 * k), 0, -max(1, int(k / 2))):
        a = int(150 * (1 - r / (30 * k)) ** 2.2)
        gd.ellipse((cx - r, cy - r, cx + r, cy + r), fill=AMBER + (a,))
    glow = glow.filter(ImageFilter.GaussianBlur(big * 0.02))
    img = Image.alpha_composite(img, glow)
    d = ImageDraw.Draw(img)
    for shape, col in ((LOWER, (220, 110, 40)), (mirror(LOWER), (220, 110, 40)), (UPPER, HOT), (mirror(UPPER), HOT)):
        d.polygon([T(p) for p in sample(shape)], fill=col + (255,))
    # warm gradient overlay on upper wings: darker toward the tips
    for sx in (SPOT[0], 64 - SPOT[0]):
        cx0, cy0 = T((sx, SPOT[1]))
        d.ellipse((cx0 - SPOT[2] * k, cy0 - SPOT[2] * k, cx0 + SPOT[2] * k, cy0 + SPOT[2] * k), fill=(122, 47, 18, 255))
        d.ellipse((cx0 - 1.1 * k, cy0 - 1.1 * k, cx0 + 1.1 * k, cy0 + 1.1 * k), fill=HOT + (255,))
    for rx, ry, col in ((3.6, 12.5, (27, 19, 8)), (2.7, 11.6, (255, 233, 176))):
        d.ellipse((*T((32 - rx, 35 - ry)), *T((32 + rx, 35 + ry))), fill=col + (255,))
    d.ellipse((*T((29.2, 18.7)), *T((34.8, 24.3))), fill=(255, 233, 176, 255))
    for a, b, c in ANT:
        pts = [T(a), T(b), T(c)]
        d.line(pts, fill=HOT + (255,), width=max(1, int(k * 1.3)), joint="curve")
    if not maskable:  # rounded corners like the SVG
        mask = Image.new("L", (big, big), 0)
        ImageDraw.Draw(mask).rounded_rectangle((0, 0, big, big), radius=int(14 * big / 64), fill=255)
        img.putalpha(mask)
    return img.resize((size, size), Image.LANCZOS)


def main() -> None:
    OUT.mkdir(exist_ok=True)
    (OUT / "favicon.svg").write_text(svg())
    for size, name in ((16, "favicon-16.png"), (32, "favicon-32.png"), (48, "favicon-48.png"),
                       (180, "apple-touch-icon.png"), (192, "icon-192.png"), (512, "icon-512.png")):
        png(size).save(OUT / name)
    png(512, maskable=True).save(OUT / "icon-maskable-512.png")
    png(48).save(OUT / "favicon.ico", sizes=[(16, 16), (32, 32), (48, 48)])
    (OUT / "site.webmanifest").write_text(json.dumps({
        "name": "Wardmoth", "short_name": "Wardmoth",
        "description": "A Bittensor subnet that flags malicious npm and PyPI releases within minutes",
        "start_url": "/", "display": "standalone", "background_color": "#080a11", "theme_color": "#080a11",
        "icons": [{"src": "icon-192.png", "sizes": "192x192", "type": "image/png"},
                  {"src": "icon-512.png", "sizes": "512x512", "type": "image/png"},
                  {"src": "icon-maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
                  {"src": "favicon.svg", "sizes": "any", "type": "image/svg+xml"}]}, indent=2))
    print("icons written to", OUT)


if __name__ == "__main__":
    main()
