"""Render favicon.svg into the PNG and ICO icons. Needs Chrome or Edge, and Pillow.

    python web/make_icons.py render     on Windows: draws large masters with a headless browser
    python web/make_icons.py resize     anywhere with Pillow: cuts every icon from the masters
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BROWSERS = [r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "/usr/bin/chromium", "/usr/bin/google-chrome"]
MASTER, MASKABLE = ROOT / "_master.png", ROOT / "_maskable.png"


def render() -> None:
    browser = next(b for b in BROWSERS if Path(b).exists())
    mark = (ROOT / "favicon.svg").read_text(encoding="utf-8").replace("<svg ", '<svg width="100%" height="100%" ', 1)
    for out, style in ((MASTER, "width:1024px;height:1024px"), (MASKABLE, "width:820px;height:820px;margin:102px")):
        back = "#14120c" if out == MASKABLE else "transparent"
        page = ROOT / "_icon.html"
        page.write_text(f'<!DOCTYPE html><body style="margin:0;background:{back};width:1024px;height:1024px;overflow:hidden">'
                        f'<div style="{style}">{mark}</div></body>', encoding="utf-8")
        subprocess.run([browser, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1",
                        "--default-background-color=00000000", "--window-size=1024,1024", f"--screenshot={out}", page.as_uri()],
                       check=True, capture_output=True, timeout=120)
        page.unlink()


def resize() -> None:
    from PIL import Image

    master, maskable = Image.open(MASTER).convert("RGBA"), Image.open(MASKABLE).convert("RGBA")

    def cut(src, size: int, name: str) -> None:
        src.resize((size, size), Image.LANCZOS).save(ROOT / name, optimize=True)

    for size, name in ((16, "favicon-16.png"), (32, "favicon-32.png"), (48, "favicon-48.png"), (192, "icon-192.png"), (512, "icon-512.png")):
        cut(master, size, name)
    cut(maskable, 180, "apple-touch-icon.png")
    cut(maskable, 512, "icon-maskable-512.png")
    master.resize((48, 48), Image.LANCZOS).save(ROOT / "favicon.ico", sizes=[(16, 16), (32, 32), (48, 48)])
    MASTER.unlink()
    MASKABLE.unlink()


if __name__ == "__main__":
    {"render": render, "resize": resize}[sys.argv[1]]()
