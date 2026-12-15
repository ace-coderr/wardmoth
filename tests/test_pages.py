"""The pages in web/ are generated from web/src; a page edited by hand would be lost on the next build."""
import re

from web import build

ROOT = build.ROOT


def test_every_page_is_what_the_build_writes_from_its_source():
    stale = []
    for file, _label, title, desc in build.PAGES:
        links = "\n".join(f'      <a href="{f}.html" title="{t}">{l}</a>' for f, l, t, _ in build.PAGES)
        body = (ROOT / "src" / f"{file}.body.html").read_text(encoding="utf-8")
        script = f'<script src="assets/pages/{file}.js"></script>' if (ROOT / "assets" / "pages" / f"{file}.js").exists() else ""
        html = build.LAYOUT.format(title=title, desc=desc, fonts=build.FONTS, links=links, body=body, script=script)
        written = (ROOT / f"{file}.html").read_text(encoding="utf-8")
        if re.sub(r"\r\n", "\n", written) != html:
            stale.append(f"{file}.html")
    assert not stale, f"edit web/src/<page>.body.html and run python web/build.py: {stale}"
