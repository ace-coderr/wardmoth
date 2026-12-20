"""The pages in web/ are generated from web/src; a page edited by hand would be lost on the next build."""
import re

from web import build

ROOT = build.ROOT
LOCAL = re.compile(r'(?:href|src)="(?!https?:|mailto:|#|data:)([^"#?]+)')


def test_every_page_is_what_the_build_writes_from_its_source():
    stale = [f"{file}.html" for file, _t, _d in build.PAGES
             if (ROOT / f"{file}.html").read_text(encoding="utf-8").replace("\r\n", "\n") != build.render(file)]
    assert not stale, f"edit web/src/<page>.body.html and run python web/build.py: {stale}"


def test_every_local_link_and_asset_exists():
    css = (ROOT / "assets" / "wardmoth.css").read_text(encoding="utf-8")
    missing = [f"assets/wardmoth.css -> {u}" for u in re.findall(r"url\(([^)]+)\)", css) if not (ROOT / "assets" / u.strip("\"'")).exists()]
    for file, _t, _d in build.PAGES:
        for url in LOCAL.findall(build.render(file)):
            if url != "config.js" and not (ROOT / url).exists():
                missing.append(f"{file}.html -> {url}")
    assert not missing, missing


def test_the_navbar_reaches_every_page_and_no_page_calls_a_third_party_at_load():
    linked = set()
    for _label, target in build.NAV:
        linked |= {target} if isinstance(target, str) else {f for f, _, _ in target}
    assert linked | {"check"} == {f for f, _, _ in build.PAGES}
    for file, _t, _d in build.PAGES:
        html = build.render(file)
        assert not re.search(r'<(?:script|link|img|iframe)\b[^>]*(?:src|href)="(?:https?:)?//', html), file
    assert "http" not in (ROOT / "assets" / "wardmoth.css").read_text(encoding="utf-8")


def test_the_published_copy_carries_the_fonts(tmp_path):
    from scripts.export_snapshot import copy_site

    copy_site(tmp_path)
    for font in (ROOT / "assets" / "fonts").glob("*.woff2"):
        assert (tmp_path / "assets" / "fonts" / font.name).is_file()
