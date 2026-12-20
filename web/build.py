"""Assemble the static pages: every page gets the same head, navbar and footer.

    python web/build.py          writes web/*.html from web/src

`<!--signature-->` in a page source is replaced by the moth-and-flame artwork.
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent
PAGES = [  # file, page title, description
    ("index", "Wardmoth: miners race to flag malicious npm releases", "A Bittensor testnet subnet where miners race to flag malicious npm releases and only proof is paid."),
    ("start", "Start here", "Wardmoth in five minutes: what to open, what to check and what the limits are."),
    ("live", "Live Feed", "Releases the network is judging right now, with each miner-weighted verdict."),
    ("check", "Check a package", "Ask the network about any npm or PyPI release and see every miner's answer and evidence."),
    ("ledger", "Ledger", "The hash-chained prediction log, its signed head and on-chain anchors, verified in your browser."),
    ("replay", "Replay Lab", "Past releases with hidden labels and a committed answer key, so anyone can test a detector."),
    ("attacks", "Attack Lab", "Cheating miners we built ourselves, run against the honest one, with what each earned."),
    ("miners", "Miner Board", "Who is earning: skill, calibration, precision, recall and false-alarm rate per miner."),
    ("network", "Network", "Subnet, neurons, weights and anchors straight from the chain."),
    ("build", "Build with Wardmoth", "API, MCP server and miner quick starts."),
]
# The navbar, in order. A group is (label, [(file, name, one line)]); a plain link is (label, file).
NAV = [
    ("Overview", [("index", "Home", "What Wardmoth is, with the latest real numbers."),
                  ("start", "Start here", "The five-minute tour for judges.")]),
    ("Live", "live"),
    ("Trust", [("ledger", "Ledger", "Every answer in a hash chain your browser re-checks."),
               ("replay", "Replay Lab", "A sealed benchmark: past releases, hidden labels."),
               ("attacks", "Attack Lab", "Cheating miners, and what they actually earned."),
               ("miners", "Miner Board", "Each miner's skill, false alarms and misses.")]),
    ("Network", "network"),
    ("Build", "build"),
]
REPO = "https://github.com/ace-coderr/wardmoth"
RUN = "docker run --rm -p 127.0.0.1:8000:8000 ghcr.io/ace-coderr/wardmoth:latest"

LAYOUT = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>{title}</title>
<meta name="description" content="{desc}">
<meta name="theme-color" content="#050503">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{desc}">
<meta property="og:image" content="icon-512.png">
<link rel="icon" href="favicon.svg" type="image/svg+xml">
<link rel="icon" href="favicon-32.png" sizes="32x32" type="image/png">
<link rel="icon" href="favicon-16.png" sizes="16x16" type="image/png">
<link rel="icon" href="favicon.ico" sizes="any">
<link rel="apple-touch-icon" href="apple-touch-icon.png">
<link rel="manifest" href="site.webmanifest">
<link rel="preload" href="assets/fonts/chakra-petch-700.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="assets/fonts/instrument-sans-var.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="assets/wardmoth.css">
<script>document.documentElement.classList.add("js");if(/[?&]embed=1/.test(location.search))document.documentElement.classList.add("embed");</script>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="nav">
  <div class="nav-in">
    <a class="brand" href="index.html" aria-label="Wardmoth home"><img src="favicon.svg" alt="" width="32" height="32"><span class="word">Wardmoth</span></a>
    <span class="testnet" title="Runs on the Bittensor test network. No real TAO is involved.">Testnet only</span>
    <nav class="links" id="primary-nav" aria-label="Primary">
{nav}
    </nav>
    <a class="btn primary nav-cta" href="check.html">Check a package</a>
    <button class="burger" type="button" aria-expanded="false" aria-controls="primary-nav" aria-label="Menu"><span></span><span></span><span></span></button>
  </div>
</header>
<main id="main">
{body}
</main>
<footer class="foot">
  <div class="arc" aria-hidden="true"></div>
  <div class="foot-in">
    <a class="brand" href="index.html"><img src="favicon.svg" alt="" width="32" height="32">Wardmoth</a>
    <p>A Bittensor subnet where miners race to flag malicious npm releases, scored against what turns out to be true.</p>
    <nav aria-label="Footer">
      <a href="index.html">Home</a><a href="start.html">Start here</a><a href="live.html">Live Feed</a><a href="check.html">Check a package</a><a href="ledger.html">Ledger</a><a href="network.html">Network</a><a href="build.html">Build</a><a href="{repo}" rel="noopener">GitHub</a>
    </nav>
    <div class="run">
      <h2>Run it yourself</h2>
      <pre class="wrap" data-copy><code>{run}</code></pre>
    </div>
  </div>
  <div class="foot-base">MIT licensed. Testnet only: no real TAO is involved. Probabilities are estimates, not guarantees.</div>
</footer>
<script src="config.js"></script>
<script src="assets/app.js"></script>
{script}
</body>
</html>
"""


def nav(current: str) -> str:
    here = lambda file: ' aria-current="page"' if file == current else ""
    out = []
    for label, target in NAV:
        if isinstance(target, str):
            out.append(f'      <a class="nl" href="{target}.html"{here(target)}>{label}</a>')
            continue
        key = "menu-" + label.lower()
        inside = " here" if current in [f for f, _, _ in target] else ""
        rows = "".join(f'<a href="{f}.html"{here(f)}><b>{n}</b><span>{d}</span></a>' for f, n, d in target)
        out.append(f'      <div class="menu{inside}"><button type="button" class="menu-btn" aria-expanded="false" aria-controls="{key}">{label}</button>'
                   f'<div class="menu-panel" id="{key}">{rows}</div></div>')
    return "\n".join(out)


def render(file: str) -> str:
    title, desc = next((t, d) for f, t, d in PAGES if f == file)
    body = (ROOT / "src" / f"{file}.body.html").read_text(encoding="utf-8")
    body = body.replace("<!--signature-->", (ROOT / "src" / "partials" / "moth.svg").read_text(encoding="utf-8").strip())
    script = f'<script src="assets/pages/{file}.js"></script>' if (ROOT / "assets" / "pages" / f"{file}.js").exists() else ""
    full = title if file == "index" else f"{title} · Wardmoth"
    return LAYOUT.format(title=full, desc=desc, nav=nav(file), body=body, script=script, repo=REPO, run=RUN)


def main() -> None:
    for file, _title, _desc in PAGES:
        (ROOT / f"{file}.html").write_text(render(file), encoding="utf-8", newline="\n")
        print("wrote", f"{file}.html")


if __name__ == "__main__":
    main()
