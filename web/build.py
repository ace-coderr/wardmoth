"""Assemble the static pages: every page gets the same navbar, footer and head.

    python web/build.py          writes web/*.html from web/src/*.body.html
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent
PAGES = [  # file, nav label, page title, description
    ("start", "Start here", "Start here", "Wardmoth in five minutes: what to open, what to check and what the limits are."),
    ("index", "Live Feed", "Live Feed", "Releases the network is judging right now, with each miner-weighted verdict."),
    ("check", "Package Check", "Package Check", "Ask the network about any npm or PyPI release and see every miner's answer and evidence."),
    ("miners", "Miner Board", "Miner Board", "Who is earning: skill, calibration, precision, recall and false-alarm rate per miner."),
    ("replay", "Replay Lab", "Replay Lab", "Sealed historical benchmark: releases with hidden labels and a committed answer key."),
    ("attacks", "Attack Lab", "Attack Lab", "Cheating miners against the honest one, with measured emission share."),
    ("ledger", "Ledger", "Ledger", "The hash-chained prediction log, its signed head and on-chain anchors, verified in your browser."),
    ("network", "Network", "Network", "Subnet, neurons, weights and anchors straight from the chain."),
    ("build", "Build", "Build with Wardmoth", "API, MCP server and miner quick starts."),
]
FONTS = ("https://fonts.googleapis.com/css2?family=Fraunces:ital,opsz,wght,SOFT,WONK@0,9..144,500..700,0..100,0..1;1,9..144,500..600,0..100,0..1"
         "&family=Instrument+Sans:wght@400;500;600&family=Martian+Mono:wght@400;500;600&display=swap")

LAYOUT = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>{title} · Wardmoth</title>
<meta name="description" content="{desc}">
<meta name="theme-color" content="#080a11">
<meta property="og:title" content="{title} · Wardmoth">
<meta property="og:description" content="{desc}">
<meta property="og:image" content="icon-512.png">
<link rel="icon" href="favicon.svg" type="image/svg+xml">
<link rel="icon" href="favicon-32.png" sizes="32x32" type="image/png">
<link rel="icon" href="favicon-16.png" sizes="16x16" type="image/png">
<link rel="icon" href="favicon.ico" sizes="any">
<link rel="apple-touch-icon" href="apple-touch-icon.png">
<link rel="manifest" href="site.webmanifest">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="{fonts}">
<link rel="stylesheet" href="assets/wardmoth.css">
</head>
<body>
<canvas id="moths" aria-hidden="true"></canvas>
<header class="nav">
  <div class="nav-in">
    <a class="brand" href="index.html" aria-label="Wardmoth home"><img src="favicon.svg" alt="">Wardmoth</a>
    <nav class="links" id="primary-nav" aria-label="Primary">
{links}
    </nav>
    <span class="chip" id="net-chip" title="Live status of the Wardmoth API"><span class="dot"></span><span class="lbl">connecting</span></span>
    <button class="burger" aria-expanded="false" aria-controls="primary-nav">menu</button>
  </div>
</header>
<main>
{body}
</main>
<footer class="foot">
  <div class="foot-in">
    <div class="about">
      <a class="brand" href="index.html"><img src="favicon.svg" alt="">Wardmoth</a>
      <p style="margin-top:12px">A Bittensor subnet where miners race to flag malicious npm and PyPI releases, scored against what turns out to be true.</p>
      <span class="chip"><span class="dot live"></span>testnet only</span>
    </div>
    <div><h4>Watch</h4><a href="start.html">Start here</a><a href="index.html">Live Feed</a><a href="check.html">Package Check</a><a href="miners.html">Miner Board</a><a href="network.html">Network</a></div>
    <div><h4>Trust</h4><a href="ledger.html">Ledger</a><a href="replay.html">Replay Lab</a><a href="attacks.html">Attack Lab</a></div>
    <div><h4>Build</h4><a href="build.html">API, MCP, miners</a><a href="https://github.com/ace-coderr/wardmoth/blob/main/docs/MECHANISM.md" rel="noopener">Mechanism</a><a href="https://github.com/ace-coderr/wardmoth" rel="noopener">Source</a></div>
  </div>
  <div class="foot-base"><span>MIT licensed. Runs on the Bittensor test network; no real TAO is involved.</span><span>Probabilities are estimates, not guarantees.</span></div>
</footer>
<script src="config.js"></script>
<script src="assets/app.js"></script>
{script}
</body>
</html>
"""


def main() -> None:
    for file, label, title, desc in PAGES:
        links = "\n".join(
            f'      <a href="{f}.html" title="{t}">{l}</a>' for f, l, t, _ in PAGES)
        body = (ROOT / "src" / f"{file}.body.html").read_text(encoding="utf-8")
        script_path = ROOT / "assets" / "pages" / f"{file}.js"
        script = f'<script src="assets/pages/{file}.js"></script>' if script_path.exists() else ""
        html = LAYOUT.format(title=title, desc=desc, fonts=FONTS, links=links, body=body, script=script)
        (ROOT / f"{file}.html").write_text(html, encoding="utf-8", newline="\n")
        print("wrote", f"{file}.html")


if __name__ == "__main__":
    main()
