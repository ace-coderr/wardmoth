"""Serve the dashboard and the API from one port.

    WARDMOTH_VALIDATOR_DATA=<validator data dir> python -m scripts.serve_local [--host 0.0.0.0] [--port 8000]

The dashboard is the same static site that is published on GitHub Pages; here it reads the API
on the same origin, so it works at any host name and any mapped port.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import uvicorn
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles

from api.app import app

WEB = Path(__file__).resolve().parents[1] / "web"


@app.get("/config.js", include_in_schema=False)
def config() -> PlainTextResponse:
    return PlainTextResponse('window.WARDMOTH = { api: "" };\n', media_type="text/javascript")


app.mount("/", StaticFiles(directory=WEB, html=True), name="web")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    a = ap.parse_args()
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
