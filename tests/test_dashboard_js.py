"""The browser's JSON helper must keep nanosecond stamps exact without touching anything else."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

APP = (Path(__file__).resolve().parents[1] / "web" / "assets" / "app.js").read_text(encoding="utf-8")


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_parse_big_keeps_timestamps_exact_and_leaves_strings_and_decimals_alone():
    line = re.search(r"^  WM\.parseBig = .*$", APP, re.M).group(0).strip()
    text = json.dumps({"ts_ns": 1797153140454029909, "neg": -1797153140454029909, "base": 0.0123456789012345678,
                       "tiny": 1.2345678901234567e-05, "small": 7, "model": 'x: 9999999999999999, "q"]'})
    script = (f'const WM = {{}}; const RAW = "~nonce:"; {line}; const d = WM.parseBig({json.dumps(text)});'
              'process.stdout.write(JSON.stringify({...d, ts_ns: String(d.ts_ns), neg: String(d.neg)}));')
    out = json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout)
    want = json.loads(text)
    assert out == {**want, "ts_ns": "1797153140454029909", "neg": "-1797153140454029909"}


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_network_page_says_why_synthetic_pay_is_zero():
    block = re.search(r"^  WM\.syntheticWhy = .*?^  };$", APP, re.M | re.S).group(0)

    def miner(rounds, ema):
        return {"synthetic": {"rounds": rounds, "ema": ema} if rounds else None, "real": None}

    cases = [[miner(0, 0)], [miner(2, 0.4)], [miner(31, -0.12), miner(31, -0.004), miner(2, 0.4)], [miner(31, 0.01)]]
    script = f"const WM = {{}}; {block}; process.stdout.write(JSON.stringify({json.dumps(cases)}.map((c) => WM.syntheticWhy(c, 3))));"
    none, young, below, paid = json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True,
                                                         check=True, encoding="utf-8").stdout)
    assert "no synthetic round has closed yet" in none
    assert "no miner has 3 scored rounds yet" in young
    assert "above zero" in below and "newly closed round" in below
    assert paid is None
