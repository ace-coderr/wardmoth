"""Static features of one release: registry metadata plus its unpacked files.

Nothing here installs, imports or runs package code. Files are read as text
from a quarantine directory (feeds.download.unpacked) and matched with regular
expressions. Every feature is a plain number so the model and its
explanations stay inspectable.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Optional

from .capability import CAPABILITIES

DATA = Path(__file__).parent / "data"

CODE_EXTS = (".js", ".cjs", ".mjs", ".ts", ".jsx", ".py", ".pyw", ".pth", ".sh", ".bat", ".cmd", ".ps1",
             "package.json", "setup.cfg", "pyproject.toml")
BINARY_EXTS = (".exe", ".dll", ".so", ".dylib", ".node", ".bin", ".scr", ".msi", ".jar", ".apk")
SCAN_BUDGET = 6 * 1024 * 1024  # bytes of text scanned per release

P = lambda s: re.compile(s, re.I)  # noqa: E731
RX = {
    "proc": P(r"child_process|execSync|spawnSync|\bspawn\(|\bexecFile|subprocess\.|os\.system\(|os\.popen\(|Popen\("),
    "eval": P(r"\beval\s*\(|new\s+Function\s*\(|\bexec\s*\(|compile\s*\(|__import__\s*\(|vm\.runIn|marshal\.loads|pickle\.loads"),
    "decode": P(r"atob\s*\(|Buffer\.from\([^)]{0,200}['\"](?:base64|hex)['\"]|b64decode|base64\.decodebytes|codecs\.decode|zlib\.decompress|fromCharCode"),
    "net": P(r"https?\.request\(|https?\.get\(|\bfetch\s*\(|axios|XMLHttpRequest|urllib\.request|urlopen\(|requests\.(?:get|post)|http\.client|socket\.socket|net\.connect|new\s+WebSocket"),
    "dns": P(r"dns\.(?:lookup|resolve)|dns\.resolver|getaddrinfo|nslookup"),
    "exfil_host": P(r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org|pastebin\.com|ngrok|oast\.(?:fun|me|pro|live|site|online)|burpcollaborator|interact\.sh|pipedream\.net|webhook\.site|requestbin|canarytokens|ipinfo\.io|ifconfig\.me|api\.ipify|dnslog|\.ddns\.net|transfer\.sh|bashupload|hookbin"),
    "env_dump": P(r"JSON\.stringify\(\s*process\.env\s*\)|Object\.(?:keys|entries)\(\s*process\.env\s*\)|\.\.\.process\.env|dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)|json\.dumps\(\s*(?:dict\()?os\.environ|os\.environ\.items\(\)"),
    "host_info": P(r"os\.hostname\(\)|os\.userInfo\(\)|os\.homedir\(\)|platform\.node\(\)|getpass\.getuser\(\)|socket\.gethostname\(\)|os\.networkInterfaces\(\)|whoami"),
    "secrets": P(r"\.ssh/|id_rsa|id_ed25519|\.npmrc|\.pypirc|\.aws/credentials|\.bash_history|\.git-credentials|\.docker/config|/etc/passwd|Login Data|Local State|Local Storage/leveldb|keychain|\.kube/config|GITHUB_TOKEN|NPM_TOKEN|AWS_SECRET"),
    "crypto": P(r"metamask|phantom|exodus|electrum|wallet\.dat|mnemonic|seed phrase|private_?key|coldkey|hotkey|solana|ethereum|bitcoin|clipboard|pyperclip|clipboardy"),
    "persist": P(r"crontab|systemctl|LaunchAgents|\\Run\\|CurrentVersion\\Run|schtasks|[~/'\"]\.(?:bashrc|zshrc|profile|bash_profile)\b|Startup\\|autostart"),
    "download_exec": P(r"curl\s+[^|;]{0,200}\|\s*(?:ba)?sh|wget\s+[^|;]{0,200}(?:\|\s*(?:ba)?sh|-O)|Invoke-WebRequest|iwr\s|powershell\s+-(?:e|enc|w)|chmod\s+\+x|certutil"),
}
# an address inside a string or URL ("1.2.3.4", //1.2.3.4:80), not an OID or a version number
IPV4 = re.compile(r"(?<=[\"'`/@])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?=[:\"'`/])")
B64_BLOB = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")
HEX_ESC = re.compile(r"\\x[0-9a-fA-F]{2}")
STR_LIT = re.compile(r"(['\"`])([^'\"`\n]{60,5000})\1")
SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?")


@lru_cache(maxsize=2)
def popular(eco: str) -> tuple[frozenset, dict]:
    names = [n.strip() for n in (DATA / f"popular_{'npm' if eco == 'npm' else 'pypi'}.txt").read_text().splitlines() if n.strip()]
    by_len: dict[int, list[str]] = {}
    for n in names:
        by_len.setdefault(len(n), []).append(n)
    return frozenset(names), by_len


def norm_name(eco: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name.lower()


def damerau(a: str, b: str, cap: int = 3) -> int:
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        best = cur[0]
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
            best = min(best, cur[j])
        if best > cap:
            return cap + 1
        prev2, prev = prev, cur
    return prev[-1]


def name_features(eco: str, name: str) -> tuple[dict, Optional[str]]:
    names, by_len = popular(eco)
    n = norm_name(eco, name)
    bare = n.split("/", 1)[1] if n.startswith("@") and "/" in n else n
    if n in names:
        return {"n_popular": 1.0, "n_typo": 0.0, "n_impersonate": 0.0, "n_len": len(bare)}, None
    best, target = 9, None
    if len(bare) >= 4:
        for L in range(len(bare) - 2, len(bare) + 3):
            for cand in by_len.get(L, ()):
                if cand.startswith("@"):
                    continue
                d = damerau(bare, cand, cap=2)
                if d < best:
                    best, target = d, cand
                    if d == 1:
                        break
    typo = 1.0 if best <= (1 if len(bare) < 7 else 2) else 0.0
    # impersonation: a popular name plus a suffix/prefix ("bittensor-burn", "react-native-x")
    tokens = re.split(r"[-_./@]", bare)
    imp = 0.0
    for k in range(1, min(3, len(tokens)) + 1):
        head = "-".join(tokens[:k])
        if head in names and len(head) >= 5 and head != bare:
            imp, target = 1.0, target or head
            break
    return {"n_popular": 0.0, "n_typo": typo, "n_impersonate": imp, "n_len": len(bare)}, (target if typo or imp else None)


def _ts(s: Optional[str]) -> Optional[datetime]:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def _major(v: Optional[str]) -> int:
    m = SEMVER.match(v or "")
    return int(m.group(1)) if m else 0


def meta_features(eco: str, version: str, published_at: str, meta: dict) -> dict:
    f = {}
    f["m_first_publish"] = float(bool(meta.get("first_publish_of_name")))
    count = meta.get("version_count") if eco == "npm" else meta.get("release_count")
    f["m_log_versions"] = math.log1p(count or 1)
    created, pub = _ts(meta.get("created")), _ts(published_at)
    f["m_log_age_days"] = math.log1p(max(0.0, (pub - created).total_seconds() / 86400)) if created and pub else 0.0
    major, prev = _major(version), meta.get("previous_version")
    f["m_log_major"] = math.log1p(min(major, 10_000))
    f["m_major_jump"] = float(prev is not None and major - _major(prev) >= 2)
    f["m_high_first_version"] = float(not prev and major >= 5)
    if eco == "npm":
        scripts = meta.get("install_scripts") or {}
        f["m_install_hooks"] = float(len([k for k in scripts if k != "prepare"]))
        body = " ".join(scripts.values())
        f["m_hook_runs_code"] = float(bool(re.search(r"\bnode\b|curl|wget|\bsh\b|bash|powershell|python", body)))
        f["m_no_repo"] = float(not meta.get("repository"))
        f["m_provenance"] = float(bool(meta.get("has_provenance")))
        f["m_log_deps"] = math.log1p(meta.get("dependency_count") or 0)
        f["m_no_description"] = float(not (meta.get("description") or "").strip())
        f["m_sdist_only"] = 0.0
    else:
        f["m_install_hooks"] = 0.0
        f["m_hook_runs_code"] = 0.0
        f["m_no_repo"] = float(not (meta.get("home_page") or meta.get("project_urls")))
        f["m_provenance"] = 0.0
        f["m_log_deps"] = math.log1p(len(meta.get("requires_dist") or []))
        f["m_no_description"] = float(not (meta.get("description") or "").strip())
        f["m_sdist_only"] = float(bool(meta.get("has_sdist")) and not meta.get("has_wheel"))
    return f


def _entropy(s: str) -> float:
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def _public_ip(m: re.Match) -> bool:
    o = [int(x) for x in m.groups()]
    if any(x > 255 for x in o) or o[0] in (0, 10, 127) or o[0] >= 224:
        return False
    if (o[0] == 172 and 16 <= o[1] <= 31) or (o[0] == 192 and o[1] == 168) or (o[0] == 169 and o[1] == 254):
        return False
    if o == [1, 1, 1, 1] or o == [8, 8, 8, 8] or (o[0] == 1 and o[1] == 0):  # resolvers / version strings
        return False
    return True


CODE_KEYS = ["c_proc", "c_eval", "c_decode", "c_net", "c_dns", "c_exfil_host", "c_env_dump", "c_host_info",
             "c_secrets", "c_crypto", "c_persist", "c_download_exec", "c_raw_ip", "c_b64_blobs", "c_hex_density",
             "c_high_entropy", "c_max_line", "c_binaries", "c_pth", "c_setup_suspicious", "c_install_entry_suspicious",
             "c_log_files", "c_log_bytes", "c_unanalysed"]


def code_features(files: Iterable[tuple[str, str]], all_files: list[str], total_bytes: int,
                  install_entry: Optional[str] = None) -> tuple[dict, list[tuple[str, str]]]:
    """files: (relative path, text). Returns features and (signal, detail) hits for evidence."""
    f = {k: 0.0 for k in CODE_KEYS}
    hits: list[tuple[str, str]] = []
    budget = SCAN_BUDGET
    text_bytes = 0
    hex_count = 0
    for rel, text in files:
        if budget <= 0:
            break
        text = text[:budget]
        budget -= len(text)
        text_bytes += len(text)
        low = rel.lower()
        weight = 1.0
        for key, rx in RX.items():
            n = len(rx.findall(text))
            if n:
                f["c_" + key] += math.log1p(n) * weight
                if key in ("exfil_host", "env_dump", "secrets", "download_exec", "persist", "eval", "proc") and len(hits) < 40:
                    m = rx.search(text)
                    hits.append((key, f"{rel}: {m.group(0)[:80]}"))
        ips = [m for m in IPV4.finditer(text) if _public_ip(m)]
        if ips:
            f["c_raw_ip"] += math.log1p(len(ips))
            hits.append(("raw_ip", f"{rel}: {ips[0].group(0)}"))
        blobs = B64_BLOB.findall(text)
        if blobs:
            f["c_b64_blobs"] += math.log1p(len(blobs))
            hits.append(("encoded_blob", f"{rel}: {len(blobs)} base64-like run(s), longest {max(map(len, blobs))} chars"))
        hex_count += len(HEX_ESC.findall(text))
        for m in STR_LIT.finditer(text):
            s = m.group(2)
            if len(s) >= 100 and _entropy(s) > 5.2:
                f["c_high_entropy"] += 1
        longest = max((len(line) for line in text.splitlines()), default=0)
        f["c_max_line"] = max(f["c_max_line"], math.log1p(longest))
        if low.endswith(".pth") and re.search(r"^\s*import\s", text, re.M):
            f["c_pth"] = 1.0
            hits.append(("pth_autorun", f"{rel} runs code at interpreter start-up"))
        if low.endswith("setup.py") and re.search(r"subprocess|os\.system|urlopen|requests\.|socket|b64decode|exec\(|cmdclass", text):
            f["c_setup_suspicious"] = 1.0
            hits.append(("setup_py", f"{rel} runs code or network calls at install"))
        if install_entry and low.endswith(install_entry.lower()) and any(r.search(text) for r in (RX["net"], RX["proc"], RX["env_dump"], RX["decode"])):
            f["c_install_entry_suspicious"] = 1.0
            hits.append(("install_entry", f"install hook target {rel} uses network/process/decoding"))
    f["c_high_entropy"] = math.log1p(f["c_high_entropy"])
    f["c_hex_density"] = math.log1p(hex_count * 1024 / max(1, text_bytes))
    f["c_binaries"] = math.log1p(sum(1 for p in all_files if p.lower().endswith(BINARY_EXTS)))
    f["c_log_files"] = math.log1p(len(all_files))
    f["c_log_bytes"] = math.log1p(total_bytes)
    return f, hits


def install_entry_file(meta: dict) -> Optional[str]:
    """`node foo.js` in an npm install hook -> 'foo.js'."""
    for k in ("preinstall", "install", "postinstall"):
        cmd = (meta.get("install_scripts") or {}).get(k) or ""
        m = re.search(r"\bnode\s+([\w./-]+\.(?:c|m)?js)", cmd)
        if m:
            return m.group(1).lstrip("./")
    return None


FEATURES = ["n_popular", "n_typo", "n_impersonate", "n_len",
            "m_first_publish", "m_log_versions", "m_log_age_days", "m_log_major", "m_major_jump",
            "m_high_first_version", "m_install_hooks", "m_hook_runs_code", "m_no_repo", "m_provenance",
            "m_log_deps", "m_no_description", "m_sdist_only", "eco_pypi"] + CODE_KEYS


# detector v2: the same name and registry features, with capabilities in place of pattern counts
FEATURES_V2 = [k for k in FEATURES if k[0] in "nm" or k == "eco_pypi"] + CAPABILITIES + ["c_binaries", "c_log_files", "c_unanalysed"]


def vector(eco: str, name: str, version: str, published_at: str, meta: dict,
           code: Optional[dict], features: list = FEATURES) -> tuple[dict, Optional[str]]:
    nf, target = name_features(eco, name)
    f = {**nf, **meta_features(eco, version, published_at, meta), "eco_pypi": float(eco == "PyPI")}
    f["n_len"] = math.log1p(f["n_len"])
    if code is None:
        f.update({k: 0.0 for k in CODE_KEYS + CAPABILITIES})
        f["c_unanalysed"] = 1.0
    else:
        f.update(code)
    return {k: float(f.get(k, 0.0)) for k in features}, target
