"""Refuse banned words and tool attribution in files and commit messages.

    python scripts/check_words.py --staged              the pre-commit hook
    python scripts/check_words.py --message <file>      the commit-msg hook
    python scripts/check_words.py --tree HEAD --log HEAD   every file and every message (CI)

The banned words are AI tool and vendor names, and the trailers and phrases that credit them.
They are kept as digests, so that this file does not itself contain them. Data written by third
parties is exempt: package names in the popularity lists, and evidence about real releases.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys

# Matched anywhere inside a word: names unlikely to occur by accident.
INSIDE = {"c857d09db23e6822", "c70eca6b0f88f44d", "60965168ce762e94", "7d3194f79e645c42", "3ea125d0bff386e6"}
# Matched as a whole word only.
WHOLE = {"57de4cf40144bdf7", "5d0c0ab127fdea24", "84829dbd81531188", "5d72436256ada538"}
# Runs of words: trailers and credit lines.
PHRASES = {"7c38d5864015fc72", "2e8aae79d9566c63", "cdcbb68a3444fdd6", "0677069fdf937bd1", "7086a5e04b87f69a", "9760d607e65eafcf", "d80f8e9083fefc09"}
TOOL_FILES = {"e026f56c08dcdea4", "bccc86317c281a19"}          # path parts that belong to AI tooling

THIRD_PARTY = ("subnet/miner/data/popular_", "docs/attack-run/", "docs/replay/", "web/data/")
REQUIRED_LINES = {".gitignore": 2}                             # ignore rules for tool folders may name them

WORD = re.compile(r"[a-z]+")


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def banned(line: str, cache: dict = {}) -> str | None:  # noqa: B006 - a per-process memo
    words = WORD.findall(line.lower())
    for w in words:
        if w not in cache:
            cache[w] = digest(w) in WHOLE or any(
                digest(w[i:j]) in INSIDE for i in range(len(w)) for j in range(i + 6, min(i + 10, len(w) + 1)))
        if cache[w]:
            return w
    for n in (2, 3):
        for i in range(len(words) - n + 1):
            phrase = " ".join(words[i:i + n])
            if digest(phrase) in PHRASES:
                return phrase
    return None


def tool_path(path: str) -> bool:
    return any(digest(part.lower()) in TOOL_FILES for part in path.split("/"))


def check_text(where: str, text: str, allowed: int = 0) -> list[str]:
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        hit = banned(line)
        if hit:
            found.append(f"{where}:{number}: banned: {hit}")
    return found[allowed:]


def check_file(path: str, data: bytes) -> list[str]:
    if tool_path(path):
        return [f"{path}: an AI tooling file or folder"]
    if path.startswith(THIRD_PARTY) or b"\0" in data:
        return []
    return check_text(path, data.decode("utf-8", errors="replace"), REQUIRED_LINES.get(path, 0))


def git(*args: str) -> bytes:
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout


def names(*args: str) -> list[str]:
    return [p for p in git(*args).decode("utf-8", errors="replace").split("\0") if p]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--staged", action="store_true")
    ap.add_argument("--message")
    ap.add_argument("--tree")
    ap.add_argument("--log")
    a = ap.parse_args(argv)
    found: list[str] = []
    if a.staged:
        for path in names("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"):
            found += check_file(path, git("show", f":{path}"))
    if a.message:
        with open(a.message, encoding="utf-8", errors="replace") as f:
            found += check_text("commit message", "".join(x for x in f if not x.startswith("#")))
    if a.tree:
        for path in names("ls-tree", "-r", "--name-only", "-z", a.tree):
            found += check_file(path, git("show", f"{a.tree}:{path}"))
    if a.log:
        for entry in names("log", "-z", "--format=%h%n%an <%ae>%n%cn <%ce>%n%B", a.log):
            commit, _, body = entry.partition("\n")
            found += check_text(f"commit {commit}", body)
    for f in found:
        print(f, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
