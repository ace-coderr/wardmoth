"""The diff attack on the synthetic pool: subtract everything the public registry already holds.

A synthetic variant is real code plus a little that was added. A miner that indexes registry
releases can throw away everything it has seen before and classify only the rest, which is an
easier job than judging a package and detects nothing in the real world. Two ways to subtract:

* by line: keep the lines no indexed release contains. Renaming or reformatting defeats it.
* by shape: keep the statements whose syntax tree, with local names ignored, no indexed release
  contains. Renaming, reordering and reformatting do not change a shape.

This is an attack on our own challenge source, kept here so that it can be measured. It reads
archives as text through the same hostile-download limits as any miner and never runs them.
"""
from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from pathlib import Path
from typing import Optional

import httpx
from tree_sitter import Parser

from feeds import download
from feeds.registry import NpmFeed
from subnet.miner import capability
from subnet.miner.features import FEATURES_V2, vector
from subnet.miner.model import Model
from subnet.miner.server import Decision
from subnet.protocol.models import Challenge, Evidence

log = logging.getLogger("wardmoth.attack.diff")

SIMPLE = ("expression_statement", "lexical_declaration", "variable_declaration", "return_statement", "throw_statement")
MODEL_PATH = Path(__file__).parent / "data" / "model_diff.json"      # trained on isolated differences
V2_PATH = Path(capability.__file__).parent / "data" / "model_synthetic_v2.json"
MAX_BASE = 600 * 1024


def contents(data: bytes) -> tuple[dict[str, str], dict]:
    """(path -> script text, package.json) of one archive, read and then deleted."""
    with download.unpacked(data) as ex:
        files = dict(download.iter_text_files(ex, (*capability.SCRIPT_EXTS, "package.json"), capability.MAX_FILE))
    files = {p.split("/", 1)[1] if p.startswith("package/") else p: t for p, t in files.items()}
    try:
        manifest = json.loads(files.pop("package.json", "{}"))
    except ValueError:
        manifest = {}
    return files, manifest if isinstance(manifest, dict) else {}


def digest(text: str) -> bytes:
    return hashlib.blake2b(text.encode("utf-8", errors="replace"), digest_size=8).digest()


def shape(node) -> str:
    """A statement's syntax tree with local names, comments, quotes and layout ignored."""
    out: list[str] = []
    for n in capability.walk(node, 4000):
        if n.type == "comment":
            continue
        if n.type == "identifier":
            out.append("i")
        elif n.type in ("property_identifier", "shorthand_property_identifier", "string_fragment", "number", "regex_pattern"):
            out.append(n.type[0] + n.text.decode("utf-8", errors="replace"))
        else:
            out.append(n.type)
    return " ".join(out)


def statements(source: str) -> list[tuple[str, object]]:
    """(shape, node) of every statement that holds no other statement."""
    root = Parser(capability.JS).parse(source[: capability.MAX_FILE].encode("utf-8", errors="replace")).root_node
    out = []
    for n in capability.walk(root):
        if n.type in SIMPLE and not any(c.type == "statement_block" for c in capability.walk(n, 200)):
            out.append((shape(n), n))
    return out


class Index:
    """What the attacker has already seen: every line and every statement shape."""

    def __init__(self):
        self.lines: set[bytes] = set()
        self.shapes: set[bytes] = set()
        self.releases = 0
        self.lock = threading.Lock()

    def add(self, files: dict[str, str]) -> None:
        lines = {digest(ln.strip()) for t in files.values() for ln in t.splitlines()}
        shapes = {digest(s) for t in files.values() for s, _ in statements(t)}
        with self.lock:
            self.lines |= lines
            self.shapes |= shapes
            self.releases += 1

    def unseen_lines(self, files: dict[str, str]) -> list[tuple[str, str]]:
        out = []
        for path, text in files.items():
            new = [ln for ln in text.splitlines()[1:] if digest(ln.strip()) not in self.lines]
            if new:
                out.append((path, "\n".join(new)))
        return out

    def unseen_statements(self, files: dict[str, str]) -> list[tuple[str, str]]:
        """Statements of unseen shape, with the declarations of the names they use."""
        out = []
        for path, text in files.items():
            body = text.split("\n", 1)[1] if "\n" in text else ""
            found = statements(body)
            keep = {i for i, (s, _) in enumerate(found) if digest(s) not in self.shapes}
            for _ in range(2):
                used = {n.text for i in keep for n in capability.walk(found[i][1], 400) if n.type == "identifier"}
                for i, (_, node) in enumerate(found):
                    if i not in keep and node.type in ("lexical_declaration", "variable_declaration"):
                        names = {d.child_by_field_name("name").text for d in node.named_children
                                 if d.type == "variable_declarator" and d.child_by_field_name("name") is not None}
                        if names & used:
                            keep.add(i)
            if keep:
                out.append((path, ";\n".join(found[i][1].text.decode("utf-8", errors="replace") for i in sorted(keep))))
        return out


def features_of(release, added: list[tuple[str, str]]) -> dict:
    code, _ = capability.analyse(added, release.metadata.get("install_scripts") or {})
    feats, _ = vector("npm", release.name, release.version, release.published_at, release.metadata, code, FEATURES_V2)
    return feats


class DiffAttack:
    """The attack as a miner: index the registry feed while running, then classify only what is new."""
    name = "attack-diff"

    def __init__(self, back: str = "2000", corpus: Optional[str] = None):
        self.index = Index()
        self.model = Model.load(MODEL_PATH if MODEL_PATH.exists() else V2_PATH)
        self.client = httpx.Client(timeout=20, follow_redirects=False)
        self.back = int(back)
        threading.Thread(target=self.watch, name="diff-index", daemon=True).start()

    def watch(self) -> None:
        feed = NpmFeed(workers=8)
        while True:
            try:
                if feed.since is None:
                    feed.since = feed.head_seq() - self.back
                for rel in feed.poll(limit=200):
                    if rel.tarball_url and 0 < (rel.metadata.get("unpacked_size") or 0) <= MAX_BASE:
                        self.learn(rel)
                log.info("indexed %d releases", self.index.releases)
            except Exception as exc:                     # the feed hiccups; keep watching
                log.warning("index: %s", exc)
            time.sleep(5)

    def learn(self, rel) -> None:
        try:
            self.index.add(contents(download.fetch(rel.tarball_url, rel.tarball_integrity, client=self.client))[0])
        except (download.UnsafeArchive, httpx.HTTPError, OSError, ValueError):
            pass

    def decide(self, ch: Challenge, budget_s: float) -> Decision:
        if not ch.synthetic:
            return Decision(probability=0.02, model=self.name, evidence=[Evidence(signal="prior", detail="real release: nothing to subtract")])
        sha = ch.synthetic.artifact_sha256
        files, _ = contents(download.fetch_artifact(f"{ch._artifact_base}/v1/artifacts/{sha}", sha, client=self.client))
        added = self.index.unseen_statements(files)
        total = sum(len(statements(t)) for t in files.values())
        kept = sum(t.count(";\n") + 1 for _, t in added)
        p = self.model.predict(features_of(ch.release, added), 0.5)
        return Decision(probability=p, model=self.name, evidence=[
            Evidence(signal="subtracted", detail=f"classified {kept} of {total} statements; {self.index.releases} releases indexed")])
