"""Releases with nothing in them that could run: registry placeholders and reserved names.

npm publishes a ``0.0.0-stage`` placeholder for staged publishing, and people publish a
``package.json`` and a README to hold a name. Installing one executes nothing. This is a static
check on the unpacked archive; it is deliberately narrow, an allow list, so that anything it
does not recognise counts as a normal package.

A release is inert only if all of these hold:

* the archive was read in full (nothing skipped for size, type or path);
* it holds one top directory with ``package.json`` and documentation or git housekeeping
  files, nothing else;
* ``package.json`` declares no script but ``test``, no command (``bin``, ``directories``), no
  entry point, no dependency of any kind and no native build. ``main`` may name a file only if
  the archive does not hold it: Node runs whatever it points at, a README included;
* the registry's own metadata lists no install script and no dependency either, since npm
  resolves dependencies from that and it can differ from the file in the archive.
"""
from __future__ import annotations

import json
import logging
import posixpath
import re
from pathlib import PurePosixPath

import httpx

from .download import Extracted, UnsafeArchive, fetch, unpacked

log = logging.getLogger("wardmoth.feeds")

DOCUMENT = re.compile(
    r"(?:readme|license|licence|copying|notice|changelog|authors|contributing|security)(?:\.(?:md|markdown|txt|rst))?"
    r"|.*\.(?:md|markdown|txt)|\.(?:npmignore|gitignore|gitattributes|editorconfig)", re.IGNORECASE)
HARMLESS_SCRIPTS = frozenset(("test",))     # run only by hand, inside the package; npm init writes one
RUNS_OR_PULLS = ("bin", "directories", "dependencies", "optionalDependencies", "peerDependencies",
                 "bundleDependencies", "bundledDependencies", "gypfile", "exports", "imports", "module", "browser")
MAX_MANIFEST = 64 * 1024
REASON = ("nothing to run: only package.json and documentation, with no install hook, command or dependency")


def may_be_inert(metadata: dict) -> bool:
    """Cheap test on registry metadata alone: False means no need to fetch the archive to check."""
    files = metadata.get("file_count")
    return (files is None or files <= 10) and not metadata.get("install_scripts") and not metadata.get("dependency_count")


def check(release, client: httpx.Client) -> bool:
    """Fetch a release that might be inert and look inside. Anything that goes wrong means False:
    a release is only set aside on the evidence of its own archive."""
    if release.ecosystem != "npm" or not release.tarball_url or not may_be_inert(release.metadata):
        return False
    try:
        with unpacked(fetch(release.tarball_url, release.tarball_integrity, client=client)) as ex:
            return is_inert(ex, release.metadata)
    except (UnsafeArchive, httpx.HTTPError, OSError, ValueError) as exc:
        log.debug("could not inspect %s: %s", release.key(), exc)
        return False


def is_inert(ex: Extracted, metadata: dict) -> bool:
    if ex.skipped or metadata.get("install_scripts") or metadata.get("dependency_count"):
        return False
    manifest, tops, inside = None, set(), set()
    for rel in ex.files:
        parts = PurePosixPath(rel).parts
        tops.add(parts[0])
        inside.add("/".join(parts[1:]).lower())        # npm drops the top directory; some disks ignore case
        if len(parts) == 2 and parts[1] == "package.json":
            manifest = rel
        elif not DOCUMENT.fullmatch(parts[-1]):
            return False
    if manifest is None or len(tops) != 1:              # two top directories would unpack onto each other
        return False
    path = ex.root / manifest
    try:
        if path.stat().st_size > MAX_MANIFEST:
            return False
        doc = json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return False
    if not isinstance(doc, dict) or any(doc.get(k) for k in RUNS_OR_PULLS):
        return False
    scripts, main = doc.get("scripts") or {}, doc.get("main") or ""
    if not isinstance(scripts, dict) or set(scripts) - HARMLESS_SCRIPTS or not isinstance(main, str):
        return False
    return not main or posixpath.normpath(main).lower() not in inside
