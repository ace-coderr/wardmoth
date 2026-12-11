"""Fetch the official subtensor-localnet container image without Docker.

Used only when Docker is not installed. It pulls the same OCI image that
`docker run ghcr.io/raofoundation/subtensor-localnet:<tag>` would use, checks
every layer against its sha256 digest, and unpacks it into a local rootfs
directory so `scripts/localnet.sh` can start the node binary directly.

Layer extraction refuses absolute paths, `..` components and links that
escape the target directory.

Usage: python scripts/fetch_localnet_image.py <dest_dir> [tag]
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tarfile
import urllib.request
from pathlib import Path

REPO = "raofoundation/subtensor-localnet"
REGISTRY = "https://ghcr.io"
ACCEPT_INDEX = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


def _token() -> str:
    url = f"{REGISTRY}/token?scope=repository:{REPO}:pull"
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.load(r)["token"]


def _get(path: str, token: str, accept: str | None = None) -> bytes:
    headers = {"Authorization": f"Bearer {token}"}
    if accept:
        headers["Accept"] = accept
    req = urllib.request.Request(f"{REGISTRY}/v2/{REPO}/{path}", headers=headers)
    with urllib.request.urlopen(req, timeout=300) as r:
        return r.read()


def _safe_extract(blob: bytes, dest: Path) -> None:
    dest = dest.resolve()
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as tar:
        for m in tar.getmembers():
            name = m.name.lstrip("./")
            if not name:
                continue
            if name.startswith("/") or ".." in Path(name).parts:
                raise RuntimeError(f"unsafe path in layer: {m.name}")
            base = os.path.basename(name)
            target = (dest / name).resolve()
            if dest not in target.parents and target != dest:
                raise RuntimeError(f"path escapes rootfs: {m.name}")
            # OCI whiteouts: delete the shadowed file from lower layers
            if base.startswith(".wh."):
                victim = target.parent / base[4:]
                if victim.is_file() or victim.is_symlink():
                    victim.unlink()
                continue
            if m.issym() or m.islnk():
                link = m.linkname
                resolved = (target.parent / link).resolve() if not link.startswith("/") else (dest / link.lstrip("/")).resolve()
                if dest not in resolved.parents and resolved != dest:
                    # absolute system links inside the image are fine to skip
                    continue
            if m.isdev():
                continue
            if target.exists() and not target.is_dir():
                target.unlink()
            tar.extract(m, dest, filter="tar")


def main() -> int:
    dest = Path(sys.argv[1]).expanduser()
    tag = sys.argv[2] if len(sys.argv) > 2 else "devnet"
    token = _token()
    index = json.loads(_get(f"manifests/{tag}", token, ACCEPT_INDEX))
    manifest = index
    if "manifests" in index:
        amd = [m for m in index["manifests"] if m.get("platform", {}).get("architecture") == "amd64"]
        if not amd:
            raise SystemExit("no amd64 image in index")
        manifest = json.loads(_get(f"manifests/{amd[0]['digest']}", token, ACCEPT_INDEX))
    config_digest = manifest["config"]["digest"]
    marker = dest / ".image-digest"
    if marker.exists() and marker.read_text().strip() == config_digest:
        print(f"localnet image already unpacked: {config_digest}")
        return 0
    rootfs = dest / "rootfs"
    rootfs.mkdir(parents=True, exist_ok=True)
    for layer in manifest["layers"]:
        digest = layer["digest"]
        blob = _get(f"blobs/{digest}", token)
        algo, want = digest.split(":", 1)
        if algo != "sha256" or hashlib.sha256(blob).hexdigest() != want:
            raise SystemExit(f"digest mismatch for layer {digest}")
        _safe_extract(blob, rootfs)
        print(f"layer {digest[:19]} ok ({len(blob)} bytes)")
    config = json.loads(_get(f"blobs/{config_digest}", token))
    (dest / "config.json").write_text(json.dumps(config, indent=1))
    marker.write_text(config_digest)
    rev = config.get("config", {}).get("Labels", {}).get("org.opencontainers.image.revision")
    print(f"unpacked {REPO}:{tag} config={config_digest} revision={rev}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
