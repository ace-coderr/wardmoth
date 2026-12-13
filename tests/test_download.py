import base64
import hashlib
import io
import tarfile
import zipfile

import pytest

from feeds.download import Caps, UnsafeArchive, check_integrity, extract, fetch, safe_member_path


def tgz(members):
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w:gz") as tf:
        for m in members:
            ti, data = m
            tf.addfile(ti, io.BytesIO(data) if data is not None else None)
    return bio.getvalue()


def reg(name, data=b"x"):
    ti = tarfile.TarInfo(name)
    ti.size = len(data)
    return ti, data


def test_member_paths():
    assert safe_member_path("package/index.js").as_posix() == "package/index.js"
    for bad in ["/etc/passwd", "../x", "a/../../x", "C:/win", "c:\\x", "a\\..\\..\\x", "", "a\x00b"]:
        assert safe_member_path(bad) is None, bad


def test_traversal_and_links_are_refused(tmp_path):
    sym = tarfile.TarInfo("package/link"); sym.type = tarfile.SYMTYPE; sym.linkname = "/etc/passwd"
    hard = tarfile.TarInfo("package/hard"); hard.type = tarfile.LNKTYPE; hard.linkname = "package/index.js"
    fifo = tarfile.TarInfo("package/fifo"); fifo.type = tarfile.FIFOTYPE
    data = tgz([reg("package/index.js", b"ok"), reg("../evil.js", b"pwn"), reg("/abs.js", b"pwn"),
                (sym, None), (hard, None), (fifo, None)])
    ex = extract(data, tmp_path / "r")
    assert ex.files == ["package/index.js"]
    assert not (tmp_path / "evil.js").exists()
    assert len(ex.skipped) == 5
    assert not any(p.is_symlink() for p in (tmp_path / "r").rglob("*"))
    mode = (tmp_path / "r" / "package" / "index.js").stat().st_mode & 0o777
    assert mode & 0o111 == 0


def test_zip_slip_and_zip_symlink(tmp_path):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as zf:
        zf.writestr("pkg/ok.py", "print(1)")
        zf.writestr("../../slip.py", "x")
        zi = zipfile.ZipInfo("pkg/link"); zi.external_attr = (0o120777 << 16)
        zf.writestr(zi, "/etc/passwd")
    ex = extract(bio.getvalue(), tmp_path / "r")
    assert ex.files == ["pkg/ok.py"]
    assert not (tmp_path / "slip.py").exists()


def test_bomb_and_caps(tmp_path):
    bomb = tgz([reg("package/zeros", b"\0" * (5 * 1024 * 1024))])
    with pytest.raises(UnsafeArchive):
        extract(bomb, tmp_path / "a", Caps(max_ratio=50.0))
    many = tgz([reg(f"package/f{i}", b"a") for i in range(60)])
    with pytest.raises(UnsafeArchive):
        extract(many, tmp_path / "b", Caps(max_files=50))
    big = tgz([reg("package/big", b"a" * 2000)])
    ex = extract(big, tmp_path / "c", Caps(max_file_size=1000))
    assert ex.files == [] and "too large" in ex.skipped[0]
    with pytest.raises(UnsafeArchive):
        extract(tgz([reg(f"package/{i}", b"a" * 900) for i in range(5)]), tmp_path / "d", Caps(max_total=2000))
    with pytest.raises(UnsafeArchive):
        extract(b"not an archive at all", tmp_path / "e")


def test_integrity():
    data = b"hello"
    check_integrity(data, "sha256:" + hashlib.sha256(data).hexdigest())
    check_integrity(data, "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode())
    for bad in [None, "sha256:" + "0" * 64, "md5-abc", "sha512-AAAA"]:
        with pytest.raises(UnsafeArchive):
            check_integrity(data, bad)


def test_fetch_refuses_other_hosts():
    for url in ["http://registry.npmjs.org/x.tgz", "https://evil.example/x.tgz",
                "https://user:pw@registry.npmjs.org/x.tgz", "https://registry.npmjs.org:8443/x.tgz",
                "file:///etc/passwd"]:
        with pytest.raises(UnsafeArchive):
            fetch(url, "sha256:" + "0" * 64)


@pytest.mark.parametrize("data", [b"PK\x03\x04" + b"junk" * 20 + b"PK\x05\x06" + b"\x00\x00\x00\x00\x05\x00\x05\x00\xff\x00\x00\x00\xff\xff\x00\x00\x00\x00",
                                  b"\x1f\x8b\x08\x00" + b"not gzip at all" * 5, b"plain text"],
                         ids=["broken zip", "broken gzip", "neither"])
def test_a_malformed_archive_is_refused_like_any_unsafe_one(tmp_path, data):
    with pytest.raises(UnsafeArchive):
        extract(data, tmp_path)


def test_a_member_under_a_file_is_refused(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name in ("package/a", "package/a/b"):
            info = tarfile.TarInfo(name)
            info.size = 1
            t.addfile(info, io.BytesIO(b"x"))
    with pytest.raises(UnsafeArchive):
        extract(buf.getvalue(), tmp_path)
