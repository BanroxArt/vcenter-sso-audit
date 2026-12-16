"""Walk the evidence, keep a collection log, and route each file to a reader."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from vcenterssoaudit.errors import InputError
from vcenterssoaudit.textio import decode, is_gzip

MAX_FILES = 20_000
SKIP_DIRS = {".git", "__pycache__"}


@dataclass
class Item:
    path: Path
    rel: str
    size: int
    sha256: str
    mtime: str
    kind: str = "unknown"  # ldif, text, binary, skipped


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def walk(paths: list[Path]) -> Iterator[tuple[Path, str]]:
    """Regular files under each path, never following symlinks."""
    count = 0
    for root in paths:
        if root.is_symlink():
            continue
        if root.is_file():
            count += 1
            yield root, root.name
            continue
        if not root.is_dir():
            raise InputError(f"no such file or directory: {root}")
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for name in sorted(filenames):
                p = Path(dirpath) / name
                if p.is_symlink() or not p.is_file():
                    continue
                count += 1
                if count > MAX_FILES:
                    raise InputError(f"more than {MAX_FILES} files; point at a narrower folder")
                yield p, str(p.relative_to(root))


def head_text(path: Path, n: int = 8192) -> tuple[str, bool]:
    """First bytes as text, and whether the file looks binary."""
    if is_gzip(path):
        import gzip

        with gzip.open(path, "rb") as fh:
            raw = fh.read(n)
    else:
        with path.open("rb") as fh:
            raw = fh.read(n)
    utf16 = raw.startswith((b"\xff\xfe", b"\xfe\xff"))
    binary = (b"\x00" in raw) and not utf16
    return decode(raw), binary


def item_for(path: Path, rel: str) -> Item:
    st = path.stat()
    return Item(
        path=path,
        rel=rel,
        size=st.st_size,
        sha256=_sha256(path),
        mtime=datetime.fromtimestamp(st.st_mtime, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
