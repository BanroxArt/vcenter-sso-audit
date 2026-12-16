"""Bounded, decoding-tolerant reading and safe excerpts for reports."""

from __future__ import annotations

import gzip
import ipaddress
import re
from collections.abc import Iterator
from pathlib import Path

MAX_LINE = 64 * 1024
EXCERPT = 240
_INVISIBLE = re.compile(
    "[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2064\ufeff]"
)


def is_gzip(path: Path) -> bool:
    with path.open("rb") as fh:
        return fh.read(2) == b"\x1f\x8b"


def decode(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8", errors="replace")


def iter_lines(path: Path, max_bytes: int) -> Iterator[str]:
    """Lines of a text or gzip file, stopping after ``max_bytes`` of input.

    Over-long lines are cut, not dropped, so one binary blob cannot hide the
    lines after it.
    """
    opener = gzip.open if is_gzip(path) else open
    read = 0
    with opener(path, "rb") as fh:
        bom = fh.read(2)
        if bom in (b"\xff\xfe", b"\xfe\xff"):
            # UTF-16 (Windows exports): newlines are two bytes, so decode the
            # bounded whole and split it.
            text = (bom + fh.read(max_bytes)).decode("utf-16", errors="replace")
            for line in text.splitlines():
                yield line[:MAX_LINE]
            return
        fh.seek(0)
        while read < max_bytes:
            raw = fh.readline(MAX_LINE)
            if not raw:
                return
            read += len(raw)
            if len(raw) == MAX_LINE and not raw.endswith(b"\n"):
                # Skip the rest of an over-long line.
                while True:
                    more = fh.readline(MAX_LINE)
                    read += len(more)
                    if not more or more.endswith(b"\n") or read >= max_bytes:
                        break
            yield decode(raw).rstrip("\r\n")


def excerpt(text: str, limit: int = EXCERPT) -> str:
    clean = _INVISIBLE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", text)
    clean = re.sub(r"\s+", " ", clean).strip()
    if len(clean) > limit:
        clean = clean[: limit - 3] + "..."
    return clean


_V6 = re.compile(
    r"(?<![\w:.\[\]])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:\.\d{1,3}(?:\.\d{1,3}){3})?(?![\w:.\]]|:\w)"
)


def _defang_v6(m: re.Match[str]) -> str:
    try:
        ipaddress.IPv6Address(m.group(0))
    except ValueError:
        return m.group(0)
    return m.group(0).replace(":", "[:]")


def defang(text: str) -> str:
    """Make IPv4 and IPv6 addresses and URLs unclickable in report text."""
    text = re.sub(r"\bhttps?://", lambda m: m.group(0).replace("http", "hxxp"), text)
    text = re.sub(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b", r"\1[.]\2[.]\3[.]\4", text)
    return _V6.sub(_defang_v6, text)
