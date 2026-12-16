"""LDIF reader (RFC 2849 content records) that never keeps secret values.

vmdir is an LDAP server, so ``ldapsearch -LLL`` output is the natural export.
The reader handles folded lines, ``::`` base64 values, ``:<`` URL values
(recorded, never fetched), comments, the ``version:`` line and ``dn:`` lines
in either encoding. Change records (``changetype:``) are skipped.

Attributes that hold key material are dropped as they are read. Only the
fact that they were present is kept, so a careless export cannot end up
quoted in a report.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

# Lower-cased attribute names whose values are key material or password data.
# vmwSTSPrivateKey, krbPrincipalKey and vmwSRPSecret are the three Hive Pro
# names; the rest are other secret-bearing attributes defined in the vmdir
# schema (lightwave vmdir/config/vmdirschema.ldif).
SECRET_ATTRS = frozenset(
    {
        "vmwstsprivatekey",
        "krbprincipalkey",
        "vmwsrpsecret",
        "krbmkey",
        "krbpwdhistory",
        "userpassword",
        "olduserpassword",
        "vmwstspassword",
        "replbindpassword",
        "privatekey",
        "unicodepwd",
        "dbcspwd",
    }
)

# Values we decode as bytes rather than text.
BINARY_ATTRS = frozenset({"usercertificate", "cacertificate", "objectguid", "objectsid"})

MAX_VALUES_PER_ATTR = 100_000


@dataclass
class Entry:
    dn: str
    attrs: dict[str, list[str]] = field(default_factory=dict)
    binary: dict[str, list[bytes]] = field(default_factory=dict)
    secret_attrs: set[str] = field(default_factory=set)
    line: int = 0

    def first(self, name: str) -> str | None:
        vals = self.attrs.get(name.lower())
        return vals[0] if vals else None

    def all(self, name: str) -> list[str]:
        return self.attrs.get(name.lower(), [])

    @property
    def object_classes(self) -> set[str]:
        return {v.lower() for v in self.all("objectclass")}


@dataclass
class LdifStats:
    entries: int = 0
    skipped_change_records: int = 0
    url_values: int = 0
    bad_lines: int = 0
    secret_values_dropped: int = 0


def _unfold(lines: Iterable[str]) -> Iterator[tuple[int, str]]:
    """Join RFC 2849 continuation lines (a leading single space)."""
    buf: str | None = None
    start = 0
    for no, raw in enumerate(lines, 1):
        line = raw.rstrip("\r\n")
        if line.startswith(" ") and buf is not None:
            buf += line[1:]
            continue
        if buf is not None:
            yield start, buf
        buf, start = line, no
    if buf is not None:
        yield start, buf


def _split(line: str) -> tuple[str, str, str] | None:
    """(attribute, kind, value) where kind is ':' text, '::' base64 or ':<' URL."""
    colon = line.find(":")
    if colon <= 0:
        return None
    name = line[:colon].strip()
    rest = line[colon + 1 :]
    if rest.startswith(":"):
        return name, "::", rest[1:].strip()
    if rest.startswith("<"):
        return name, ":<", rest[1:].strip()
    return name, ":", rest[1:] if rest.startswith(" ") else rest


def parse(lines: Iterable[str], stats: LdifStats | None = None) -> Iterator[Entry]:
    st = stats if stats is not None else LdifStats()
    cur: Entry | None = None
    change_record = False

    def finish() -> Entry | None:
        nonlocal cur, change_record
        done = cur if (cur is not None and not change_record) else None
        if cur is not None and change_record:
            st.skipped_change_records += 1
        cur, change_record = None, False
        return done

    for no, line in _unfold(lines):
        if line == "":
            done = finish()
            if done is not None:
                st.entries += 1
                yield done
            continue
        if line.startswith("#"):
            continue
        parts = _split(line)
        if parts is None:
            st.bad_lines += 1
            continue
        name, kind, value = parts
        # Attribute options such as ;binary or ;lang-en do not change meaning here.
        key = name.split(";", 1)[0].lower()
        if cur is None:
            if key == "version":
                continue
            if key != "dn":
                st.bad_lines += 1
                continue
            dn = _text(kind, value)
            cur = Entry(dn=dn if dn is not None else "", line=no)
            continue
        if key == "changetype":
            change_record = True
            continue
        if key in SECRET_ATTRS:
            cur.secret_attrs.add(key)
            st.secret_values_dropped += 1
            continue
        if kind == ":<":
            st.url_values += 1
            continue
        if key in BINARY_ATTRS:
            blob = _bytes(kind, value)
            if blob is not None and len(cur.binary.setdefault(key, [])) < MAX_VALUES_PER_ATTR:
                cur.binary[key].append(blob)
            continue
        text = _text(kind, value)
        if text is None:
            st.bad_lines += 1
            continue
        vals = cur.attrs.setdefault(key, [])
        if len(vals) < MAX_VALUES_PER_ATTR:
            vals.append(text)
    done = finish()
    if done is not None:
        st.entries += 1
        yield done


def _bytes(kind: str, value: str) -> bytes | None:
    if kind == "::":
        try:
            return base64.b64decode(value, validate=False)
        except (binascii.Error, ValueError):
            return None
    return value.encode("utf-8", errors="replace")


def _text(kind: str, value: str) -> str | None:
    if kind == "::":
        blob = _bytes(kind, value)
        return None if blob is None else blob.decode("utf-8", errors="replace")
    return value


def looks_like_ldif(head: str) -> bool:
    """True when the first non-comment, non-version line is a ``dn:`` line."""
    for line in head.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.lower().startswith("version:"):
            continue
        return s.lower().startswith("dn:")
    return False


def dn_rdn_value(dn: str) -> str:
    """Value of the first RDN: ``cn=Service Monitor,cn=Users,...`` gives ``Service Monitor``."""
    first = split_dn(dn)[0] if dn else ""
    return first.split("=", 1)[1] if "=" in first else first


def split_dn(dn: str) -> list[str]:
    """Split a DN on unescaped commas (RFC 4514 backslash escapes respected)."""
    out: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in dn:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            buf.append(ch)
            escaped = True
        elif ch == ",":
            out.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    out.append("".join(buf).strip())
    return out


def norm_dn(dn: str) -> str:
    """Case-folded DN with spaces around separators removed, for comparison."""
    parts = []
    for rdn in split_dn(dn):
        if "=" in rdn:
            k, v = rdn.split("=", 1)
            parts.append(f"{k.strip().lower()}={v.strip().lower()}")
        else:
            parts.append(rdn.strip().lower())
    return ",".join(parts)
