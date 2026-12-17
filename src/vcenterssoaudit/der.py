"""Just enough DER to read an X.509 certificate's validity, names, fingerprint and public key.

No signature is checked. The STS signing certificate in a
``vmwSTSTenantCredential`` entry is public; we need to know when it was
issued so we can tell whether it was replaced after the exposure window, and
whether its public key (the SubjectPublicKeyInfo) changed. The private key is
never in the certificate.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime

_OID_CN = bytes.fromhex("550403")
_OID_BASIC_CONSTRAINTS = bytes.fromhex("551d13")


class DerError(ValueError):
    pass


@dataclass(frozen=True)
class CertInfo:
    sha256: str
    serial_hex: str
    subject_cn: str | None
    issuer_cn: str | None
    not_before: datetime | None
    not_after: datetime | None
    spki_sha256: str
    is_ca: bool | None = None  # basicConstraints cA, None when the extension is absent


def _tlv(buf: bytes, pos: int) -> tuple[int, int, int, int]:
    """(tag, start of element, start of value, end of value) for the element at ``pos``."""
    if pos + 2 > len(buf):
        raise DerError("truncated")
    tag = buf[pos]
    elem = pos
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > len(buf):
            raise DerError("bad length")
        length = int.from_bytes(buf[pos : pos + n], "big")
        pos += n
    end = pos + length
    if end > len(buf):
        raise DerError("truncated value")
    return tag, elem, pos, end


def _children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    out = []
    pos = start
    while pos < end:
        tag, es, vs, ve = _tlv(buf, pos)
        out.append((tag, es, vs, ve))
        pos = ve
        if len(out) > 64:
            raise DerError("too many elements")
    return out


def _time(tag: int, raw: bytes) -> datetime | None:
    text = raw.decode("ascii", errors="replace")
    try:
        if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            yy = int(text[0:2])
            year = 2000 + yy if yy < 50 else 1900 + yy
            return datetime(
                year,
                int(text[2:4]),
                int(text[4:6]),
                int(text[6:8]),
                int(text[8:10]),
                int(text[10:12]),
                tzinfo=UTC,
            )
        if tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSSZ
            return datetime(
                int(text[0:4]),
                int(text[4:6]),
                int(text[6:8]),
                int(text[8:10]),
                int(text[10:12]),
                int(text[12:14]),
                tzinfo=UTC,
            )
    except (ValueError, IndexError):
        return None
    return None


def _cn(buf: bytes, start: int, end: int) -> str | None:
    # Name ::= SEQUENCE OF SET OF SEQUENCE { type OID, value ANY }
    for _set_tag, _es, ss, se in _children(buf, start, end):
        for _seq_tag, _es2, qs, qe in _children(buf, ss, se):
            parts = _children(buf, qs, qe)
            if len(parts) == 2 and parts[0][0] == 0x06 and buf[parts[0][2] : parts[0][3]] == _OID_CN:
                vt, _es3, vs, ve = parts[1]
                enc = "utf-16-be" if vt == 0x1E else "utf-8"
                return buf[vs:ve].decode(enc, errors="replace")
    return None


def _basic_constraints_ca(buf: bytes, tbs: list[tuple[int, int, int, int]], start: int) -> bool | None:
    """The cA flag from basicConstraints, or None when the certificate has no such extension."""
    for tag, _es, vs, ve in tbs[start:]:
        if tag != 0xA3:  # [3] EXPLICIT Extensions
            continue
        outer = _children(buf, vs, ve)
        if not outer or outer[0][0] != 0x30:
            return None
        for _t, _e, xs, xe in _children(buf, outer[0][2], outer[0][3]):
            parts = _children(buf, xs, xe)
            if not parts or parts[0][0] != 0x06 or buf[parts[0][2] : parts[0][3]] != _OID_BASIC_CONSTRAINTS:
                continue
            octets = parts[-1]
            if octets[0] != 0x04:
                return None
            inner = _children(buf, octets[2], octets[3])
            if not inner or inner[0][0] != 0x30:
                return None
            fields = _children(buf, inner[0][2], inner[0][3])
            if fields and fields[0][0] == 0x01:
                return buf[fields[0][2] : fields[0][3]] != b"\x00"
            return False  # cA defaults to FALSE
    return None


def parse_certificate(blob: bytes) -> CertInfo:
    tag, _es, cs, ce = _tlv(blob, 0)
    if tag != 0x30:
        raise DerError("not a SEQUENCE")
    top = _children(blob, cs, ce)
    if not top or top[0][0] != 0x30:
        raise DerError("no tbsCertificate")
    tbs = _children(blob, top[0][2], top[0][3])
    i = 0
    if tbs and tbs[0][0] == 0xA0:  # [0] EXPLICIT version
        i = 1
    if len(tbs) < i + 6:
        raise DerError("short tbsCertificate")
    serial = blob[tbs[i][2] : tbs[i][3]].hex()
    issuer = tbs[i + 2]
    validity = tbs[i + 3]
    subject = tbs[i + 4]
    times = _children(blob, validity[2], validity[3])
    nb = _time(times[0][0], blob[times[0][2] : times[0][3]]) if len(times) > 0 else None
    na = _time(times[1][0], blob[times[1][2] : times[1][3]]) if len(times) > 1 else None
    # SubjectPublicKeyInfo follows the subject name. Hash the whole element,
    # tag and length included, so two certificates over the same key match.
    spki = tbs[i + 5]
    if spki[0] != 0x30:
        raise DerError("no SubjectPublicKeyInfo")
    return CertInfo(
        sha256=hashlib.sha256(blob[:ce]).hexdigest(),
        serial_hex=serial,
        subject_cn=_cn(blob, subject[2], subject[3]),
        issuer_cn=_cn(blob, issuer[2], issuer[3]),
        not_before=nb,
        not_after=na,
        spki_sha256=hashlib.sha256(blob[spki[1] : spki[3]]).hexdigest(),
        is_ca=_basic_constraints_ca(blob, tbs, i + 6),
    )


def try_parse(blob: bytes) -> CertInfo | None:
    try:
        return parse_certificate(blob)
    except (DerError, IndexError):
        return None
