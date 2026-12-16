from __future__ import annotations

import hashlib

import pytest
from synth import cert, d

from vcenterssoaudit.der import DerError, parse_certificate, try_parse


def test_utctime_certificate() -> None:
    blob = cert("ssoserverSign", d(2025, 1, 10, 8, 30), serial=0x1234)
    info = parse_certificate(blob)
    assert info.subject_cn == "ssoserverSign"
    assert info.issuer_cn == "CA"
    assert info.not_before == d(2025, 1, 10, 8, 30)
    assert info.not_after == d(2027, 1, 10, 8, 30)
    assert info.serial_hex == "00001234"
    assert info.sha256 == hashlib.sha256(blob).hexdigest()


def test_generalized_time_and_bmp_name() -> None:
    info = parse_certificate(cert("Signer", d(2051, 2, 3), generalized=True, bmp=True))
    assert info.not_before == d(2051, 2, 3)
    assert info.subject_cn == "Signer"


def test_trailing_bytes_not_hashed() -> None:
    blob = cert("x", d(2025, 1, 1))
    assert parse_certificate(blob + b"junk").sha256 == hashlib.sha256(blob).hexdigest()


@pytest.mark.parametrize("blob", [b"", b"\x30", b"\x30\x84\xff\xff\xff\xff", b"\x02\x01\x00", b"\x30\x00"])
def test_garbage(blob: bytes) -> None:
    with pytest.raises((DerError, IndexError)):
        parse_certificate(blob)
    assert try_parse(blob) is None
