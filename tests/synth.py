"""Synthetic inputs. Nothing here comes from a real appliance."""

from __future__ import annotations

import base64
from datetime import UTC, datetime

BASE = "dc=vsphere,dc=local"
ADMIN_DN = f"cn=Administrator,cn=Users,{BASE}"
TENANT = f"cn=vsphere.local,cn=Tenants,cn=IdentityManager,cn=Services,{BASE}"


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def name(cn: str, bmp: bool = False) -> bytes:
    value = tlv(0x1E, cn.encode("utf-16-be")) if bmp else tlv(0x0C, cn.encode())
    atv = seq(tlv(0x06, bytes.fromhex("550403")), value)
    return seq(tlv(0x31, atv))


def _time(dt: datetime, generalized: bool) -> bytes:
    if generalized:
        return tlv(0x18, dt.strftime("%Y%m%d%H%M%SZ").encode())
    return tlv(0x17, dt.strftime("%y%m%d%H%M%SZ").encode())


def cert(
    cn: str,
    not_before: datetime,
    not_after: datetime | None = None,
    serial: int = 1,
    generalized: bool = False,
    issuer: str = "CA",
    bmp: bool = False,
    key: bytes = b"k",
    ca: bool | None = None,
) -> bytes:
    """A structurally valid X.509 certificate with a dummy key and signature.

    ca adds a basicConstraints extension with that cA value.
    """
    na = not_after or not_before.replace(year=not_before.year + 2)
    alg = seq(tlv(0x06, bytes.fromhex("2a864886f70d01010b")), tlv(0x05, b""))
    spki = seq(
        seq(tlv(0x06, bytes.fromhex("2a864886f70d010101")), tlv(0x05, b"")), tlv(0x03, b"\x00" + key * 16)
    )
    tbs = seq(
        tlv(0xA0, tlv(0x02, b"\x02")),
        tlv(0x02, serial.to_bytes(4, "big")),
        alg,
        name(issuer),
        seq(_time(not_before, generalized), _time(na, generalized)),
        name(cn, bmp),
        spki,
        *([] if ca is None else [_basic_constraints(ca)]),
    )
    return seq(tbs, alg, tlv(0x03, b"\x00" + b"s" * 32))


def _basic_constraints(ca: bool) -> bytes:
    body = seq(tlv(0x01, b"\xff")) if ca else seq()
    ext = seq(tlv(0x06, bytes.fromhex("551d13")), tlv(0x01, b"\xff"), tlv(0x04, body))
    return tlv(0xA3, seq(ext))


def gt(dt: datetime) -> str:
    return dt.strftime("%Y%m%d%H%M%S.0Z")


def d(y: int, m: int, day: int, h: int = 0, mi: int = 0, s: int = 0) -> datetime:
    return datetime(y, m, day, h, mi, s, tzinfo=UTC)


def entry(dn: str, *attrs: tuple[str, str | bytes]) -> str:
    lines = [f"dn: {dn}"]
    for k, v in attrs:
        if isinstance(v, bytes):
            lines.append(f"{k}:: {base64.b64encode(v).decode()}")
        else:
            lines.append(f"{k}: {v}")
    return "\n".join(lines) + "\n\n"


def user(cn: str, sam: str, created: datetime, *extra: tuple[str, str | bytes]) -> str:
    return entry(
        f"cn={cn},cn=Users,{BASE}",
        ("objectClass", "top"),
        ("objectClass", "user"),
        ("cn", cn),
        ("sAMAccountName", sam),
        ("userPrincipalName", f"{sam}@VSPHERE.LOCAL"),
        ("createTimeStamp", gt(created)),
        ("modifyTimeStamp", gt(created)),
        *extra,
    )


def group(cn: str, members: list[str], modified: datetime) -> str:
    attrs: list[tuple[str, str | bytes]] = [("objectClass", "top"), ("objectClass", "group"), ("cn", cn)]
    attrs += [("member", m) for m in members]
    attrs += [("createTimeStamp", gt(d(2024, 3, 1))), ("modifyTimeStamp", gt(modified))]
    return entry(f"cn={cn},cn=Builtin,{BASE}", *attrs)


def tenant_cred(n: int, leaf: bytes, modified: datetime, chain: bytes | None = None) -> str:
    attrs: list[tuple[str, str | bytes]] = [
        ("objectClass", "vmwSTSTenantCredential"),
        ("cn", f"TenantCredential-{n}"),
        ("userCertificate", leaf),
    ]
    if chain is not None:
        attrs.append(("userCertificate", chain))
    attrs += [("createTimeStamp", gt(d(2024, 3, 1))), ("modifyTimeStamp", gt(modified))]
    return entry(f"cn=TenantCredential-{n},{TENANT}", *attrs)


def idstore(cn: str, url: str, modified: datetime) -> str:
    return entry(
        f"cn={cn},cn=IdentityProviders,{TENANT}",
        ("objectClass", "vmwSTSIdentityStore"),
        ("cn", cn),
        ("vmwSTSDomainName", "corp.example.test"),
        ("vmwSTSProviderType", "IDENTITY_STORE_TYPE_LDAP_WITH_AD_MAPPING"),
        ("vmwSTSConnectionStrings", url),
        ("createTimeStamp", gt(d(2024, 3, 1))),
        ("modifyTimeStamp", gt(modified)),
    )


def relying_party(cn: str, created: datetime) -> str:
    return entry(
        f"cn={cn},cn=RelyingParties,{TENANT}",
        ("objectClass", "vmwSTSRelyingParty"),
        ("cn", cn),
        ("name", cn),
        ("vmwSTSRelyingPartyURL", "https://rp.example.test/"),
        ("createTimeStamp", gt(created)),
        ("modifyTimeStamp", gt(created)),
    )


STS_ISSUED = datetime(2025, 1, 10, tzinfo=UTC)


def baseline_ldif(sts_issued: datetime = STS_ISSUED, extra: str = "") -> str:
    """A small clean directory: two admins, one identity source, one signing credential."""
    admin = user("Administrator", "Administrator", d(2024, 3, 1))
    ops = user("Dana Ruiz", "druiz", d(2024, 6, 2))
    groups = group("Administrators", [ADMIN_DN, f"cn=Dana Ruiz,cn=Users,{BASE}"], d(2024, 6, 2))
    groups += group("SystemConfiguration.Administrators", [ADMIN_DN], d(2024, 3, 1))
    groups += group("LicenseService.Administrators", [ADMIN_DN], d(2024, 3, 1))
    groups += group("SystemConfiguration.BashShellAdministrators", [ADMIN_DN], d(2024, 3, 1))
    sts = tenant_cred(
        1, cert("ssoserverSign", sts_issued, serial=7), d(2025, 1, 10), cert("CA", d(2024, 3, 1))
    )
    ids = idstore("corp.example.test", "ldaps://dc1.corp.example.test:636", d(2024, 3, 1))
    return "version: 1\n\n" + admin + ops + groups + sts + ids + extra


def log_line(ts: str, msg: str) -> str:
    return f"{ts} info vmdird  t@140212345: {msg}"


def bind_fail(ts: str, ip: str, dn: str = ADMIN_DN, method: str = "SASL", code: int = 49) -> str:
    return log_line(
        ts, f'Bind Request Failed ({ip}) error {code}: Protocol version: 3, Bind DN: "{dn}", Method: {method}'
    )


def bind_ok(ts: str, ip: str, dn: str = ADMIN_DN, method: str = "SASL") -> str:
    return log_line(ts, f'Bind Request Succeeded ({ip}) Bind DN: "{dn}", Method: {method}')


def write(ts: str, op: str, dn: str, ip: str, by: str = ADMIN_DN, via: str = "Ext") -> str:
    return log_line(ts, f"{op} Entry ({dn})(from {ip})(by {by})(via {via})(USN 4123,0) (conv Time: 0)")
