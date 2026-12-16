from __future__ import annotations

import base64

from vcenterssoaudit.ldif import LdifStats, dn_rdn_value, looks_like_ldif, norm_dn, parse, split_dn


def _parse(text: str) -> tuple[list, LdifStats]:
    st = LdifStats()
    return list(parse(text.splitlines(), st)), st


def test_folded_lines_base64_and_comments() -> None:
    dn64 = base64.b64encode("cn=Jörg Ops,cn=Users,dc=vsphere,dc=local".encode()).decode()
    text = (
        "version: 1\n"
        "# a comment\n"
        f"dn:: {dn64}\n"
        "objectClass: user\n"
        "displayName: a very long display name that ldapsearch\n"
        "  folded onto two lines\n"
        "\n"
    )
    entries, st = _parse(text)
    assert st.entries == 1
    e = entries[0]
    assert e.dn.startswith("cn=Jörg Ops")
    assert e.first("displayname") == "a very long display name that ldapsearch folded onto two lines"


def test_secret_values_dropped_and_counted() -> None:
    secret = base64.b64encode(b"synthetic-key-bytes").decode()
    text = (
        "dn: cn=TenantCredential-1,cn=x\n"
        "objectClass: vmwSTSTenantCredential\n"
        f"vmwSTSPrivateKey:: {secret}\n"
        "krbPrincipalKey: plaintextlooking\n"
        "vmwSRPSecret;binary:: AAAA\n"
        "userPassword: hunter2\n"
    )
    entries, st = _parse(text)
    e = entries[0]
    assert e.secret_attrs == {"vmwstsprivatekey", "krbprincipalkey", "vmwsrpsecret", "userpassword"}
    assert st.secret_values_dropped == 4
    dump = repr(e)
    for v in (secret, "plaintextlooking", "hunter2", "AAAA"):
        assert v not in dump


def test_change_records_and_urls_skipped() -> None:
    text = (
        "dn: cn=a,dc=x\nchangetype: modify\nreplace: member\nmember: cn=b\n\n"
        "dn: cn=c,dc=x\njpegPhoto:< file:///etc/passwd\ncn: c\n\n"
    )
    entries, st = _parse(text)
    assert [e.dn for e in entries] == ["cn=c,dc=x"]
    assert st.skipped_change_records == 1
    assert st.url_values == 1
    assert "jpegphoto" not in entries[0].attrs


def test_bad_lines_counted_not_fatal() -> None:
    entries, st = _parse("garbage before\ndn: cn=a\nno colon here\ncn: a\n")
    assert len(entries) == 1 and st.bad_lines == 2


def test_attribute_options_and_case() -> None:
    entries, _ = _parse("DN: cn=a\nuserCertificate;binary:: AQID\nCN: a\n")
    assert entries[0].binary["usercertificate"] == [b"\x01\x02\x03"]
    assert entries[0].first("cn") == "a"


def test_dn_helpers() -> None:
    assert split_dn(r"cn=Smith\, J,cn=Users,dc=x") == [r"cn=Smith\, J", "cn=Users", "dc=x"]
    assert dn_rdn_value("cn=Service Monitor,cn=Users,dc=vsphere,dc=local") == "Service Monitor"
    assert norm_dn("CN=Administrators, CN=Builtin ,DC=vsphere") == "cn=administrators,cn=builtin,dc=vsphere"


def test_looks_like_ldif() -> None:
    assert looks_like_ldif("# export\nversion: 1\n\ndn: cn=a\n")
    assert not looks_like_ldif("2026-11-29T00:00:00Z info vmdird\n")
