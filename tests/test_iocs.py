from __future__ import annotations

from vcenterssoaudit.iocs import IocScanner


def scan(lines: list[str], where: str = "f.txt") -> list[tuple[str, str]]:
    s = IocScanner()
    for i, line in enumerate(lines, 1):
        s.feed(line, i, where)
    return [(f.rule_id, f.subject) for f in s.finish()]


def test_published_address_exact_and_defanged() -> None:
    got = scan(["conn from 23.95.245.183 port 389", "123.95.245.183", "23.95.245.1830", "23.95.245.18"])
    assert got == [("VSA401", "23[.]95[.]245[.]183")]


def test_bonesaw_names() -> None:
    got = scan(
        [
            "temp/extracted_tenant_signer_vc01/vsphere.local-tenantcredential-1.key.pem",
            "drwx /tmp/123",
            "/tmp/1234 is fine",
            "build path E:/CodeFiles/VulnScan/Vcenter/go_teamcheck/",
            "anon_vc01_data.mdb",
        ]
    )
    assert [r for r, _ in got] == ["VSA402", "VSA402", "VSA402", "VSA402"]


def test_sawsnake_pair_needs_both() -> None:
    assert scan(["idp_key.pem"]) == []
    assert scan(["idp_key.pem", "trusted_cert_2.pem"]) == [("VSA402", "SAWSNAKE export names")]


def test_ssh_enable() -> None:
    got = scan(
        ['203.0.113.50 - - "PUT /rest/appliance/access/ssh HTTP/1.1" 200', '"GET /rest/appliance/access/ssh"']
    )
    assert got == [("VSA403", "ssh enable, HTTP 200")]
