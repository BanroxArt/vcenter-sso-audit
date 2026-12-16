"""Regression tests for the fixes from the December 16, 2026 review."""

from __future__ import annotations

import io
import json
from contextlib import redirect_stdout
from pathlib import Path

import pytest
from synth import (
    ADMIN_DN,
    BASE,
    baseline_ldif,
    bind_fail,
    cert,
    d,
    entry,
    gt,
    idstore,
    log_line,
    tenant_cred,
    user,
    write,
)

from vcenterssoaudit import directory
from vcenterssoaudit.cli import DEFAULT_SINCE, main
from vcenterssoaudit.ldif import parse
from vcenterssoaudit.model import Finding, Options
from vcenterssoaudit.rotation import compare
from vcenterssoaudit.textio import defang

APPROVED = frozenset({"administrator", "druiz"})


def scan_json(tmp: Path, *args: str) -> tuple[int, dict[str, object], str]:
    out = tmp / "r.json"
    rc = main(["scan", *args, "--json", str(out), "--quiet"])
    return rc, json.loads(out.read_text()), out.read_text()


def rules(rep: dict[str, object]) -> set[str]:
    fs = rep["findings"]
    assert isinstance(fs, list)
    return {f["rule_id"] for f in fs}


def findings_of(text: str, **kw: object) -> list[Finding]:
    opts = Options(since=d(2026, 7, 1), **kw)  # type: ignore[arg-type]
    return directory.check(directory.build(parse(text.splitlines()), opts), opts, "sso.ldif")


def old_cred(when: object, serial: int, key: bytes = b"k") -> str:
    return tenant_cred(
        1,
        cert("ssoserverSign", when, serial=serial, key=key),  # type: ignore[arg-type]
        when,  # type: ignore[arg-type]
        cert("CA", d(2024, 3, 1)),
    )


OLD = old_cred(d(2025, 1, 10), 7)


# 1. Without --patched-on the window ends at the scan time.
def test_window_ends_at_scan_time_without_patched_on(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "s.ldif").write_text(baseline_ldif(sts_issued=d(2026, 10, 15)))
    rc, rep, _ = scan_json(tmp_path, str(ev), "--approved", str(_approved(tmp_path)))
    assert "VSA201" in rules(rep)
    opts = rep["options"]
    assert isinstance(opts, dict)
    assert opts["patched_on"] is None and opts["window_end"] == opts["scanned_at"]
    notes = rep["notes"]
    assert isinstance(notes, list) and any("--patched-on not given" in n for n in notes)
    assert rc == 1


def test_window_end_function() -> None:
    o = Options(since=d(2026, 7, 1), scanned_at=d(2026, 12, 16))
    assert directory.window_end(o) == d(2026, 12, 16)
    o = Options(since=d(2026, 7, 1), scanned_at=d(2026, 12, 16), patched_on=d(2026, 12, 1))
    assert directory.window_end(o) == d(2026, 12, 1)


def _approved(tmp: Path) -> Path:
    p = tmp / "approved.txt"
    p.write_text("administrator\ndruiz\n")
    return p


# 2. Rotation compares the public key, not only the certificate.
def test_new_certificate_same_key_is_not_rotated(tmp_path: Path) -> None:
    b = tmp_path / "b.ldif"
    b.write_text(baseline_ldif())
    a = tmp_path / "a.ldif"
    a.write_text(baseline_ldif().replace(OLD, old_cred(d(2026, 12, 3), 8)))
    r = compare(b, a)
    assert r.verdict == "not_rotated"
    assert r.reused == [] and len(r.keys_reused) == 1
    assert any("public key did not" in n for n in r.notes)
    assert main(["rotation", str(b), str(a)]) == 1


def test_new_key_is_rotated(tmp_path: Path) -> None:
    b = tmp_path / "b.ldif"
    b.write_text(baseline_ldif())
    a = tmp_path / "a.ldif"
    a.write_text(baseline_ldif().replace(OLD, old_cred(d(2026, 12, 3), 8, b"n")))
    r = compare(b, a)
    assert r.verdict == "rotated" and r.keys_reused == []
    assert r.keys_before != r.keys_after


# 3. rotation --patched-on.
def test_rotation_replacement_before_patch_is_not_rotated(tmp_path: Path) -> None:
    b = tmp_path / "b.ldif"
    b.write_text(baseline_ldif())
    a = tmp_path / "a.ldif"
    a.write_text(baseline_ldif().replace(OLD, old_cred(d(2025, 1, 1), 9, b"n")))
    assert compare(b, a).verdict == "rotated"
    r = compare(b, a, d(2026, 12, 1))
    assert r.verdict == "not_rotated"
    assert any("before --patched-on" in n for n in r.notes)
    assert main(["rotation", str(b), str(a), "--patched-on", "2026-12-01"]) == 1
    c = tmp_path / "c.ldif"
    c.write_text(baseline_ldif().replace(OLD, old_cred(d(2026, 12, 3), 9, b"n")))
    assert main(["rotation", str(b), str(c), "--patched-on", "2026-12-01"]) == 0


# 4. Nested groups.
def _grp(cn: str, members: list[str]) -> str:
    attrs: list[tuple[str, str | bytes]] = [("objectClass", "top"), ("objectClass", "group"), ("cn", cn)]
    attrs += [("member", m) for m in members]
    attrs += [("createTimeStamp", gt(d(2024, 3, 1))), ("modifyTimeStamp", gt(d(2024, 5, 1)))]
    return entry(f"cn={cn},cn=Users,{BASE}", *attrs)


def nested_text() -> str:
    helper = f"cn=Ops Helper,cn=Users,{BASE}"
    text = baseline_ldif().replace(
        f"member: cn=Dana Ruiz,cn=Users,{BASE}",
        f"member: cn=Dana Ruiz,cn=Users,{BASE}\nmember: cn=Infra,cn=Users,{BASE}",
    )
    text += user("Ops Helper", "opshelp", d(2026, 11, 20))
    text += _grp("OpsTeam", [helper])
    text += _grp("Infra", [f"cn=OpsTeam,cn=Users,{BASE}", f"cn=Loop,cn=Users,{BASE}"])
    text += _grp("Loop", [f"cn=Infra,cn=Users,{BASE}"])
    return text


def test_nested_group_member_created_in_window_is_high() -> None:
    fs = findings_of(nested_text(), approved=APPROVED, have_approved=True)
    hit = [f for f in fs if f.rule_id == "VSA103" and f.subject == "Ops Helper"]
    assert hit and "member of OpsTeam via Infra via Administrators" in hit[0].evidence[0]
    assert any(f.rule_id == "VSA101" and f.subject == "Ops Helper" for f in fs)
    assert not any(f.rule_id == "VSA107" and f.subject == "Ops Helper" for f in fs)
    # The nested groups themselves are routes, not unapproved accounts.
    assert not any(f.rule_id == "VSA101" and f.subject in {"OpsTeam", "Loop"} for f in fs)


def test_nested_cycle_terminates() -> None:
    opts = Options(since=d(2026, 7, 1))
    dd = directory.build(parse(nested_text().splitlines()), opts)
    admins = next(g for g in dd.groups.values() if "cn=Administrators" in g.dn)
    got = directory.members(dd, admins)
    assert len(got) < 20


def test_nested_published_name(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "s.ldif").write_text(nested_text())
    rc, rep, _ = scan_json(
        tmp_path, str(ev), "--approved", str(_approved(tmp_path)), "--patched-on", "2026-12-01"
    )
    assert rep["triage_label"] == "compromise_likely" and rc == 1


# 5. VSA306 cuts the line at the attribute name.
SENTINELS = ("SENTINELVALUE123", "SENTINEL2", "c2VjcmV0")


def test_vsa306_never_prints_values(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    lines = [
        log_line(
            "2026-11-29T03:13:10Z",
            "Search Request: attrs vmwSTSPrivateKey value SENTINELVALUE123== from 203.0.113.50",
        ),
        log_line(
            "2026-11-29T03:13:11Z",
            '{"attrs":["krbPrincipalKey"],"values":["SENTINEL2"],"pem":"c2VjcmV0"} client 203.0.113.51',
        ),
    ]
    (ev / "siem.log").write_text("\n".join(lines) + "\n")
    out = tmp_path / "r.json"
    main(["scan", str(ev), "--json", str(out)])
    text = (tmp_path / "r.json").read_text()
    rep = json.loads(text)
    hits = [f for f in rep["findings"] if f["rule_id"] == "VSA306"]
    assert len(hits) == 2
    buf = io.StringIO()
    with redirect_stdout(buf):
        main(["scan", str(ev)])
    blob = text + buf.getvalue()
    for s in SENTINELS:
        assert s not in blob
    assert all(any("cut after attribute name" in e for e in f["evidence"]) for f in hits)


# 6. File names.
def test_sawsnake_pair_as_file_names(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    (ev / "loot").mkdir(parents=True)
    (ev / "loot" / "idp_key.pem").write_bytes(b"\x00\x01binary")
    (ev / "loot" / "trusted_cert_2.pem").write_bytes(b"\x00\x01binary")
    _, rep, _ = scan_json(tmp_path, str(ev))
    assert "VSA402" in rules(rep)


def test_sawsnake_pair_split_across_folders_is_quiet(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    (ev / "a").mkdir(parents=True)
    (ev / "b").mkdir()
    (ev / "a" / "idp_key.pem").write_text("x")
    (ev / "b" / "trusted_cert_2.pem").write_text("y")
    _, rep, _ = scan_json(tmp_path, str(ev))
    assert "VSA402" not in rules(rep)


def test_bonesaw_name_as_file_name(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "anon_vc01_data.mdb").write_bytes(b"\x00mdb")
    _, rep, _ = scan_json(tmp_path, str(ev))
    assert "VSA402" in rules(rep)


# 7. Default --since covers CVE-2026-59309.
def test_default_since_covers_july() -> None:
    assert d(2026, 7, 1) == DEFAULT_SINCE


def test_august_admin_flagged_by_default(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    svc = f"cn=Aug Admin,cn=Users,{BASE}"
    text = baseline_ldif(sts_issued=d(2026, 12, 5), extra=user("Aug Admin", "augadm", d(2026, 8, 10)))
    text = text.replace(
        f"member: {ADMIN_DN}\nmember: cn=Dana Ruiz,cn=Users,{BASE}",
        f"member: {ADMIN_DN}\nmember: cn=Dana Ruiz,cn=Users,{BASE}\nmember: {svc}",
    )
    (ev / "s.ldif").write_text(text)
    _, rep, _ = scan_json(
        tmp_path, str(ev), "--approved", str(_approved(tmp_path)), "--patched-on", "2026-12-01"
    )
    assert any(
        f["rule_id"] == "VSA103" and f["subject"] == "Aug Admin"
        for f in rep["findings"]  # type: ignore[union-attr]
    )


# 8. Every host in a connection string value.
def test_connection_string_with_two_urls() -> None:
    text = baseline_ldif(
        extra=idstore(
            "multi", "ldaps://dc1.corp.example.test:636 ldaps://evil.example.test:636", d(2024, 3, 1)
        )
    )
    fs = findings_of(text, allowed_idp_hosts=frozenset({"dc1.corp.example.test"}))
    assert any(f.rule_id == "VSA203" and "evil.example.test" in f.evidence[0] for f in fs)
    assert directory.connection_hosts("ldaps://a.test:636,ldaps://B.test") == ["a.test", "b.test"]
    assert directory.connection_hosts("dc2.corp.example.test:389") == ["dc2.corp.example.test"]


# 9. Defanging.
@pytest.mark.parametrize(
    ("raw", "want"),
    [
        ("from 203.0.113.5", "from 203[.]0[.]113[.]5"),
        ("(2001:db8::5)", "(2001[:]db8[:][:]5)"),
        ("at 12:30:45", "at 12:30:45"),
        ("https://x.test/", "hxxps://x.test/"),
    ],
)
def test_defang(raw: str, want: str) -> None:
    assert defang(raw) == want
    assert defang(want) == want


def test_vmdir_findings_defang_addresses(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    lines = [
        bind_fail("2026-11-29T03:12:44Z", "203.0.113.50"),
        write("2026-11-29T03:12:45Z", "Add", f"cn=Service Monitor,cn=Users,{BASE}", "203.0.113.50"),
        bind_fail("2026-11-29T04:00:00Z", "2001:db8::77"),
        write("2026-11-29T04:00:05Z", "Add", f"cn=Other,cn=Users,{BASE}", "2001:db8::77"),
    ]
    (ev / "vmdird.log").write_text("\n".join(lines) + "\n")
    out = tmp_path / "r.json"
    main(["scan", str(ev), "--admin-net", "198.51.100.0/24", "--json", str(out)])
    rep = json.loads(out.read_text())
    vm = [f for f in rep["findings"] if f["rule_id"].startswith("VSA3")]
    assert {f["rule_id"] for f in vm} >= {"VSA301", "VSA302", "VSA304"}
    blob = json.dumps(vm)
    assert "203.0.113.50" not in blob and "2001:db8::77" not in blob
    assert "203[.]0[.]113[.]50" in blob and "2001[:]db8[:][:]77" in blob


# 10. VSA403 failed attempts.
def test_ssh_enable_failed_is_low(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "vami.log").write_text(
        '203.0.113.50 - - [29/Nov/2026:03:31:09 +0000] "PUT /rest/appliance/access/ssh HTTP/1.1" 401 0\n'
        '198.51.100.9 - - [29/Nov/2026:03:40:09 +0000] "PUT /rest/appliance/access/ssh HTTP/1.1" 200 0\n'
    )
    _, rep, _ = scan_json(tmp_path, str(ev))
    got = {f["subject"]: f["severity"] for f in rep["findings"] if f["rule_id"] == "VSA403"}  # type: ignore[union-attr]
    assert got == {"ssh enable attempt, HTTP 401": "low", "ssh enable, HTTP 200": "medium"}
    assert rep["triage_label"] == "investigate"


def test_ssh_enable_failed_alone_is_lead(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "s.ldif").write_text(baseline_ldif(sts_issued=d(2026, 12, 5)))
    (ev / "vami.log").write_text(
        '203.0.113.50 - - [29/Nov/2026:03:31:09 +0000] "PUT /rest/appliance/access/ssh HTTP/1.1" 401 0\n'
    )
    rc, rep, _ = scan_json(
        tmp_path, str(ev), "--approved", str(_approved(tmp_path)), "--patched-on", "2026-12-01"
    )
    assert rep["triage_label"] == "leads_only" and rc == 0
