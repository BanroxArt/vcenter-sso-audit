"""Regression tests for the second re-check of December 16, 2026."""

from __future__ import annotations

import io
import json
from contextlib import redirect_stdout
from pathlib import Path

import pytest
from synth import ADMIN_DN, BASE, baseline_ldif, cert, d, entry, gt, idstore, user

from vcenterssoaudit import directory
from vcenterssoaudit.cli import main
from vcenterssoaudit.der import parse_certificate
from vcenterssoaudit.ldif import parse
from vcenterssoaudit.model import Finding, Options
from vcenterssoaudit.rotation import compare
from vcenterssoaudit.vmdirlog import line_addresses

SENTINEL = "SENTINELBEFORE2"


def run_scan(tmp: Path, ev: Path, *args: str) -> tuple[dict[str, object], str]:
    out = tmp / "r.json"
    main(["scan", str(ev), *args, "--json", str(out), "--quiet"])
    text = out.read_text()
    buf = io.StringIO()
    with redirect_stdout(buf):
        main(["scan", str(ev), *args])
    return json.loads(text), text + buf.getvalue()


def vsa306(rep: dict[str, object]) -> list[dict[str, object]]:
    fs = rep["findings"]
    assert isinstance(fs, list)
    return [f for f in fs if f["rule_id"] == "VSA306"]


# 1. VSA306 prints the time, address and attribute name, nothing else, in every format.
VALUE_BEFORE_NAME = {
    "iso_z": "2026-11-29T03:13:10Z info vmdird t@1: client 203.0.113.50 {s} returned vmwSTSPrivateKey",
    "iso_offset": "2026-11-29T12:13:10+09:00 info vmdird t@1: 203.0.113.50 {s} attrs=vmwSTSPrivateKey",
    "syslog": "<14>Nov 29 03:13:10 vc vmdird: from 203.0.113.50 value {s} for krbPrincipalKey",
    "json": '{{"ts":"2026-11-29T03:13:10Z","src":"203.0.113.50","value":"{s}","attr":"vmwSRPSecret"}}',
    "cef": "CEF:0|vmware|vmdir|8|search|search|5|src=203.0.113.50 cs1={s} cs2=vmwSTSPrivateKey",
    "name_at_end": "2026-11-29T03:13:10Z vmdird 203.0.113.50 {s}:vmwSTSPrivateKey",
}


@pytest.mark.parametrize("fmt", sorted(VALUE_BEFORE_NAME))
def test_vsa306_value_before_name_never_printed(tmp_path: Path, fmt: str) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "siem.log").write_text(VALUE_BEFORE_NAME[fmt].format(s=SENTINEL) + "\n")
    rep, blob = run_scan(tmp_path, ev, "--year", "2026")
    hits = vsa306(rep)
    assert len(hits) == 1
    assert SENTINEL not in blob
    ev_lines = hits[0]["evidence"]
    assert isinstance(ev_lines, list) and len(ev_lines) == 4
    assert ev_lines[0].startswith("time ")
    assert ev_lines[1] == "address 203[.]0[.]113[.]50"
    assert ev_lines[2].startswith("attribute ")
    assert ev_lines[3] == "line text not printed: it may hold key material"


def test_vsa306_time_is_reported(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "siem.log").write_text(VALUE_BEFORE_NAME["iso_offset"].format(s=SENTINEL) + "\n")
    rep, _ = run_scan(tmp_path, ev)
    assert vsa306(rep)[0]["evidence"][0] == "time 2026-11-29T03:13:10Z"  # type: ignore[index]


# 6. IPv6-only lines.
def test_vsa306_ipv6_only_line(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "siem.log").write_text(
        f"2026-11-29T03:13:10Z vmdird client [2001:db8::77]:50122 {SENTINEL} returned vmwSTSPrivateKey\n"
        f"2026-11-29T03:13:11Z vmdird client ::1 {SENTINEL} returned vmwSTSPrivateKey\n"
    )
    rep, blob = run_scan(tmp_path, ev)
    hits = vsa306(rep)
    assert len(hits) == 1
    assert hits[0]["subject"] == "2001[:]db8[:][:]77"
    assert SENTINEL not in blob and "2001:db8::77" not in blob


def test_line_addresses_skips_times() -> None:
    line = "2026-11-29T03:13:10.123Z a 192.0.2.5:389 (2001:db8::5), 2001:db8::9."
    got = [str(a) for a in line_addresses(line)]
    assert got == ["192.0.2.5", "2001:db8::5", "2001:db8::9"]


# 2. The signing leaf is chosen by rule, not by position.
LEAF = cert("ssoserverSign", d(2025, 1, 10), serial=7)
CA_OLD = cert("CA", d(2024, 3, 1), serial=1, key=b"c")
CA_NEW = cert("CA", d(2026, 12, 2), serial=2, key=b"C")


def cred_ldif(first: bytes, second: bytes) -> str:
    return entry(
        f"cn=TenantCredential-1,cn=vsphere.local,cn=Tenants,cn=IdentityManager,cn=Services,{BASE}",
        ("objectClass", "vmwSTSTenantCredential"),
        ("cn", "TenantCredential-1"),
        ("userCertificate", first),
        ("userCertificate", second),
        ("createTimeStamp", gt(d(2024, 3, 1))),
        ("modifyTimeStamp", gt(d(2025, 1, 10))),
    )


def two(tmp: Path, before: str, after: str) -> tuple[Path, Path]:
    b, a = tmp / "b.ldif", tmp / "a.ldif"
    b.write_text("version: 1\n\n" + before)
    a.write_text("version: 1\n\n" + after)
    return b, a


def test_reordered_chain_with_new_ca_is_not_rotated(tmp_path: Path) -> None:
    b, a = two(tmp_path, cred_ldif(LEAF, CA_OLD), cred_ldif(CA_NEW, LEAF))
    r = compare(b, a)
    assert r.verdict == "not_rotated"
    assert r.reused == [parse_certificate(LEAF).sha256]


def test_reordered_chain_with_new_leaf_is_rotated(tmp_path: Path) -> None:
    new_leaf = cert("ssoserverSign", d(2026, 12, 3), serial=8, key=b"n")
    b, a = two(tmp_path, cred_ldif(LEAF, CA_OLD), cred_ldif(CA_OLD, new_leaf))
    r = compare(b, a)
    assert r.verdict == "rotated"
    assert r.signing_after == [parse_certificate(new_leaf).sha256]


def test_basic_constraints_decides_leaf() -> None:
    leaf = parse_certificate(cert("signer", d(2025, 1, 1), issuer="Corp Issuing", ca=False))
    ca = parse_certificate(cert("Corp Root", d(2024, 1, 1), issuer="Corp Root 2", ca=True))
    assert leaf.is_ca is False and ca.is_ca is True
    assert parse_certificate(LEAF).is_ca is None
    assert directory.pick_leaf([ca, leaf]) == (leaf, True)
    assert directory.pick_leaf([leaf, ca]) == (leaf, True)


def test_leaf_that_cannot_be_told_apart_blocks_rotated(tmp_path: Path) -> None:
    x = cert("alpha", d(2026, 12, 3), issuer="Other", serial=3, key=b"x")
    y = cert("beta", d(2026, 12, 3), issuer="Other", serial=4, key=b"y")
    b, a = two(tmp_path, cred_ldif(LEAF, CA_OLD), cred_ldif(x, y))
    r = compare(b, a)
    assert r.verdict == "insufficient_data"
    assert any("could not tell the signing certificate" in n for n in r.notes)


def test_scan_summary_names_rule_picked_leaf(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "s.ldif").write_text("version: 1\n\n" + cred_ldif(CA_OLD, LEAF))
    rep, _ = run_scan(tmp_path, ev)
    cov = json.dumps(rep)
    assert '"leaf_subject_cn": "ssoserverSign"' in cov and '"leaf_picked_by_rule": true' in cov


# 3. Identity source hosts are defanged in the JSON summary.
def test_identity_source_hosts_defanged(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    text = baseline_ldif(extra=idstore("ipsrc", "ldaps://198.51.100.200:636", d(2024, 3, 1)))
    (ev / "s.ldif").write_text(text)
    _, blob = run_scan(tmp_path, ev)
    assert "198.51.100.200" not in blob
    assert "198[.]51[.]100[.]200" in blob


# 4. Copied tool files at relative tmp/ paths.
@pytest.mark.parametrize("text", ["copied tmp/sss to the share", "tmp/123.key", "evidence/tmp/dbr.rar here"])
def test_relative_tmp_paths_in_text(tmp_path: Path, text: str) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "notes.txt").write_text(text + "\n")
    rep, _ = run_scan(tmp_path, ev)
    assert any(f["rule_id"] == "VSA402" for f in rep["findings"])  # type: ignore[union-attr]


def test_relative_tmp_file_name(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    (ev / "tmp").mkdir(parents=True)
    (ev / "tmp" / "sss").write_bytes(b"\x00")
    rep, _ = run_scan(tmp_path, ev)
    assert any(f["rule_id"] == "VSA402" for f in rep["findings"])  # type: ignore[union-attr]


@pytest.mark.parametrize("text", ["/tmp/1234-report.csv", "mytmp/sss", "tmp/sssd.conf", "tmp/123.keys"])
def test_tmp_near_misses_are_quiet(tmp_path: Path, text: str) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "notes.txt").write_text(text + "\n")
    rep, _ = run_scan(tmp_path, ev)
    assert not any(f["rule_id"] == "VSA402" for f in rep["findings"])  # type: ignore[union-attr]


# 5. SAWSNAKE pair matches whole file names only.
def test_sawsnake_lookalike_names_are_quiet(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    (ev / "loot").mkdir(parents=True)
    (ev / "loot" / "idp_key.pem.txt").write_text("x")
    (ev / "loot" / "my_trusted_cert_2.pem").write_text("y")
    (ev / "list.txt").write_text("idp_key.pem.bak and my_trusted_cert_2.pem\n")
    rep, _ = run_scan(tmp_path, ev)
    assert not any(f["subject"] == "SAWSNAKE export names" for f in rep["findings"])  # type: ignore[union-attr]


def test_sawsnake_names_in_a_sentence_still_match(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "list.txt").write_text("found idp_key.pem, then trusted_cert_2.pem.\n")
    rep, _ = run_scan(tmp_path, ev)
    assert any(f["subject"] == "SAWSNAKE export names" for f in rep["findings"])  # type: ignore[union-attr]


# 7. A user reached through two nested paths is listed once.
def _grp(cn: str, members: list[str]) -> str:
    attrs: list[tuple[str, str | bytes]] = [("objectClass", "top"), ("objectClass", "group"), ("cn", cn)]
    attrs += [("member", m) for m in members]
    attrs += [("createTimeStamp", gt(d(2024, 3, 1))), ("modifyTimeStamp", gt(d(2024, 3, 1)))]
    return entry(f"cn={cn},cn=Users,{BASE}", *attrs)


def test_diamond_member_listed_once() -> None:
    helper = f"cn=Ops Helper,cn=Users,{BASE}"
    text = baseline_ldif(extra=user("Ops Helper", "opshelp", d(2026, 9, 1)))
    text = text.replace(
        f"member: {ADMIN_DN}\nmember: cn=Dana Ruiz,cn=Users,{BASE}",
        f"member: {ADMIN_DN}\nmember: cn=Dana Ruiz,cn=Users,{BASE}\n"
        f"member: cn=TeamA,cn=Users,{BASE}\nmember: cn=TeamB,cn=Users,{BASE}",
    )
    text += _grp("TeamA", [helper]) + _grp("TeamB", [helper])
    opts = Options(since=d(2026, 7, 1), approved=frozenset({"administrator", "druiz"}), have_approved=True)
    fs: list[Finding] = directory.check(directory.build(parse(text.splitlines()), opts), opts, "s.ldif")
    for rule in ("VSA101", "VSA103"):
        hits = [f for f in fs if f.rule_id == rule and f.subject == "Ops Helper"]
        assert len(hits) == 1, rule
        assert hits[0].evidence[0] == "member of TeamA via Administrators; TeamB via Administrators"
