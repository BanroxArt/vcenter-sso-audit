from __future__ import annotations

from pathlib import Path

from synth import ADMIN_DN, BASE, baseline_ldif, cert, d, group, tenant_cred, user

from vcenterssoaudit.rotation import compare

OLD = tenant_cred(
    1, cert("ssoserverSign", d(2025, 1, 10), serial=7), d(2025, 1, 10), cert("CA", d(2024, 3, 1))
)


def write(tmp: Path, name: str, text: str) -> Path:
    p = tmp / name
    p.write_text(text)
    return p


def test_rotated(tmp_path: Path) -> None:
    before = write(tmp_path, "b.ldif", baseline_ldif())
    new = tenant_cred(
        1,
        cert("ssoserverSign", d(2026, 12, 3), serial=8, key=b"n"),
        d(2026, 12, 3),
        cert("CA", d(2024, 3, 1)),
    )
    after = write(tmp_path, "a.ldif", baseline_ldif().replace(OLD, new))
    r = compare(before, after)
    assert r.verdict == "rotated"
    assert r.after_leaf_not_before == ["2026-12-03T00:00:00Z"]
    assert r.reused == [] and r.trusted_added == [] and r.trusted_removed == []


def test_not_rotated_and_admin_added(tmp_path: Path) -> None:
    before = write(tmp_path, "b.ldif", baseline_ldif())
    svc = f"cn=Service Monitor,cn=Users,{BASE}"
    extra = user("Service Monitor", "svcmon", d(2026, 11, 29)) + group(
        "LicenseService.Administrators", [ADMIN_DN, svc], d(2026, 11, 29)
    )
    text = (
        baseline_ldif().replace(group("LicenseService.Administrators", [ADMIN_DN], d(2024, 3, 1)), "") + extra
    )
    after = write(tmp_path, "a.ldif", text)
    r = compare(before, after)
    assert r.verdict == "not_rotated" and len(r.reused) == 1
    assert r.members_added == {"LicenseService.Administrators": [svc.lower().replace(", ", ",")]}
    assert r.accounts_added == [svc]
    assert any("gained members" in n for n in r.notes)


def test_insufficient(tmp_path: Path) -> None:
    before = write(tmp_path, "b.ldif", baseline_ldif().replace(OLD, ""))
    after = write(tmp_path, "a.ldif", baseline_ldif())
    r = compare(before, after)
    assert r.verdict == "insufficient_data"
    assert r.notes and "before" in r.notes[0]


def test_idp_host_change_noted(tmp_path: Path) -> None:
    before = write(tmp_path, "b.ldif", baseline_ldif())
    after = write(
        tmp_path, "a.ldif", baseline_ldif().replace("dc1.corp.example.test:636", "dc9.corp.example.test:636")
    )
    r = compare(before, after)
    assert r.idp_hosts_after == ["dc9.corp.example.test"]
    assert any("identity source hosts differ" in n for n in r.notes)
