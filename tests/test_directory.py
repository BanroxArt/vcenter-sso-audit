from __future__ import annotations

from synth import (
    ADMIN_DN,
    BASE,
    baseline_ldif,
    cert,
    d,
    entry,
    group,
    gt,
    idstore,
    relying_party,
    tenant_cred,
    user,
)

from vcenterssoaudit import directory
from vcenterssoaudit.ldif import norm_dn, parse
from vcenterssoaudit.model import Finding, Options

SINCE = d(2026, 9, 1)


def run(text: str, **kw: object) -> list[Finding]:
    opts = Options(since=SINCE, **kw)  # type: ignore[arg-type]
    dd = directory.build(parse(text.splitlines()), opts)
    return directory.check(dd, opts, "sso.ldif")


def ids(fs: list[Finding]) -> set[str]:
    return {f.rule_id for f in fs}


APPROVED = frozenset({"administrator", "druiz"})


def test_clean_baseline_with_approved_list_only_flags_old_sts_cert() -> None:
    fs = run(baseline_ldif(), approved=APPROVED, have_approved=True)
    assert ids(fs) == {"VSA201"}


def test_without_approved_list_members_are_listed_low() -> None:
    fs = run(baseline_ldif())
    assert {f.subject for f in fs if f.rule_id == "VSA102"} == {"Administrator", "Dana Ruiz"}


def test_hive_pro_svcmon_admin() -> None:
    svc_dn = f"cn=Service Monitor,cn=Users,{BASE}"
    extra = user("Service Monitor", "svcmon", d(2026, 11, 29, 3, 12, 50))
    extra += group("Administrators", [ADMIN_DN, svc_dn], d(2026, 11, 29, 3, 12, 51))
    text = baseline_ldif().replace("cn=Administrators,cn=Builtin", "cn=OldAdministrators,cn=Builtin") + extra
    fs = run(text, approved=APPROVED, have_approved=True)
    got = ids(fs)
    assert {"VSA101", "VSA103", "VSA104", "VSA105", "VSA106"} <= got
    hit = next(f for f in fs if f.rule_id == "VSA104")
    assert "matches Service Monitor" in hit.evidence[0]
    assert any("member of Administrators" in e for e in hit.evidence)


def test_mandiant_sps_prefix_and_machine_account() -> None:
    extra = user("sps-a1b2", "sps-a1b2", d(2026, 9, 8))
    extra += entry(
        f"cn=vc-backup$,cn=Computers,{BASE}",
        ("objectClass", "computer"),
        ("cn", "vc-backup$"),
        ("createTimeStamp", gt(d(2026, 9, 8))),
    )
    fs = run(baseline_ldif(extra=extra), approved=APPROVED, have_approved=True)
    assert any(f.rule_id == "VSA104" and f.subject == "sps-a1b2" for f in fs)
    assert {f.subject for f in fs if f.rule_id == "VSA107"} == {"sps-a1b2", "vc-backup$"}


def test_dangling_member_and_approved_by_dn() -> None:
    ghost = f"cn=Ghost,cn=Users,{BASE}"
    text = baseline_ldif().replace(f"member: cn=Dana Ruiz,cn=Users,{BASE}", f"member: {ghost}")
    fs = run(text, approved=frozenset({"administrator", norm_dn(ghost)}), have_approved=True)
    assert any(f.rule_id == "VSA108" and f.subject == ghost for f in fs)
    assert "VSA101" not in ids(fs)


def test_extra_group() -> None:
    extra = group("CAAdmins", [f"cn=Dana Ruiz,cn=Users,{BASE}"], d(2026, 10, 1))
    plain = run(baseline_ldif(extra=extra), approved=APPROVED, have_approved=True)
    assert "VSA105" not in ids(plain)
    wide = run(baseline_ldif(extra=extra), approved=APPROVED, have_approved=True, extra_groups=("CAAdmins",))
    assert any(f.rule_id == "VSA105" and f.subject == "CAAdmins" for f in wide)


def test_sts_rotated_after_patch_is_quiet() -> None:
    fs = run(
        baseline_ldif(sts_issued=d(2026, 12, 2)),
        approved=APPROVED,
        have_approved=True,
        patched_on=d(2026, 12, 1),
    )
    assert "VSA201" not in ids(fs)
    fs = run(
        baseline_ldif(sts_issued=d(2026, 11, 20)),
        approved=APPROVED,
        have_approved=True,
        patched_on=d(2026, 12, 1),
    )
    assert "VSA201" in ids(fs)


def test_sts_entry_touched_but_cert_old() -> None:
    text = baseline_ldif().replace(
        tenant_cred(
            1, cert("ssoserverSign", d(2025, 1, 10), serial=7), d(2025, 1, 10), cert("CA", d(2024, 3, 1))
        ),
        tenant_cred(
            1, cert("ssoserverSign", d(2025, 1, 10), serial=7), d(2026, 11, 30), cert("CA", d(2024, 3, 1))
        ),
    )
    assert "VSA202" in ids(run(text, approved=APPROVED, have_approved=True))


def test_identity_source_repointed_and_relying_party() -> None:
    extra = idstore("corp-new", "ldaps://203.0.113.7:636", d(2026, 11, 29)) + relying_party(
        "rp-x", d(2026, 11, 30)
    )
    fs = run(
        baseline_ldif(extra=extra),
        approved=APPROVED,
        have_approved=True,
        allowed_idp_hosts=frozenset({"dc1.corp.example.test"}),
    )
    assert any(f.rule_id == "VSA203" and "203.0.113.7" in f.evidence[0] for f in fs)
    assert any(f.rule_id == "VSA204" and f.subject == "corp-new" for f in fs)
    assert any(f.rule_id == "VSA205" for f in fs)


def test_missing_sts_and_secret_attrs() -> None:
    text = user(
        "Administrator", "Administrator", d(2024, 3, 1), ("krbPrincipalKey", "AAAA"), ("vmwSRPSecret", "BBBB")
    ) + group("Administrators", [ADMIN_DN], d(2024, 3, 1))
    fs = run(text, approved=APPROVED, have_approved=True)
    assert {"VSA206", "VSA207"} <= ids(fs)
    vsa206 = next(f for f in fs if f.rule_id == "VSA206")
    assert "krbprincipalkey x1" in vsa206.evidence[0]
    assert "AAAA" not in repr(fs) and "BBBB" not in repr(fs)


def test_summary_lists_sts_and_hosts() -> None:
    opts = Options(since=SINCE)
    dd = directory.build(parse(baseline_ldif().splitlines()), opts)
    s = directory.summary(dd)
    assert s["privileged_members"] == 5
    creds = s["sts_credentials"]
    assert isinstance(creds, list) and creds[0]["leaf_subject_cn"] == "ssoserverSign"
    assert s["identity_sources"] == [{"dn": dd.idstores[0].dn, "hosts": ["dc1.corp.example.test"]}]
    assert directory.tenant_of(dd.credentials[0].dn) == "vsphere.local"
