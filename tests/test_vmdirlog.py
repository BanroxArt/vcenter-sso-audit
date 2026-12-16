from __future__ import annotations

from synth import ADMIN_DN, BASE, bind_fail, bind_ok, d, log_line, write

from vcenterssoaudit.model import Finding, Options
from vcenterssoaudit.vmdirlog import LogAnalyzer

SVC = f"cn=Service Monitor,cn=Users,{BASE}"
ADMINS = f"cn=Administrators,cn=Builtin,{BASE}"
EXT = "203.0.113.50"


def run(lines: list[str], **kw: object) -> tuple[list[Finding], LogAnalyzer]:
    la = LogAnalyzer(Options(since=d(2026, 9, 1), **kw))  # type: ignore[arg-type]
    for i, line in enumerate(lines, 1):
        la.feed(line, i, "vmdird-syslog.log")
    return la.finish(), la


def ids(fs: list[Finding]) -> set[str]:
    return {f.rule_id for f in fs}


def hive_pro_sequence(ip: str = EXT) -> list[str]:
    return [
        bind_fail("2026-11-29T03:12:44.900Z", ip),
        write("2026-11-29T03:12:45.100Z", "Add", SVC, ip),
        write("2026-11-29T03:12:45.300Z", "Modify", ADMINS, ip),
    ]


def test_failed_sasl_then_writes() -> None:
    fs, la = run(hive_pro_sequence())
    hits = [f for f in fs if f.rule_id == "VSA301"]
    assert len(hits) == 2
    assert "0s after SASL bind failure" in hits[0].evidence[1]
    assert "no (auth debug off?)" in hits[0].evidence[2]
    assert "VSA305" in ids(fs)  # cn=Service Monitor,cn=Users
    assert "VSA303" in ids(fs)  # no admin nets given
    assert "VSA304" in ids(fs)
    cov = la.coverage()
    assert cov["bind_failures"] == 1 and cov["ext_writes"] == 2
    assert cov["first_time"] == "2026-11-29T03:12:44Z"


def test_admin_nets_make_outside_writes_high() -> None:
    fs, _ = run(hive_pro_sequence(), admin_nets=("198.51.100.0/24",))
    assert "VSA302" in ids(fs) and "VSA303" not in ids(fs)
    fs, _ = run(hive_pro_sequence("198.51.100.9"), admin_nets=("198.51.100.0/24",))
    assert "VSA303" in ids(fs) and "VSA304" not in ids(fs)


def test_window_and_loopback_and_good_bind() -> None:
    late = [bind_fail("2026-11-29T03:00:00Z", EXT), write("2026-11-29T03:10:01Z", "Add", SVC, EXT)]
    assert "VSA301" not in ids(run(late)[0])
    assert "VSA301" in ids(run(late, window_seconds=900)[0])
    local = [
        bind_fail("2026-11-29T03:00:00Z", "127.0.0.1"),
        write("2026-11-29T03:00:01Z", "Add", SVC, "127.0.0.1"),
    ]
    fs, _ = run(local)
    assert not ({"VSA301", "VSA303", "VSA304"} & ids(fs))
    retry = [
        bind_fail("2026-11-29T03:00:00Z", EXT),
        bind_ok("2026-11-29T03:00:05Z", EXT),
        write("2026-11-29T03:00:06Z", "Add", SVC, EXT),
    ]
    assert "VSA301" not in ids(run(retry)[0])


def test_simple_bind_failure_or_other_code_is_not_the_pattern() -> None:
    for line in (
        bind_fail("2026-11-29T03:00:00Z", EXT, method="SIMPLE"),
        bind_fail("2026-11-29T03:00:00Z", EXT, code=50),
    ):
        fs, _ = run([line, write("2026-11-29T03:00:01Z", "Add", SVC, EXT)])
        assert "VSA301" not in ids(fs)


def test_vsa307_when_auth_debug_is_on() -> None:
    lines = [
        bind_ok("2026-11-29T02:00:00Z", "198.51.100.9"),
        *hive_pro_sequence(),
    ]
    fs, _ = run(lines)
    assert any(f.rule_id == "VSA307" and f.subject == ADMIN_DN for f in fs)
    assert any("successful binds visible in log: yes" in e for f in fs for e in f.evidence)


def test_replication_and_internal_writes_ignored() -> None:
    lines = [
        bind_fail("2026-11-29T03:00:00Z", EXT),
        write("2026-11-29T03:00:01Z", "Modify", ADMINS, EXT, via="Rep"),
        write("2026-11-29T03:00:01Z", "Modify", ADMINS, EXT, via="Int"),
    ]
    fs, la = run(lines)
    assert not ({"VSA301", "VSA302", "VSA303"} & ids(fs))
    assert la.coverage()["ext_writes"] == 0


def test_no_timestamps_uses_line_distance_and_syslog_year() -> None:
    lines = [
        'Bind Request Failed (203.0.113.50) error 49: Protocol version: 3, Bind DN: "", Method: SASL',
        f"Add Entry ({SVC})(from 203.0.113.50)(by {ADMIN_DN})(via Ext)(USN 1,0) (conv Time: 0)",
    ]
    assert "VSA301" in ids(run(lines)[0])
    sys_lines = [
        "<14>Nov 29 03:12:44 vc vmdird: " + lines[0],
        "<14>Nov 29 03:12:45 vc vmdird: " + lines[1],
    ]
    fs, la = run(sys_lines, year=2026)
    assert "VSA301" in ids(fs) and la.coverage()["last_time"] == "2026-11-29T03:12:45Z"


def test_ipv4_mapped_and_port_forms() -> None:
    lines = [
        bind_fail("2026-11-29T03:00:00Z", "::ffff:203.0.113.50"),
        write("2026-11-29T03:00:01Z", "Add", SVC, "203.0.113.50:51515"),
    ]
    fs, _ = run(lines)
    assert any(f.rule_id == "VSA301" and f.subject == EXT for f in fs)


def test_published_names_and_secret_attrs_in_logs() -> None:
    lines = [
        log_line(
            "2026-11-29T03:13:00Z",
            f"Modify Entry (cn=x,{BASE})(from 127.0.0.1)(by svcmon@vsphere.local)(via Ext)",
        ),
        log_line(
            "2026-11-29T03:13:10Z",
            'Search Request: base: "dc=vsphere,dc=local" attrs vmwSTSPrivateKey from 203.0.113.50',
        ),
        log_line(
            "2026-11-29T03:13:11Z", 'Search Request: base: "dc=vsphere,dc=local" attrs vmwSTSPrivateKey'
        ),
        log_line("2026-11-29T03:13:12Z", "sts read krbPrincipalKey for 127.0.0.1"),
        log_line("2026-09-08T00:00:00Z", "user sps-x9@vsphere.local logged in"),
    ]
    fs, _ = run(lines)
    assert len([f for f in fs if f.rule_id == "VSA306"]) == 1
    assert len([f for f in fs if f.rule_id == "VSA305"]) == 2


def test_unrelated_lines_are_cheap_and_quiet() -> None:
    fs, la = run(["hello", "2026-11-29T00:00:00Z info vpxd: nothing", ""] * 10)
    assert fs == [] and la.coverage()["vmdir_lines"] == 0
