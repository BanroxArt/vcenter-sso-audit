from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from synth import ADMIN_DN, BASE, baseline_ldif, bind_fail, d, user, write

from vcenterssoaudit.analyse import decide, run
from vcenterssoaudit.model import Finding, Options
from vcenterssoaudit.report import to_json, to_text
from vcenterssoaudit.textio import excerpt, iter_lines

SVC = f"cn=Service Monitor,cn=Users,{BASE}"
OPTS = Options(since=d(2026, 9, 1))


def test_gzip_ldif_is_recognised(tmp_path: Path) -> None:
    with gzip.open(tmp_path / "sso.ldif.gz", "wt") as fh:
        fh.write(baseline_ldif())
    res = run([tmp_path], OPTS)
    assert res.directory is not None and res.directory["entries"] == 8
    assert res.items[0].kind == "ldif"


def test_utf16_log_with_bom(tmp_path: Path) -> None:
    text = "\n".join(
        [
            bind_fail("2026-11-29T03:12:44Z", "203.0.113.50"),
            write("2026-11-29T03:12:45Z", "Add", SVC, "203.0.113.50"),
        ]
    )
    (tmp_path / "export.log").write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
    res = run([tmp_path], OPTS)
    assert any(f.rule_id == "VSA301" for f in res.findings)
    assert res.items[0].kind == "text"


def test_binary_file_skipped_but_name_checked(tmp_path: Path) -> None:
    (tmp_path / "anon_vc01_data.mdb").write_bytes(b"\x00\x01\x02" * 100)
    res = run([tmp_path], OPTS)
    assert res.items[0].kind == "binary"
    assert [f.rule_id for f in res.findings] == ["VSA402"]
    assert res.label == "compromise_likely"


def test_overlong_line_does_not_hide_the_next(tmp_path: Path) -> None:
    p = tmp_path / "big.log"
    p.write_text("x" * 200_000 + "\n" + "conn 23.95.245.183\n")
    lines = list(iter_lines(p, 10_000_000))
    assert lines[-1] == "conn 23.95.245.183"
    assert len(lines[0]) <= 64 * 1024


def test_max_bytes_stops_reading(tmp_path: Path) -> None:
    p = tmp_path / "a.log"
    p.write_text("line\n" * 1000)
    assert len(list(iter_lines(p, 50))) <= 11


def test_excerpt_escapes_invisible_and_caps() -> None:
    assert excerpt("a\u200bb") == "a\\u200bb"
    assert len(excerpt("y" * 1000)) == 240


def test_text_report_and_json_shape(tmp_path: Path) -> None:
    (tmp_path / "sso.ldif").write_text(baseline_ldif())
    res = run([tmp_path], OPTS)
    text = to_text(res)
    assert "STS signing leaf ssoserverSign" in text
    assert "no vmdird log lines recognised" in text
    rep = to_json(res)
    assert rep["triage_label"] == "investigate"  # VSA201 medium, VSA102 low
    assert rep["coverage"]["ldif"]["entries"] == 8
    json.dumps(rep)


@pytest.mark.parametrize(
    ("rules", "ldif", "logs", "label"),
    [
        ([], False, False, "insufficient_data"),
        ([], True, False, "nothing_found"),
        (["VSA102"], True, False, "leads_only"),
        (["VSA201", "VSA102"], True, False, "investigate"),
        (["VSA302"], False, True, "investigate"),
        (["VSA305"], False, True, "compromise_likely"),
        (["VSA401"], False, False, "compromise_likely"),
    ],
)
def test_decide(rules: list[str], ldif: bool, logs: bool, label: str) -> None:
    assert decide([Finding(r, "s", [], "w") for r in rules], ldif, logs, 1) == label


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.text(alphabet="ABCDEFGHJKLMNPQRSTUVWXYZ23456789", min_size=12, max_size=40))
def test_secret_values_never_reach_reports(tmp_path: Path, secret: str) -> None:
    ev = tmp_path / secret
    ev.mkdir(exist_ok=True)
    extra = user(
        "Svc Backup",
        "svcbackup",
        d(2026, 10, 1),
        ("vmwSTSPrivateKey", secret),
        ("krbPrincipalKey", secret),
        ("userPassword", secret),
    )
    (ev / "sso.ldif").write_text(baseline_ldif(extra=extra))
    (ev / "note.txt").write_text(f"member: {ADMIN_DN}\n")
    res = run([ev], OPTS)
    assert secret not in json.dumps(to_json(res))
    assert secret not in to_text(res)
    assert any(f.rule_id == "VSA206" for f in res.findings)
