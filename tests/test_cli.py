from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest
from synth import ADMIN_DN, BASE, baseline_ldif, bind_fail, d, group, user, write

from vcenterssoaudit.cli import main

SVC = f"cn=Service Monitor,cn=Users,{BASE}"


def case(tmp: Path, compromised: bool) -> Path:
    ev = tmp / "evidence"
    (ev / "logs").mkdir(parents=True)
    extra = ""
    if compromised:
        extra = user(
            "Service Monitor", "svcmon", d(2026, 11, 29, 3, 12, 45), ("krbPrincipalKey", "S3CRETVALUE")
        )
        extra += group("Administrators", [ADMIN_DN, SVC], d(2026, 11, 29, 3, 12, 46))
    text = baseline_ldif(sts_issued=d(2026, 12, 2))
    if compromised:
        text = text.replace("cn=Administrators,cn=Builtin", "cn=Retired,cn=Builtin") + extra
    (ev / "sso.ldif").write_text(text)
    lines = [
        "2026-11-29T03:00:00Z info vmdird  t@1: Modify Entry (cn=x,dc=vsphere,dc=local)(from 127.0.0.1)(by "
        f"{ADMIN_DN})(via Ext)(USN 1,0) (conv Time: 0)"
    ]
    if compromised:
        lines += [
            bind_fail("2026-11-29T03:12:44Z", "23.95.245.183"),
            write("2026-11-29T03:12:45Z", "Add", SVC, "23.95.245.183"),
        ]
    with gzip.open(ev / "logs" / "vmdird-syslog.log.1.gz", "wt") as fh:
        fh.write("\n".join(lines) + "\n")
    (ev / "approved.txt").write_text("# approved\nadministrator\ndruiz@vsphere.local\ndruiz\n")
    return ev


def test_scan_compromised(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ev = case(tmp_path, True)
    out_json = tmp_path / "r.json"
    rc = main(
        [
            "scan",
            str(ev),
            "--approved",
            str(ev / "approved.txt"),
            "--patched-on",
            "2026-12-01",
            "--json",
            str(out_json),
        ]
    )
    assert rc == 1
    text = capsys.readouterr().out
    assert "triage label: compromise_likely" in text
    rep = json.loads(out_json.read_text())
    got = {f["rule_id"] for f in rep["findings"]}
    assert {"VSA103", "VSA104", "VSA206", "VSA301", "VSA305", "VSA401"} <= got
    assert all(f["basis"]["source"].startswith("https://") for f in rep["findings"])
    kinds = {c["file"]: c["kind"] for c in rep["collection_log"]}
    assert kinds["sso.ldif"] == "ldif" and kinds["logs/vmdird-syslog.log.1.gz"] == "text"
    assert all(len(c["sha256"]) == 64 for c in rep["collection_log"])
    blob = out_json.read_text() + text
    assert "S3CRETVALUE" not in blob
    assert "23.95.245.183" not in json.dumps([f for f in rep["findings"] if f["rule_id"] == "VSA401"])


def test_scan_clean(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ev = case(tmp_path, False)
    rc = main(
        ["scan", str(ev), "--approved", str(ev / "approved.txt"), "--patched-on", "2026-12-01", "--quiet"]
    )
    assert rc == 0
    assert capsys.readouterr().out == ""


def test_insufficient_and_usage(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "x.txt").write_text("nothing useful\n")
    assert main(["scan", str(tmp_path), "--quiet"]) == 2
    assert main(["scan", str(tmp_path / "missing")]) == 3
    assert main(["scan", str(tmp_path), "--since", "someday"]) == 3
    assert main(["scan", str(tmp_path), "--admin-net", "not-a-net"]) == 3
    assert main(["scan", str(tmp_path), "--approved", str(tmp_path / "nope.txt")]) == 3
    assert "vcenter-sso-audit:" in capsys.readouterr().err


def test_symlinks_not_followed(tmp_path: Path) -> None:
    secret_dir = tmp_path / "outside"
    secret_dir.mkdir()
    (secret_dir / "log").write_text(bind_fail("2026-11-29T03:12:44Z", "23.95.245.183") + "\n")
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "link").symlink_to(secret_dir / "log")
    (ev / "real.txt").write_text("x\n")
    assert main(["scan", str(ev), "--quiet"]) == 2


def test_rotation_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    b = tmp_path / "b.ldif"
    b.write_text(baseline_ldif())
    out = tmp_path / "rot.json"
    assert main(["rotation", str(b), str(b), "--json", str(out)]) == 1
    assert json.loads(out.read_text())["verdict"] == "not_rotated"
    assert "rotation: not_rotated" in capsys.readouterr().out
    assert main(["rotation", str(b), str(tmp_path / "missing.ldif")]) == 3


def test_info_commands(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "VSA301 [high]" in out and "Hive Pro" in out
    assert main(["indicators"]) == 0
    out = capsys.readouterr().out
    assert "23[.]95[.]245[.]183" in out and "23.95.245.183" not in out
    assert main(["collect"]) == 0
    out = capsys.readouterr().out
    assert "Do not request '*'" in out and "vmwSTSPrivateKey" in out
    assert "vmwSTSPrivateKey \\" not in out  # never in the attribute list
