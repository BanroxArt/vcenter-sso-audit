"""Writes the synthetic case in examples/case/. Every value here is made up.

Run from the repository root: python examples/build_case.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

from synth import (  # noqa: E402
    ADMIN_DN,
    BASE,
    baseline_ldif,
    bind_fail,
    cert,
    d,
    group,
    log_line,
    tenant_cred,
    user,
    write,
)

CASE = ROOT / "examples" / "case"
ATTACKER = "203.0.113.50"
SVC = f"cn=Service Monitor,cn=Users,{BASE}"
ADMINS = f"cn=Administrators,cn=Builtin,{BASE}"
OLD_STS = tenant_cred(
    1, cert("ssoserverSign", d(2025, 1, 10), serial=7), d(2025, 1, 10), cert("CA", d(2024, 3, 1))
)


def before() -> str:
    text = baseline_ldif()
    old_admins = group("Administrators", [ADMIN_DN, f"cn=Dana Ruiz,cn=Users,{BASE}"], d(2024, 6, 2))
    new_admins = group(
        "Administrators", [ADMIN_DN, f"cn=Dana Ruiz,cn=Users,{BASE}", SVC], d(2026, 11, 29, 3, 12, 46)
    )
    text = text.replace(old_admins, new_admins)
    return text + user(
        "Service Monitor", "svcmon", d(2026, 11, 29, 3, 12, 45), ("displayName", "Service Monitor")
    )


def after() -> str:
    new_sts = tenant_cred(
        1,
        cert("ssoserverSign", d(2026, 12, 3, 17), serial=8, key=b"n"),
        d(2026, 12, 3, 17),
        cert("CA", d(2024, 3, 1)),
    )
    return baseline_ldif().replace(OLD_STS, new_sts)


def log() -> str:
    lines = [
        log_line(
            "2026-11-29T03:10:02.114Z",
            f"Modify Entry (cn=vpxd-extension,cn=ServicePrincipals,{BASE})(from 127.0.0.1)"
            f"(by {ADMIN_DN})(via Ext)(USN 88120,0) (conv Time: 0)",
        ),
        bind_fail("2026-11-29T03:12:44.871Z", ATTACKER),
        write("2026-11-29T03:12:45.020Z", "Add", SVC, ATTACKER),
        write("2026-11-29T03:12:46.309Z", "Modify", ADMINS, ATTACKER),
        log_line(
            "2026-11-29T03:14:02.550Z",
            f"Modify Entry ({SVC})(from 127.0.0.1)(by svcmon@vsphere.local)"
            "(via Ext)(USN 88131,0) (conv Time: 0)",
        ),
        bind_fail("2026-11-29T03:20:13.002Z", "198.51.100.23", dn=f"cn=Dana Ruiz,cn=Users,{BASE}"),
    ]
    return "\n".join(lines) + "\n"


def main() -> None:
    (CASE / "logs").mkdir(parents=True, exist_ok=True)
    (CASE / "sso-2026-12-02.ldif").write_text(before())
    (CASE / "after").mkdir(exist_ok=True)
    (CASE / "after" / "sso-2026-12-04.ldif").write_text(after())
    (CASE / "logs" / "vmdird-syslog.log").write_text(log())
    (CASE / "logs" / "vami-access.log").write_text(
        f'{ATTACKER} - - [29/Nov/2026:03:31:09 +0000] "PUT /rest/appliance/access/ssh HTTP/1.1" 401 0\n'
    )
    (ROOT / "examples" / "approved-admins.txt").write_text(
        "# Accounts approved for vCenter SSO admin groups (synthetic)\nadministrator\ndruiz\n"
    )


if __name__ == "__main__":
    main()
