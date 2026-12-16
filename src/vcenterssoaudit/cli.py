"""Command line: scan, rotation, rules, indicators, collect."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from vcenterssoaudit import __version__
from vcenterssoaudit.analyse import run
from vcenterssoaudit.errors import InputError
from vcenterssoaudit.iocs import ADDRESSES_DEFANGED
from vcenterssoaudit.ldif import norm_dn
from vcenterssoaudit.model import Options
from vcenterssoaudit.netutil import parse_nets
from vcenterssoaudit.report import dumps, rotation_text, to_json, to_text
from vcenterssoaudit.rotation import compare
from vcenterssoaudit.rules import FAMILIES, RULES
from vcenterssoaudit.sources import SOURCES, Q
from vcenterssoaudit.timeutil import parse_user_time

# The earliest of the three vmdir authentication bypasses, CVE-2026-59309, was
# disclosed on July 29, 2026, and Mandiant reports a BONESAW build timestamp of
# July 13, 2026. The window opens on July 1, 2026 by default so that it covers
# CVE-2026-59309 as well as the September exploitation Mandiant dates for
# CVE-2026-123890.
DEFAULT_SINCE = datetime(2026, 7, 1, tzinfo=UTC)

SCAN_EXIT = {
    "nothing_found": 0,
    "leads_only": 0,
    "investigate": 1,
    "compromise_likely": 1,
    "insufficient_data": 2,
}
ROTATION_EXIT = {"rotated": 0, "not_rotated": 1, "insufficient_data": 2}

COLLECT = """\
Collect before you patch or clean up (CISA BOD 26-04 forensic triage, step 2).
Copy everything off the appliance; this tool never connects to it.

1. Directory export (LDIF). From a jump host inside the admin network, ask for
   named attributes only. Do not request '*': that returns key material such as
   vmwSTSPrivateKey to an administrator bind.

   ldapsearch -LLL -H ldaps://vcenter.example.test \\
     -D "cn=Administrator,cn=Users,dc=vsphere,dc=local" -W \\
     -b "dc=vsphere,dc=local" "(objectClass=*)" \\
     cn objectClass member sAMAccountName userPrincipalName displayName \\
     createTimeStamp modifyTimeStamp userCertificate \\
     vmwSTSConnectionStrings vmwSTSProviderType vmwSTSDomainName \\
     vmwSTSRelyingPartyURL > sso-$(date -u +%Y%m%dT%H%M%SZ).ldif

   Replace dc=vsphere,dc=local if your SSO domain has another name.
   If the export is old or partial, say so in your notes.

2. vmdird logs. The vmdird log folder under /var/log/vmware/ on the appliance,
   including the rotated .gz files, or the same lines pulled from your syslog
   server or SIEM. Keep the original timestamps.

3. Anything else as text: appliance management (VAMI) and reverse proxy access
   logs, firewall or NetFlow exports covering TCP 389, 636 and 2012, file
   listings of /tmp and of any jump host the attacker may have used.

4. After remediation, take a second LDIF export the same way and run
   'vcenter-sso-audit rotation before.ldif after.ldif'.

Record who collected each file, from which system and when. The JSON report
adds size, SHA-256 and modification time for every file it read.
"""


def _read_list(path: str | None) -> frozenset[str]:
    if not path:
        return frozenset()
    out: set[str] = set()
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc.strerror}") from exc
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        out.add(norm_dn(line) if "=" in line else line.lower())
    return frozenset(out)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vcenter-sso-audit",
        description="Offline audit of a vCenter SSO directory export and vmdird logs after the vmdir "
        "authentication bypasses (CVE-2026-123903, CVE-2026-123890, CVE-2026-59309).",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="audit LDIF exports and logs under one or more paths")
    s.add_argument("paths", nargs="+", type=Path)
    s.add_argument("--since", default=None, help="start of the exposure window (default 2026-07-01)")
    s.add_argument(
        "--patched-on",
        default=None,
        help="date the fix went in; the window ends here (default: the scan time)",
    )
    s.add_argument("--approved", help="file of approved privileged accounts (UPN, name or DN per line)")
    s.add_argument("--admin-net", action="append", default=[], help="CIDR allowed to manage vCenter")
    s.add_argument("--allow-idp-host", action="append", default=[], help="expected identity source host")
    s.add_argument("--extra-group", action="append", default=[], help="another group to treat as privileged")
    s.add_argument("--window", type=int, default=300, help="seconds from a failed bind to a write (VSA301)")
    s.add_argument("--year", type=int, default=None, help="year for syslog timestamps that carry none")
    s.add_argument("--max-mb", type=int, default=512, help="read at most this many MB per file")
    s.add_argument("--json", type=Path, help="write the JSON report here")
    s.add_argument("--quiet", action="store_true", help="no text report on stdout")
    r = sub.add_parser("rotation", help="compare LDIF exports from before and after remediation")
    r.add_argument("before", type=Path)
    r.add_argument("after", type=Path)
    r.add_argument(
        "--patched-on",
        default=None,
        help="date the fix went in; an 'after' signing certificate issued before it is not_rotated",
    )
    r.add_argument("--json", type=Path)
    sub.add_parser("rules", help="list the rules and the sentence each one rests on")
    sub.add_parser("indicators", help="published indicators, defanged")
    sub.add_parser("collect", help="what to copy off the appliance, and how")
    return p


def _scan(a: argparse.Namespace) -> int:
    since = parse_user_time(a.since) if a.since else DEFAULT_SINCE
    patched = parse_user_time(a.patched_on) if a.patched_on else None
    parse_nets(a.admin_net)  # validate early
    approved = _read_list(a.approved)
    opts = Options(
        since=since,
        patched_on=patched,
        approved=approved,
        have_approved=bool(a.approved),
        admin_nets=tuple(a.admin_net),
        allowed_idp_hosts=frozenset(h.lower() for h in a.allow_idp_host),
        extra_groups=tuple(a.extra_group),
        window_seconds=max(1, a.window),
        year=a.year,
        scanned_at=datetime.now(UTC).replace(microsecond=0),
        max_bytes=max(1, a.max_mb) * 1024 * 1024,
    )
    res = run(a.paths, opts)
    if a.json:
        a.json.write_text(dumps(to_json(res)), encoding="utf-8")
    if not a.quiet:
        sys.stdout.write(to_text(res))
    return SCAN_EXIT[res.label]


def _rotation(a: argparse.Namespace) -> int:
    for p in (a.before, a.after):
        if not p.is_file():
            raise InputError(f"not a file: {p}")
    patched = parse_user_time(a.patched_on) if a.patched_on else None
    res = compare(a.before, a.after, patched)
    if a.json:
        a.json.write_text(dumps(res.to_dict()), encoding="utf-8")
    sys.stdout.write(rotation_text(res))
    return ROTATION_EXIT[res.verdict]


def _rules() -> int:
    for fam, desc in FAMILIES.items():
        print(f"{fam}xx  {desc}")
        for r in RULES.values():
            if r.family == fam:
                q = Q[r.basis]
                print(f"  {r.rule_id} [{r.severity}] {r.title}")
                print(f"      {SOURCES[q.source].publisher}: \u201c{q.text}\u201d")
    return 0


def _indicators() -> int:
    print("Hive Pro TA2026374 address:")
    for a in ADDRESSES_DEFANGED:
        print(f"  {a}")
    print("Hive Pro account: Service Monitor (svcmon)")
    print("Mandiant account prefix: sps- (suffix redacted in the report)")
    print("Mandiant BONESAW names: extracted_tenant_signer_<host>, <tenant>-tenantcredential-<N>.key.pem,")
    print("  .key.der, .leaf.pem, .chain.pem, .context.json, anon_<host>_data.mdb, vcenter-db-teamcheck-go,")
    print("  go_teamcheck; tool paths /tmp/123, /tmp/sss, /tmp/dbr")
    print("Mandiant SAWSNAKE names: idp_key.pem together with trusted_cert_2.pem")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    p = _parser()
    a = p.parse_args(argv)
    try:
        if a.cmd == "scan":
            return _scan(a)
        if a.cmd == "rotation":
            return _rotation(a)
        if a.cmd == "rules":
            return _rules()
        if a.cmd == "indicators":
            return _indicators()
        sys.stdout.write(COLLECT)
        return 0
    except (InputError, ValueError) as exc:
        print(f"vcenter-sso-audit: {exc}", file=sys.stderr)
        return 3
