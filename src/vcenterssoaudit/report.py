"""Text and JSON reports."""

from __future__ import annotations

import json
from typing import Any

from vcenterssoaudit import __version__
from vcenterssoaudit.analyse import Result
from vcenterssoaudit.rotation import RotationResult
from vcenterssoaudit.rules import RULES, severity_of
from vcenterssoaudit.sources import SOURCES, Q
from vcenterssoaudit.textio import defang
from vcenterssoaudit.timeutil import iso

NOTE = "Engineering checklist, not legal advice. A triage label, not a verdict."


def to_json(res: Result) -> dict[str, Any]:
    return {
        "tool": "vcenter-sso-audit",
        "version": __version__,
        "triage_label": res.label,
        "options": res.options,
        "coverage": {
            "files": len(res.items),
            "ldif": res.ldif_stats,
            "directory": res.directory,
            "logs": res.logs,
        },
        "notes": res.notes,
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": severity_of(f),
                "title": RULES[f.rule_id].title,
                "subject": defang(f.subject),
                "where": f.where,
                "when": iso(f.when),
                "evidence": [defang(e) for e in f.evidence],
                "basis": {
                    "quote": Q[RULES[f.rule_id].basis].text,
                    "source": SOURCES[Q[RULES[f.rule_id].basis].source].url,
                },
            }
            for f in res.findings
        ],
        "collection_log": [
            {"file": i.rel, "kind": i.kind, "bytes": i.size, "sha256": i.sha256, "mtime_utc": i.mtime}
            for i in res.items
        ],
        "disclaimer": NOTE,
    }


def to_text(res: Result) -> str:
    out = [f"vcenter-sso-audit {__version__}", f"triage label: {res.label}", ""]
    o = res.options
    out.append(
        f"window: since {o['since']}, end {o['window_end']}"
        + (f" (patched {o['patched_on']})" if o["patched_on"] else " (scan time, --patched-on not given)")
    )
    d = res.directory
    if d:
        out.append(
            f"directory: {d['entries']} entries, {d['accounts']} accounts, "
            f"{d['privileged_members']} privileged memberships in {len(d['privileged_groups'])} groups"
        )
        for c in d["sts_credentials"]:
            out.append(
                f"  STS signing leaf {c['leaf_subject_cn']} notBefore {c['leaf_not_before']} "
                f"sha256 {str(c['leaf_sha256'])[:16]}..."
            )
    lg = res.logs
    if lg["vmdir_lines"]:
        out.append(
            f"vmdird log: {lg['vmdir_lines']} lines recognised, {lg['bind_failures']} bind failures, "
            f"{lg['ext_writes']} writes via Ext, {lg['first_time']} to {lg['last_time']}"
        )
    for n in res.notes:
        out.append(f"note: {n}")
    out.append("")
    if not res.findings:
        out.append("no findings")
    current = None
    last_sev = None
    for f in res.findings:
        r = RULES[f.rule_id]
        if r.rule_id != current:
            current = r.rule_id
            out.append(f"{r.rule_id} [{severity_of(f)}] {r.title}")
        elif severity_of(f) != last_sev:
            out.append(f"{r.rule_id} [{severity_of(f)}] {r.title}")
        last_sev = severity_of(f)
        when = f" at {iso(f.when)}" if f.when else ""
        out.append(f"  - {defang(f.subject)} ({f.where}{when})")
        for ev in f.evidence:
            out.append(f"      {defang(ev)}")
    out += ["", f"files read: {len(res.items)} (hashes in the JSON collection_log)", NOTE]
    return "\n".join(out) + "\n"


def rotation_text(r: RotationResult) -> str:
    out = [f"rotation: {r.verdict}"]
    out.append("signing leaf before: " + (", ".join(x[:16] + "..." for x in r.signing_before) or "none"))
    out.append("signing leaf after:  " + (", ".join(x[:16] + "..." for x in r.signing_after) or "none"))
    if r.after_leaf_not_before:
        out.append("after leaf notBefore: " + ", ".join(r.after_leaf_not_before))
    out.append("signing SPKI before: " + (", ".join(x[:16] + "..." for x in r.keys_before) or "none"))
    out.append("signing SPKI after:  " + (", ".join(x[:16] + "..." for x in r.keys_after) or "none"))
    if r.reused:
        out.append("unchanged leaf: " + ", ".join(r.reused))
    if r.keys_reused:
        out.append("unchanged key (SubjectPublicKeyInfo): " + ", ".join(r.keys_reused))
    for g, ms in r.members_added.items():
        out.append(f"{g} gained: " + "; ".join(ms))
    for g, ms in r.members_removed.items():
        out.append(f"{g} lost: " + "; ".join(ms))
    if r.accounts_added:
        out.append(f"accounts added: {len(r.accounts_added)}")
    if r.accounts_removed:
        out.append(f"accounts removed: {len(r.accounts_removed)}")
    out.append("identity source hosts before: " + (", ".join(r.idp_hosts_before) or "none"))
    out.append("identity source hosts after:  " + (", ".join(r.idp_hosts_after) or "none"))
    for n in r.notes:
        out.append(f"note: {n}")
    out.append(NOTE)
    return "\n".join(out) + "\n"


def dumps(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=False, ensure_ascii=False) + "\n"
