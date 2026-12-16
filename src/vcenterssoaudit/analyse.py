"""Run every reader over the evidence and decide the triage label."""

from __future__ import annotations

import gzip
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vcenterssoaudit import directory, ldif
from vcenterssoaudit.collect import Item, head_text, item_for, walk
from vcenterssoaudit.iocs import IocScanner
from vcenterssoaudit.model import Finding, Options
from vcenterssoaudit.rules import HIGH, MEDIUM, RULES, SEVERITY_ORDER, severity_of
from vcenterssoaudit.textio import is_gzip, iter_lines
from vcenterssoaudit.timeutil import iso
from vcenterssoaudit.vmdirlog import LogAnalyzer

LABELS = ("compromise_likely", "investigate", "leads_only", "nothing_found", "insufficient_data")


@dataclass
class Result:
    label: str
    findings: list[Finding]
    items: list[Item]
    directory: dict[str, Any] | None
    logs: dict[str, Any]
    ldif_stats: dict[str, int]
    options: dict[str, Any]
    notes: list[str] = field(default_factory=list)


def _ldif_lines(path: Path, max_bytes: int) -> list[str]:
    opener = gzip.open if is_gzip(path) else open
    with opener(path, "rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("LDIF larger than --max-bytes")
    from vcenterssoaudit.textio import decode

    return decode(raw).splitlines()


def run(paths: list[Path], opts: Options) -> Result:
    if opts.scanned_at is None:
        opts = replace(opts, scanned_at=datetime.now(UTC).replace(microsecond=0))
    items: list[Item] = []
    entries: list[ldif.Entry] = []
    stats = ldif.LdifStats()
    logs = LogAnalyzer(opts)
    iocs = IocScanner()
    ldif_files: list[str] = []
    notes: list[str] = []
    for path, rel in walk(paths):
        item = item_for(path, rel)
        items.append(item)
        iocs.feed_name(rel)  # file names and folders count too
        try:
            head, binary = head_text(path)
        except OSError as exc:
            item.kind = "skipped"
            notes.append(f"{rel}: not readable ({exc.__class__.__name__})")
            continue
        if binary:
            item.kind = "binary"
            continue
        if ldif.looks_like_ldif(head):
            item.kind = "ldif"
            try:
                entries.extend(ldif.parse(_ldif_lines(path, opts.max_bytes), stats))
            except (OSError, ValueError) as exc:
                item.kind = "skipped"
                notes.append(f"{rel}: {exc}")
                continue
            ldif_files.append(rel)
            continue
        item.kind = "text"
        for no, line in enumerate(iter_lines(path, opts.max_bytes), 1):
            logs.feed(line, no, rel)
            iocs.feed(line, no, rel)
    findings: list[Finding] = []
    dir_summary: dict[str, Any] | None = None
    if entries:
        d = directory.build(entries, opts)
        findings += directory.check(d, opts, ", ".join(ldif_files))
        dir_summary = directory.summary(d)
        dir_summary["files"] = ldif_files
    findings += logs.finish()
    findings += iocs.finish()
    findings.sort(key=lambda f: (SEVERITY_ORDER[severity_of(f)], f.rule_id, f.where, f.subject))
    coverage = logs.coverage()
    label = decide(findings, bool(entries), int(str(coverage["vmdir_lines"])) > 0, len(items))
    if entries and opts.patched_on is None:
        notes.append(
            "--patched-on not given: the exposure window ends at the scan time "
            f"{iso(opts.scanned_at)}, an STS signing certificate issued before the scan is flagged (VSA201)"
        )
    if not entries:
        notes.append("no LDIF export read: account, group and STS checks (VSA1xx, VSA2xx) did not run")
    if not coverage["vmdir_lines"]:
        notes.append("no vmdird log lines recognised: VSA301-VSA307 did not run")
    elif not coverage["bind_successes_logged"]:
        notes.append(
            "no 'Bind Request Succeeded' lines: auth debug logging looks off, so a VSA301 hit cannot be "
            "ruled out by a later good bind from the same address"
        )
    return Result(
        label=label,
        findings=findings,
        items=items,
        directory=dir_summary,
        logs=coverage,
        ldif_stats=vars(stats),
        options={
            "since": iso(opts.since),
            "patched_on": iso(opts.patched_on),
            "window_end": iso(directory.window_end(opts)),
            "scanned_at": iso(opts.scanned_at),
            "approved_list": opts.have_approved,
            "approved_entries": len(opts.approved),
            "admin_nets": list(opts.admin_nets),
            "allowed_idp_hosts": sorted(opts.allowed_idp_hosts),
            "extra_groups": list(opts.extra_groups),
            "window_seconds": opts.window_seconds,
        },
        notes=notes,
    )


def decide(findings: list[Finding], have_ldif: bool, have_logs: bool, n_items: int) -> str:
    if any(RULES[f.rule_id].strong for f in findings):
        return "compromise_likely"
    if any(severity_of(f) in (HIGH, MEDIUM) for f in findings):
        return "investigate"
    if findings:
        return "leads_only"
    if not have_ldif and not have_logs:
        return "insufficient_data"
    return "nothing_found"
