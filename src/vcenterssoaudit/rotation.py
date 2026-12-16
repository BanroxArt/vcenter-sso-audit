"""Compare two LDIF exports taken before and after remediation.

Hive Pro's advice after exposure is to replace the STS signing certificate
and key, remove planted administrators and check the identity sources. A
patch scanner cannot show any of that. Two exports can: the signing leaf
fingerprint must change, and the privileged groups must lose, not gain,
members.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from vcenterssoaudit import directory, ldif
from vcenterssoaudit.analyse import _ldif_lines
from vcenterssoaudit.ldif import dn_rdn_value, norm_dn
from vcenterssoaudit.model import Options
from vcenterssoaudit.timeutil import iso

VERDICTS = ("rotated", "not_rotated", "insufficient_data")


@dataclass
class RotationResult:
    verdict: str
    signing_before: list[str]
    signing_after: list[str]
    reused: list[str]
    trusted_added: list[str]
    trusted_removed: list[str]
    members_added: dict[str, list[str]] = field(default_factory=dict)
    members_removed: dict[str, list[str]] = field(default_factory=dict)
    accounts_added: list[str] = field(default_factory=list)
    accounts_removed: list[str] = field(default_factory=list)
    idp_hosts_before: list[str] = field(default_factory=list)
    idp_hosts_after: list[str] = field(default_factory=list)
    after_leaf_not_before: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dict(vars(self))


def _load(path: Path, opts: Options) -> directory.Directory:
    stats = ldif.LdifStats()
    entries = list(ldif.parse(_ldif_lines(path, opts.max_bytes), stats))
    return directory.build(entries, opts)


def _members(d: directory.Directory) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for g in d.groups.values():
        out.setdefault(dn_rdn_value(g.dn), set()).update(norm_dn(m) for m in g.all("member"))
    return out


def _hosts(d: directory.Directory) -> list[str]:
    hosts: set[str] = set()
    for e in d.idstores + d.ext_idps:
        for u in e.all("vmwSTSConnectionStrings"):
            h = (urlsplit(u.strip()).hostname or "").lower()
            if h:
                hosts.add(h)
    return sorted(hosts)


def compare(before: Path, after: Path) -> RotationResult:
    opts = Options(since=datetime(1970, 1, 1, tzinfo=UTC))
    b = _load(before, opts)
    a = _load(after, opts)
    sb = sorted({c.leaf.sha256 for c in b.credentials if c.leaf})
    sa = sorted({c.leaf.sha256 for c in a.credentials if c.leaf})
    tb = {x.sha256 for c in b.trusted_chains for x in c.certs}
    ta = {x.sha256 for c in a.trusted_chains for x in c.certs}
    reused = sorted(set(sb) & set(sa))
    if not sb or not sa:
        verdict = "insufficient_data"
    elif reused:
        verdict = "not_rotated"
    else:
        verdict = "rotated"
    mb, ma = _members(b), _members(a)
    res = RotationResult(
        verdict=verdict,
        signing_before=sb,
        signing_after=sa,
        reused=reused,
        trusted_added=sorted(ta - tb),
        trusted_removed=sorted(tb - ta),
        accounts_added=sorted(a.accounts[k].dn for k in set(a.accounts) - set(b.accounts)),
        accounts_removed=sorted(b.accounts[k].dn for k in set(b.accounts) - set(a.accounts)),
        idp_hosts_before=_hosts(b),
        idp_hosts_after=_hosts(a),
        after_leaf_not_before=sorted(
            iso(c.leaf.not_before) or "unknown" for c in a.credentials if c.leaf is not None
        ),
    )
    for g in sorted(set(mb) | set(ma)):
        add = sorted(ma.get(g, set()) - mb.get(g, set()))
        rem = sorted(mb.get(g, set()) - ma.get(g, set()))
        if add:
            res.members_added[g] = add
        if rem:
            res.members_removed[g] = rem
    if not sb:
        res.notes.append("no vmwSTSTenantCredential certificate in the 'before' export")
    if not sa:
        res.notes.append("no vmwSTSTenantCredential certificate in the 'after' export")
    if res.members_added:
        res.notes.append(
            "privileged groups gained members between the two exports; check each against a change"
        )
    if res.idp_hosts_before != res.idp_hosts_after:
        res.notes.append("identity source hosts differ between the two exports")
    return res
