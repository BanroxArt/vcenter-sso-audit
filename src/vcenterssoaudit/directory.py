"""Checks on an LDIF export of the vCenter SSO directory (VSA1xx, VSA2xx)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import urlsplit

from vcenterssoaudit.der import CertInfo, try_parse
from vcenterssoaudit.ldif import Entry, dn_rdn_value, norm_dn, split_dn
from vcenterssoaudit.model import Finding, Options
from vcenterssoaudit.textio import defang
from vcenterssoaudit.timeutil import iso, parse_generalized

# The four groups Hive Pro tells responders to review. Matched on the group's
# cn, case-insensitively; "BashShellAdministrators" also matches the full
# "SystemConfiguration.BashShellAdministrators" name.
PRIVILEGED_GROUPS = (
    "administrators",
    "systemconfiguration.administrators",
    "licenseservice.administrators",
    "bashshelladministrators",
)

# Published attacker account names. Hive Pro: "Service Monitor" (svcmon).
# Mandiant: sps-<REDACTED>@vsphere.local (the suffix was redacted, so any
# account starting "sps-" matches).
PUBLISHED_NAMES = (
    ("Service Monitor", re.compile(r"^service monitor$", re.I)),
    ("svcmon", re.compile(r"^svcmon(@.*)?$", re.I)),
    ("sps-*", re.compile(r"^sps-[^@\s]*(@.*)?$", re.I)),
)

# Our own list. Hive Pro says "service-style"; these are the words such names
# are usually built from. Low severity on purpose.
SERVICE_WORDS = re.compile(
    r"(?i)(?<![a-z])(svc|service|monitor|health|backup|sync|agent|daemon|scanner)(?![a-z])"
)

ACCOUNT_CLASSES = {"user", "computer", "vmwserviceprincipal"}
TENANT_CRED_CLASS = "vmwststenantcredential"
TRUSTED_CHAIN_CLASS = "vmwststenanttrustedcertificatechain"
IDSTORE_CLASS = "vmwstsidentitystore"
EXT_IDP_CLASS = "vmwstsexternalidp"
RP_CLASS = "vmwstsrelyingparty"


@dataclass
class Account:
    dn: str
    names: list[str]
    created: datetime | None
    modified: datetime | None
    classes: set[str]


@dataclass
class Credential:
    dn: str
    certs: list[CertInfo]
    created: datetime | None
    modified: datetime | None
    unreadable: int = 0

    @property
    def leaf(self) -> CertInfo | None:
        return pick_leaf(self.certs)[0]

    @property
    def leaf_by_rule(self) -> bool:
        """False when the signing certificate could not be told from its chain."""
        return pick_leaf(self.certs)[1]


def _issues_another(c: CertInfo, certs: list[CertInfo]) -> bool:
    if not c.subject_cn:
        return False
    me = c.subject_cn.lower()
    return any(
        o is not c and (o.issuer_cn or "").lower() == me and (o.subject_cn or "").lower() != me for o in certs
    )


def pick_leaf(certs: list[CertInfo]) -> tuple[CertInfo | None, bool]:
    """The signing (end-entity) certificate in a credential entry, and whether a rule picked it.

    ldapsearch returns userCertificate values in whatever order the directory
    holds them, so position says nothing. A certificate is ruled out as the
    leaf when basicConstraints marks it as a CA, when it issued another
    certificate in the same entry, or when it is self-issued and other
    certificates are present. If more than one is left, the one with subject
    CN ssoserverSign (the name vCenter gives the STS signer) wins. If the rule
    cannot settle it, the first certificate is returned with False.
    """
    if not certs:
        return None, False
    if len(certs) == 1:
        return certs[0], certs[0].is_ca is not True
    left = [
        c
        for c in certs
        if c.is_ca is not True
        and not _issues_another(c, certs)
        and not (c.subject_cn and (c.subject_cn or "").lower() == (c.issuer_cn or "").lower())
    ]
    if len(left) == 1:
        return left[0], True
    named = [c for c in left if (c.subject_cn or "").lower() == "ssoserversign"]
    if len(named) == 1:
        return named[0], True
    return (left[0] if left else certs[0]), False


@dataclass
class Directory:
    entries: int = 0
    accounts: dict[str, Account] = field(default_factory=dict)
    groups: dict[str, Entry] = field(default_factory=dict)  # norm dn -> entry (privileged only)
    all_groups: dict[str, Entry] = field(default_factory=dict)  # norm dn -> entry (every group)
    credentials: list[Credential] = field(default_factory=list)
    trusted_chains: list[Credential] = field(default_factory=list)
    idstores: list[Entry] = field(default_factory=list)
    ext_idps: list[Entry] = field(default_factory=list)
    relying_parties: list[Entry] = field(default_factory=list)
    secret_attrs: dict[str, int] = field(default_factory=dict)
    all_dns: set[str] = field(default_factory=set)


def _times(e: Entry) -> tuple[datetime | None, datetime | None]:
    c = e.first("createTimeStamp")
    m = e.first("modifyTimeStamp")
    return (parse_generalized(c) if c else None, parse_generalized(m) if m else None)


def is_privileged_group(cn: str, extra: Iterable[str] = ()) -> bool:
    low = cn.lower()
    if low in PRIVILEGED_GROUPS or low in {x.lower() for x in extra}:
        return True
    return low.endswith(".bashshelladministrators")


def _credential(e: Entry) -> Credential:
    created, modified = _times(e)
    certs: list[CertInfo] = []
    bad = 0
    for blob in e.binary.get("usercertificate", []):
        info = try_parse(blob)
        if info is None:
            bad += 1
        else:
            certs.append(info)
    return Credential(e.dn, certs, created, modified, bad)


def build(entries: Iterable[Entry], opts: Options) -> Directory:
    d = Directory()
    for e in entries:
        d.entries += 1
        nd = norm_dn(e.dn)
        d.all_dns.add(nd)
        for a in e.secret_attrs:
            d.secret_attrs[a] = d.secret_attrs.get(a, 0) + 1
        oc = e.object_classes
        created, modified = _times(e)
        if oc & ACCOUNT_CLASSES:
            names = [dn_rdn_value(e.dn)]
            for attr in ("sAMAccountName", "userPrincipalName", "displayName", "cn"):
                names += [v for v in e.all(attr) if v not in names]
            d.accounts[nd] = Account(e.dn, names, created, modified, oc)
        if "group" in oc:
            d.all_groups[nd] = e
            if is_privileged_group(dn_rdn_value(e.dn), opts.extra_groups):
                d.groups[nd] = e
        if TENANT_CRED_CLASS in oc:
            d.credentials.append(_credential(e))
        if TRUSTED_CHAIN_CLASS in oc:
            d.trusted_chains.append(_credential(e))
        if IDSTORE_CLASS in oc:
            d.idstores.append(e)
        if EXT_IDP_CLASS in oc:
            d.ext_idps.append(e)
        if RP_CLASS in oc:
            d.relying_parties.append(e)
    return d


def connection_hosts(value: str) -> list[str]:
    """Every host in a vmwSTSConnectionStrings value.

    The attribute is multi-valued, but one value can still hold several URLs
    separated by spaces, commas or semicolons. Each part is parsed on its own,
    so a second URL cannot hide behind the first.
    """
    hosts: list[str] = []
    for part in re.split(r"[\s,;]+", value.strip()):
        if not part:
            continue
        host = (urlsplit(part).hostname or "").lower()
        if not host and "://" not in part:
            # A bare host, possibly with a port.
            bare = part.strip("[]") if part.startswith("[") else part.split(":", 1)[0]
            host = bare.lower()
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def published_name(names: Iterable[str]) -> str | None:
    for n in names:
        for label, pat in PUBLISHED_NAMES:
            if pat.match(n.strip()):
                return label
    return None


def _approved(acct: Account | None, member_dn: str, opts: Options) -> bool:
    keys = {norm_dn(member_dn), dn_rdn_value(member_dn).lower()}
    if acct:
        keys |= {n.lower() for n in acct.names}
    return bool(keys & opts.approved)


def _after(dt: datetime | None, since: datetime) -> bool:
    return dt is not None and dt >= since


def members(d: Directory, top: Entry) -> list[tuple[str, list[list[str]]]]:
    """Members of a privileged group, nested groups expanded.

    Returns one (member DN, paths) pair per member, in the order members are
    first reached. Each path starts with the member's own group and ends with
    the privileged group, so a direct member has a path of one name. A member
    reached by several routes (a diamond) is listed once with every route. A
    group already on the current path is not entered again, which stops cycles
    such as A in B in A.
    """
    found: dict[str, tuple[str, list[list[str]]]] = {}
    top_name = dn_rdn_value(top.dn)

    def walk(g: Entry, path: list[str], seen: frozenset[str]) -> None:
        for m in g.all("member"):
            nm = norm_dn(m)
            _dn, paths = found.setdefault(nm, (m, []))
            if path not in paths:
                paths.append(path)
            sub = d.all_groups.get(nm)
            if sub is not None and nm not in seen:
                walk(sub, [dn_rdn_value(sub.dn), *path], seen | {nm})

    walk(top, [top_name], frozenset({norm_dn(top.dn)}))
    return list(found.values())


def check(d: Directory, opts: Options, where: str) -> list[Finding]:
    out: list[Finding] = []
    since = opts.since
    member_of: dict[str, list[str]] = {}
    for g in d.groups.values():
        gname = dn_rdn_value(g.dn)
        _, gmod = _times(g)
        if _after(gmod, since):
            out.append(Finding("VSA105", gname, [f"modifyTimeStamp {iso(gmod)}", f"dn: {g.dn}"], where, gmod))
        for m, paths in members(d, g):
            nm = norm_dn(m)
            nested = all(len(p) > 1 for p in paths)
            via = "member of " + "; ".join(" via ".join(p) for p in paths)
            member_of.setdefault(nm, []).append(gname)
            acct = d.accounts.get(nm)
            if acct is None and nm not in d.all_dns:
                out.append(Finding("VSA108", m, [via, "no entry with this DN in the export"], where))
                if nested:
                    continue
            label = dn_rdn_value(m)
            # A nested group that is not itself privileged is the route, not an account.
            nested_group = nested and nm in d.all_groups and acct is None
            if not nested_group:
                if opts.have_approved:
                    if not _approved(acct, m, opts):
                        out.append(Finding("VSA101", label, [via, f"dn: {m}"], where))
                else:
                    out.append(Finding("VSA102", label, [via, f"dn: {m}"], where))
            if acct and _after(acct.created, since):
                out.append(
                    Finding(
                        "VSA103",
                        label,
                        [via, f"createTimeStamp {iso(acct.created)}", f"dn: {m}"],
                        where,
                        acct.created,
                    )
                )
            names = acct.names if acct else [label]
            if (
                not nested_group
                and SERVICE_WORDS.search(" ".join(names))
                and not (opts.have_approved and _approved(acct, m, opts))
            ):
                out.append(Finding("VSA106", label, [via, "names: " + ", ".join(names)], where))
    for nd, acct in d.accounts.items():
        hit = published_name(acct.names)
        if hit:
            ev = [f"matches {hit}", f"dn: {acct.dn}"]
            if nd in member_of:
                ev.append("member of " + ", ".join(sorted(set(member_of[nd]))))
            out.append(Finding("VSA104", dn_rdn_value(acct.dn), ev, where, acct.created))
        if _after(acct.created, since) and nd not in member_of:
            kind = sorted(acct.classes & ACCOUNT_CLASSES)
            out.append(
                Finding(
                    "VSA107",
                    dn_rdn_value(acct.dn),
                    [
                        f"createTimeStamp {iso(acct.created)}",
                        "objectClass " + ",".join(kind),
                        f"dn: {acct.dn}",
                    ],
                    where,
                    acct.created,
                )
            )
    out += _check_sts(d, opts, where)
    if d.secret_attrs:
        counts = ", ".join(f"{k} x{v}" for k, v in sorted(d.secret_attrs.items()))
        out.append(
            Finding(
                "VSA206",
                "export",
                [counts, "treat this file as key material; values were not kept"],
                where,
            )
        )
    return out


def window_end(opts: Options) -> datetime:
    """End of the exposure window: --patched-on, else the scan time.

    Without --patched-on the appliance may still be unpatched, so the window
    stays open until the scan. Falling back to --since would let a signing
    certificate issued in the middle of the exposure pass VSA201.
    """
    if opts.patched_on is not None:
        return opts.patched_on if opts.patched_on > opts.since else opts.since
    if opts.scanned_at is not None and opts.scanned_at > opts.since:
        return opts.scanned_at
    return opts.since


def _check_sts(d: Directory, opts: Options, where: str) -> list[Finding]:
    out: list[Finding] = []
    since = opts.since
    end = window_end(opts)
    if not d.credentials and d.entries:
        out.append(Finding("VSA207", "vmwSTSTenantCredential", ["no entry with this objectClass"], where))
    for c in d.credentials:
        name = dn_rdn_value(c.dn)
        leaf = c.leaf
        if leaf is None:
            continue
        nb = leaf.not_before
        if nb is not None and nb < end:
            out.append(
                Finding(
                    "VSA201",
                    name,
                    [
                        f"leaf notBefore {iso(nb)}, window end {iso(end)}"
                        + ("" if opts.patched_on else " (scan time; --patched-on not given)"),
                        f"subject CN {leaf.subject_cn}",
                        f"sha256 {leaf.sha256}",
                    ],
                    where,
                    nb,
                )
            )
            if _after(c.modified, since):
                out.append(
                    Finding(
                        "VSA202",
                        name,
                        [
                            f"modifyTimeStamp {iso(c.modified)} but leaf notBefore {iso(nb)}",
                            f"sha256 {leaf.sha256}",
                        ],
                        where,
                        c.modified,
                    )
                )
    for e in d.idstores + d.ext_idps:
        name = dn_rdn_value(e.dn)
        created, modified = _times(e)
        if opts.allowed_idp_hosts:
            for url in e.all("vmwSTSConnectionStrings"):
                for host in connection_hosts(url):
                    if host not in opts.allowed_idp_hosts:
                        out.append(
                            Finding("VSA203", name, [f"connection string host {host}", f"dn: {e.dn}"], where)
                        )
        stamp = modified if _after(modified, since) else (created if _after(created, since) else None)
        if stamp is not None:
            ev = [f"createTimeStamp {iso(created)}", f"modifyTimeStamp {iso(modified)}", f"dn: {e.dn}"]
            out.append(Finding("VSA204", name, ev, where, stamp))
    for e in d.relying_parties:
        created, modified = _times(e)
        stamp = modified if _after(modified, since) else (created if _after(created, since) else None)
        if stamp is not None:
            url = e.first("vmwSTSRelyingPartyURL") or ""
            out.append(
                Finding(
                    "VSA205",
                    dn_rdn_value(e.dn),
                    [f"modifyTimeStamp {iso(modified)}", f"url {url}", f"dn: {e.dn}"],
                    where,
                    stamp,
                )
            )
    return out


def summary(d: Directory) -> dict[str, object]:
    return {
        "entries": d.entries,
        "accounts": len(d.accounts),
        "privileged_groups": sorted(dn_rdn_value(g.dn) for g in d.groups.values()),
        "privileged_members": sum(len(g.all("member")) for g in d.groups.values()),
        "sts_credentials": [
            {
                "dn": c.dn,
                "leaf_sha256": c.leaf.sha256 if c.leaf else None,
                "leaf_not_before": iso(c.leaf.not_before) if c.leaf else None,
                "leaf_not_after": iso(c.leaf.not_after) if c.leaf else None,
                "leaf_subject_cn": c.leaf.subject_cn if c.leaf else None,
                "leaf_picked_by_rule": c.leaf_by_rule,
                "certificates": len(c.certs),
                "unreadable_certificates": c.unreadable,
            }
            for c in d.credentials
        ],
        "trusted_chains": len(d.trusted_chains),
        "identity_sources": [
            {
                "dn": e.dn,
                "hosts": sorted(
                    defang(h)
                    for h in {h for u in e.all("vmwSTSConnectionStrings") for h in connection_hosts(u)} - {""}
                ),
            }
            for e in d.idstores
        ],
        "external_idps": len(d.ext_idps),
        "relying_parties": len(d.relying_parties),
        "secret_attributes_present": dict(sorted(d.secret_attrs.items())),
    }


def tenant_of(dn: str) -> str | None:
    parts = split_dn(dn)
    for i, p in enumerate(parts):
        if p.lower() == "cn=tenants" and i > 0:
            return dn_rdn_value(parts[i - 1])
    return None
