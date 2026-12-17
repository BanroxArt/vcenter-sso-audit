"""vmdird log checks (VSA3xx).

Line shapes come from the vmdir source in the archived lightwave tree:

- ``Bind Request Failed (<ip>) error <n>: Protocol version: <v>, Bind DN: "<dn>", Method: <m>``
- ``Bind Request Succeeded (<ip>) Bind DN: "<dn>", Method: <m>`` (auth debug level only)
- ``<Op> Entry (<dn>)(from <ip>)(by <who>)(via Ext|Int|Rep)(USN a,b) (conv Time: n)``

Hive Pro's Sigma rule for the vCenter 8 appliance matches on ``Add Entry`` and
``(by svcmon@`` in the same layout, so the format has carried over. Anything
in front of the message (timestamp, level, thread) is ignored apart from the
timestamp.

The bypass in CVE-2026-123903 leaves a specific order: a SASL bind from an
address fails with error 49, then the same address writes to the directory
with administrator rights. vmdir logs no connection ID, so the address is
the join key and the time window keeps unrelated sessions apart.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime

from vcenterssoaudit.directory import is_privileged_group
from vcenterssoaudit.ldif import dn_rdn_value, norm_dn, split_dn
from vcenterssoaudit.model import Finding, Options
from vcenterssoaudit.netutil import IPAddress, IPNetwork, in_nets, parse_ip, parse_nets
from vcenterssoaudit.textio import defang, excerpt
from vcenterssoaudit.timeutil import iso, parse_log_time

BIND_FAIL = re.compile(
    r"Bind Request Failed \((?P<ip>[^)]*)\) error (?P<code>\d+): Protocol version: \d+, "
    r'Bind DN: "(?P<dn>[^"]*)", Method: (?P<method>\w+)'
)
BIND_OK = re.compile(
    r'Bind Request Succeeded \((?P<ip>[^)]*)\) Bind DN: "(?P<dn>[^"]*)", Method: (?P<method>\w+)'
)
ENTRY = re.compile(
    r"\b(?P<op>Add|Modify|Delete|Moddn|Modrdn|Rename) Entry \((?P<dn>.*?)\)\(from (?P<ip>[^)]*)\)"
    r"\(by (?P<by>[^)]*)\)(?:\(via (?P<via>[^)]*)\))?"
)
# Hive Pro's Sigma selections, plus Mandiant's sps- prefix.
PUBLISHED_IN_LOG = re.compile(
    r"(?i)(cn=service monitor,cn=users|\(by svcmon@|\(by cn=service monitor,cn=users"
    r"|\bsvcmon@|cn=sps-[^,)]*|\bsps-[a-z0-9._-]*@)"
)
SECRET_IN_LOG = re.compile(r"(?i)\b(vmwSTSPrivateKey|krbPrincipalKey|vmwSRPSecret)\b")
# Splits a line into runs that could be an address, IPv4 or IPv6, with an optional port.
ADDR_SPLIT = re.compile(r"[^0-9A-Fa-f:.\[\]]+")
ACCOUNT_CONTAINERS = ("cn=users", "cn=serviceprincipals", "cn=computers")
INVALID_CREDENTIALS = "49"
MAX_LINE_GAP = 2000  # used only when lines carry no timestamp


@dataclass
class BindFail:
    when: datetime | None
    line: int
    dn: str
    method: str
    where: str


@dataclass
class LogState:
    lines: int = 0
    vmdir_lines: int = 0
    bind_failures: int = 0
    bind_successes: int = 0
    writes: int = 0
    first: datetime | None = None
    last: datetime | None = None
    files: set[str] = field(default_factory=set)
    last_fail: dict[str, BindFail] = field(default_factory=dict)
    last_ok: dict[str, tuple[datetime | None, int, str]] = field(default_factory=dict)
    fail_by_ip: dict[str, list[BindFail]] = field(default_factory=dict)
    seen_published: set[str] = field(default_factory=set)


def secret_attributes(line: str) -> list[str]:
    """Secret attribute names on a line, each once, in the order they appear."""
    out: list[str] = []
    for m in SECRET_IN_LOG.finditer(line):
        if m.group(1) not in out:
            out.append(m.group(1))
    return out


def line_addresses(line: str) -> list[IPAddress]:
    """Every IPv4 or IPv6 address on a line, with ports and brackets allowed.

    Timestamps such as 03:13:10 or 03:13:10.123 are not valid addresses and
    drop out at parse time.
    """
    out: list[IPAddress] = []
    for tok in ADDR_SPLIT.split(line):
        if not tok or (":" not in tok and "." not in tok):
            continue
        for cand in (tok, tok.rstrip("."), tok.rstrip(".:"), tok.strip(".:[]")):
            ip = parse_ip(cand)
            if ip is not None:
                if ip not in out:
                    out.append(ip)
                break
    return out


def secret_evidence(when: datetime | None, ip: IPAddress, attrs: list[str]) -> list[str]:
    """What VSA306 reports: time, address and attribute name, never any other text from the line.

    vmdird itself does not log attribute values, but a SIEM export or a
    forwarded audit record can carry the request or the result, and the value
    can sit before the attribute name as easily as after it. So the line is
    not quoted at all; the location (file and line number) points to it.
    """
    return [
        f"time {iso(when) or 'not parsed'}",
        f"address {defang(str(ip))}",
        "attribute " + ", ".join(attrs),
        "line text not printed: it may hold key material",
    ]


def _local(ip: IPAddress | None) -> bool:
    return ip is not None and ip.is_loopback


def _touches_sensitive(dn: str) -> str | None:
    parts = [p.lower() for p in split_dn(dn)]
    if any(c in parts for c in ACCOUNT_CONTAINERS):
        return "account"
    if "cn=builtin" in parts and is_privileged_group(dn_rdn_value(dn)):
        return "privileged group"
    if "cn=tenants" in parts or "cn=identitymanager" in parts:
        return "STS configuration"
    return None


class LogAnalyzer:
    def __init__(self, opts: Options) -> None:
        self.opts = opts
        self.nets: tuple[IPNetwork, ...] = parse_nets(list(opts.admin_nets))
        self.state = LogState()
        self.findings: list[Finding] = []

    def _outside(self, ip: IPAddress | None) -> bool:
        if ip is None or ip.is_loopback:
            return False
        return not in_nets(ip, self.nets) if self.nets else True

    def _within(self, a: BindFail, when: datetime | None, line: int, where: str) -> bool:
        if a.where != where and (a.when is None or when is None):
            return False
        if a.when is not None and when is not None:
            delta = (when - a.when).total_seconds()
            return 0 <= delta <= self.opts.window_seconds
        return 0 <= line - a.line <= MAX_LINE_GAP

    def feed(self, line: str, no: int, where: str) -> None:
        st = self.state
        st.lines += 1
        if "Entry (" not in line and "Bind Request" not in line and not PUBLISHED_IN_LOG.search(line):
            if SECRET_IN_LOG.search(line):
                self._secret(line, no, where)
            return
        when = parse_log_time(line, self.opts.year)
        if when is not None:
            st.first = when if st.first is None or when < st.first else st.first
            st.last = when if st.last is None or when > st.last else st.last
        loc = f"{where}:{no}"
        m = PUBLISHED_IN_LOG.search(line)
        if m:
            key = f"{where}:{no}"
            if key not in st.seen_published:
                st.seen_published.add(key)
                self.findings.append(Finding("VSA305", m.group(0), [defang(excerpt(line))], loc, when))
        if SECRET_IN_LOG.search(line):
            self._secret(line, no, where)
        b = BIND_FAIL.search(line)
        if b:
            st.vmdir_lines += 1
            st.files.add(where)
            st.bind_failures += 1
            ip = parse_ip(b["ip"])
            ipkey = str(ip) if ip else b["ip"]
            if b["code"] == INVALID_CREDENTIALS and b["method"].upper() == "SASL":
                fail = BindFail(when, no, b["dn"], b["method"], where)
                st.last_fail[ipkey] = fail
                if self._outside(ip):
                    st.fail_by_ip.setdefault(ipkey, []).append(fail)
            return
        ok = BIND_OK.search(line)
        if ok:
            st.vmdir_lines += 1
            st.files.add(where)
            st.bind_successes += 1
            ip = parse_ip(ok["ip"])
            st.last_ok[str(ip) if ip else ok["ip"]] = (when, no, ok["dn"])
            return
        e = ENTRY.search(line)
        if e:
            st.vmdir_lines += 1
            st.files.add(where)
            self._write(e, line, no, where, when)

    def _secret(self, line: str, no: int, where: str) -> None:
        for ip in line_addresses(line):
            if not ip.is_loopback and not ip.is_unspecified:
                when = parse_log_time(line, self.opts.year)
                self.findings.append(
                    Finding(
                        "VSA306",
                        defang(str(ip)),
                        secret_evidence(when, ip, secret_attributes(line)),
                        f"{where}:{no}",
                        when,
                    )
                )
                return

    def _write(self, e: re.Match[str], line: str, no: int, where: str, when: datetime | None) -> None:
        st = self.state
        via = (e["via"] or "").lower()
        if via and via != "ext":
            return
        st.writes += 1
        ip = parse_ip(e["ip"])
        ipkey = str(ip) if ip else e["ip"]
        loc = f"{where}:{no}"
        dn = e["dn"]
        fail = st.last_fail.get(ipkey)
        if fail is not None and not _local(ip) and self._within(fail, when, no, where):
            ok = st.last_ok.get(ipkey)
            later_ok = ok is not None and (
                (ok[0] is not None and fail.when is not None and ok[0] >= fail.when)
                or (fail.where == where and ok[1] > fail.line)
            )
            if not later_ok:
                gap = (
                    f"{int((when - fail.when).total_seconds())}s after"
                    if when is not None and fail.when is not None
                    else f"{no - fail.line} lines after"
                )
                ev = [
                    defang(f"{e['op']} Entry {dn} from {ipkey} by {e['by']}"),
                    f'{gap} SASL bind failure (error 49, Bind DN "{fail.dn}") at {fail.where}:{fail.line}',
                    "successful binds visible in log: "
                    + ("yes" if st.bind_successes else "no (auth debug off?)"),
                ]
                self.findings.append(Finding("VSA301", ipkey, ev, loc, when))
                if st.bind_successes and fail.dn and norm_dn(fail.dn) == norm_dn(e["by"]):
                    self.findings.append(
                        Finding(
                            "VSA307",
                            e["by"],
                            [
                                f"bind as this DN from {ipkey} failed; no successful bind logged",
                                defang(excerpt(line)),
                            ],
                            loc,
                            when,
                        )
                    )
        kind = _touches_sensitive(dn)
        if kind and not _local(ip):
            rid = "VSA302" if (self.nets and self._outside(ip)) else "VSA303"
            self.findings.append(
                Finding(rid, ipkey, [f"{e['op']} Entry ({kind}) {dn}", f"by {e['by']}"], loc, when)
            )

    def finish(self) -> list[Finding]:
        for ipkey, fails in sorted(self.state.fail_by_ip.items()):
            times = [f.when for f in fails if f.when is not None]
            dns = sorted({f.dn for f in fails if f.dn})
            ev = [f"{len(fails)} failed SASL bind(s), error 49"]
            if times:
                ev.append(f"first {iso(min(times))}, last {iso(max(times))}")
            if dns:
                ev.append("Bind DN: " + "; ".join(dns[:5]))
            self.findings.append(Finding("VSA304", ipkey, ev, fails[0].where, min(times) if times else None))
        return self.findings

    def coverage(self) -> dict[str, object]:
        st = self.state
        return {
            "lines_read": st.lines,
            "vmdir_lines": st.vmdir_lines,
            "vmdir_files": sorted(st.files),
            "bind_failures": st.bind_failures,
            "bind_successes_logged": st.bind_successes,
            "ext_writes": st.writes,
            "first_time": iso(st.first),
            "last_time": iso(st.last),
        }
