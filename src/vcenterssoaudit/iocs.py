"""Published indicators (VSA4xx). Stored defanged; matched on the refanged form."""

from __future__ import annotations

import re

from vcenterssoaudit.model import Finding
from vcenterssoaudit.textio import defang, excerpt

# Hive Pro TA2026374, section 08 (published as 23[.]95[.]245[.]183).
ADDRESSES_DEFANGED = ("23[.]95[.]245[.]183",)
ADDRESSES = tuple(a.replace("[.]", ".") for a in ADDRESSES_DEFANGED)
_ADDR_RE = re.compile(r"(?<![\d.])(" + "|".join(re.escape(a) for a in ADDRESSES) + r")(?![\d.])")

# Mandiant, ARMORY CASTLE Exploits vSphere: BONESAW output files and build
# path, SAWSNAKE export names, and the /tmp tool paths.
BONESAW = re.compile(
    r"(?i)(extracted_tenant_signer_[\w.-]*"
    r"|[\w.-]+-tenantcredential-\d+\.(?:key\.pem|key\.der|leaf\.pem|chain\.pem|context\.json)"
    r"|vcenter-db-teamcheck-go|go_teamcheck"
    r"|anon_[\w.-]+_data\.mdb"
    r"|(?<![\w/.])/tmp/(?:123|sss|dbr)(?:\.key|\.rar)?(?![\w.]))"
)
SAWSNAKE_PAIR = ("idp_key.pem", "trusted_cert_2.pem")
SSH_ENABLE = re.compile(r"(?i)\bPUT\s+\S*/(?:rest|api)/appliance/access/ssh\b")


class IocScanner:
    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self._pair: dict[str, dict[str, str]] = {}

    def feed(self, line: str, no: int, where: str) -> None:
        if not any(
            t in line for t in ("23.95", "tenant", "teamcheck", "_data.mdb", "/tmp/", "appliance", ".pem")
        ):
            return
        loc = f"{where}:{no}"
        m = _ADDR_RE.search(line)
        if m:
            self.findings.append(Finding("VSA401", defang(m.group(1)), [defang(excerpt(line))], loc))
        b = BONESAW.search(line)
        if b:
            self.findings.append(Finding("VSA402", b.group(1), [defang(excerpt(line))], loc))
        if SSH_ENABLE.search(line):
            self.findings.append(Finding("VSA403", "ssh enable", [defang(excerpt(line))], loc))
        for name in SAWSNAKE_PAIR:
            if name in line:
                self._pair.setdefault(where, {})[name] = loc

    def finish(self) -> list[Finding]:
        for seen in self._pair.values():
            if len(seen) == len(SAWSNAKE_PAIR):
                self.findings.append(
                    Finding(
                        "VSA402", "SAWSNAKE export names", [", ".join(SAWSNAKE_PAIR)], seen[SAWSNAKE_PAIR[0]]
                    )
                )
        return self.findings
