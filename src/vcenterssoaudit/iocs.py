"""Published indicators (VSA4xx). Stored defanged; matched on the refanged form."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from vcenterssoaudit.model import Finding
from vcenterssoaudit.rules import LOW
from vcenterssoaudit.textio import defang, excerpt

# Hive Pro TA2026374, "Indicators of Compromise (IOCs)" table (published as 23[.]95[.]245[.]183).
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
    r"|(?<![\w.-])/?tmp/(?:123|sss|dbr)(?:\.key|\.rar)?(?![\w.]))"
)
SAWSNAKE_PAIR = ("idp_key.pem", "trusted_cert_2.pem")
# Whole file names only: idp_key.pem.txt or my_trusted_cert_2.pem are not the pair.
_SAWSNAKE_RE = {n: re.compile(r"(?i)(?<![\w.-])" + re.escape(n) + r"(?![\w-]|\.\w)") for n in SAWSNAKE_PAIR}
SSH_ENABLE = re.compile(r"(?i)\bPUT\s+\S*/(?:rest|api)/appliance/access/ssh\b")
# Common or combined access log format: "PUT /path HTTP/1.1" 401 0
HTTP_STATUS = re.compile(r'"\s+(\d{3})(?:\s|$)')


def _folder(rel: str) -> str:
    parent = str(PurePosixPath(rel).parent)
    return "" if parent == "." else parent


class IocScanner:
    """Matches indicators in text lines and in file paths.

    ``feed`` takes a line of a text file. ``feed_name`` takes the path of any
    file in the evidence, so a file called ``idp_key.pem`` counts even when
    its content is binary or it was never listed in a text file. The SAWSNAKE
    pair matches when both names appear in the evidence, whether in lines of
    one file, as file names, or a mix, as long as they are in the same folder
    or in the text of one file.
    """

    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self._pair: dict[str, dict[str, str]] = {}

    def _match(self, text: str, loc: str, pair_key: str, is_name: bool) -> None:
        low = text.lower()
        if not any(
            t in low for t in ("23.95", "tenant", "teamcheck", "_data.mdb", "tmp/", "appliance", ".pem")
        ):
            return
        m = _ADDR_RE.search(text)
        if m:
            self.findings.append(Finding("VSA401", defang(m.group(1)), [defang(excerpt(text))], loc))
        b = BONESAW.search(text)
        if b:
            self.findings.append(Finding("VSA402", b.group(1), [defang(excerpt(text))], loc))
        s = None if is_name else SSH_ENABLE.search(text)
        if s:
            st = HTTP_STATUS.search(text, s.end())
            status = int(st.group(1)) if st else None
            ev = [defang(excerpt(text))]
            if status is None:
                self.findings.append(Finding("VSA403", "ssh enable", ev, loc))
            elif 200 <= status < 400:
                self.findings.append(Finding("VSA403", f"ssh enable, HTTP {status}", ev, loc))
            else:
                ev.append(f"HTTP {status}: the request was refused or failed, so SSH was not enabled by it")
                self.findings.append(
                    Finding("VSA403", f"ssh enable attempt, HTTP {status}", ev, loc, severity=LOW)
                )
        for name in SAWSNAKE_PAIR:
            if _SAWSNAKE_RE[name].search(text):
                self._pair.setdefault(pair_key, {})[name] = loc

    def feed(self, line: str, no: int, where: str) -> None:
        self._match(line, f"{where}:{no}", "file:" + where, False)

    def feed_name(self, rel: str) -> None:
        self._match(rel, rel, "name:" + rel, True)

    def finish(self) -> list[Finding]:
        # The pair counts when both names are in the text of one file, or when
        # they turn up anywhere in one folder (as file names, or in the text of
        # files in that folder).
        groups: dict[str, dict[str, str]] = {}
        folders_with_names = {_folder(k[5:]) for k in self._pair if k.startswith("name:")}
        for key, seen in self._pair.items():
            if key.startswith("file:"):
                where = key[5:]
                groups.setdefault(key, {}).update(seen)
                if _folder(where) in folders_with_names:
                    groups.setdefault("folder:" + _folder(where), {}).update(
                        {n: loc for n, loc in seen.items()}
                    )
            else:
                bucket = groups.setdefault("folder:" + _folder(key[5:]), {})
                for name, loc in seen.items():
                    bucket.setdefault(name, loc)
        reported: set[tuple[str, ...]] = set()
        for seen in groups.values():
            if len(seen) == len(SAWSNAKE_PAIR):
                sig = tuple(seen[n] for n in SAWSNAKE_PAIR)
                if sig in reported:
                    continue
                reported.add(sig)
                self.findings.append(
                    Finding(
                        "VSA402", "SAWSNAKE export names", [", ".join(SAWSNAKE_PAIR)], seen[SAWSNAKE_PAIR[0]]
                    )
                )
        return self.findings
