"""Rule table. Every rule names the quote it rests on."""

from __future__ import annotations

from dataclasses import dataclass

from vcenterssoaudit.model import Finding

HIGH, MEDIUM, LOW, INFO = "high", "medium", "low", "info"
SEVERITY_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3}

FAMILIES = {
    "VSA1": "directory accounts and privileged groups (LDIF)",
    "VSA2": "STS signing credential, identity sources and relying parties (LDIF)",
    "VSA3": "vmdird log",
    "VSA4": "published indicators in any text file",
}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    basis: str
    strong: bool = False  # on its own, enough for compromise_likely

    @property
    def family(self) -> str:
        return self.rule_id[:4]


_RULES = [
    Rule("VSA101", MEDIUM, "Privileged group member not on the approved list", "hp_review"),
    Rule("VSA102", LOW, "Privileged group member (no approved list given, listed for review)", "hp_review"),
    Rule("VSA103", HIGH, "Privileged group member created on or after --since", "hp_svcmon", strong=True),
    Rule("VSA104", HIGH, "Account matches a published attacker account name", "hp_svcmon", strong=True),
    Rule("VSA105", MEDIUM, "Privileged group entry modified on or after --since", "hp_review"),
    Rule("VSA106", LOW, "Service-style name in a privileged group", "hp_service_style"),
    Rule(
        "VSA107", MEDIUM, "User, solution user or computer account created on or after --since", "m_bonesaw"
    ),
    Rule(
        "VSA108", MEDIUM, "Privileged group member DN does not resolve to an entry in the export", "hp_review"
    ),
    Rule(
        "VSA201", MEDIUM, "STS signing certificate issued before the end of the exposure window", "hp_rotate"
    ),
    Rule(
        "VSA202",
        HIGH,
        "STS signing credential entry changed on or after --since but certificate unchanged",
        "hp_forge",
    ),
    Rule("VSA203", HIGH, "Identity source points at a host not on the allowed list", "hp_idp"),
    Rule(
        "VSA204",
        MEDIUM,
        "Identity source or external IdP entry created or modified on or after --since",
        "hp_idp",
    ),
    Rule("VSA205", MEDIUM, "Relying party created or modified on or after --since", "lw_rp"),
    Rule("VSA206", INFO, "Export contains secret attributes (values dropped, never printed)", "hp_monitor"),
    Rule("VSA207", LOW, "STS signing credential not found in the export", "lw_tenantcred"),
    Rule(
        "VSA301",
        HIGH,
        "Directory write from an address right after its SASL bind failed with error 49",
        "hp_monitor",
        strong=True,
    ),
    Rule("VSA302", HIGH, "Account or privileged group write from outside the admin networks", "kev_123903"),
    Rule("VSA303", MEDIUM, "Account or privileged group write from a non-loopback address", "kev_123903"),
    Rule("VSA304", LOW, "Failed SASL binds with error 49 from outside the admin networks", "hp_bind"),
    Rule("VSA305", HIGH, "Log line names a published attacker account", "hp_sigma", strong=True),
    Rule(
        "VSA306",
        HIGH,
        "Log line names a secret attribute, from a non-loopback address",
        "hp_monitor",
        strong=True,
    ),
    Rule(
        "VSA307", MEDIUM, "Write logged as made by a DN that only failed to bind from that address", "lw_by"
    ),
    Rule("VSA401", HIGH, "Published attacker address", "hp_summary", strong=True),
    Rule("VSA402", HIGH, "BONESAW output or build name", "m_output", strong=True),
    Rule("VSA403", MEDIUM, "SSH enabled through the appliance management API", "m_ssh"),
]

RULES: dict[str, Rule] = {r.rule_id: r for r in _RULES}


def severity_of(f: Finding) -> str:
    """The severity of one finding: its own override, else the rule's."""
    return f.severity or RULES[f.rule_id].severity
