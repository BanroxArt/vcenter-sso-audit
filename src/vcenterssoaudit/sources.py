"""Primary sources and the exact sentences the rules rely on.

Quotes are copied as published, with runs of whitespace collapsed to one
space. Code quotes from the lightwave tree are copied as they appear in the
file. ``docs/sources.md`` says when and how each page was read.
"""

from __future__ import annotations

from dataclasses import dataclass

LIGHTWAVE = "https://github.com/vmware/lightwave/blob/a04d91710cc997d3ba746c977cabe5b75b16b20e"


@dataclass(frozen=True)
class Source:
    key: str
    title: str
    publisher: str
    date: str
    url: str


@dataclass(frozen=True)
class Quote:
    source: str
    text: str


SOURCES: dict[str, Source] = {
    "hivepro": Source(
        "hivepro",
        "AI-Driven Actor Hijacks vCenter SSO via CVE-2026-123903 (threat advisory TA2026374)",
        "Hive Pro, HiveForce Labs",
        "2026-12-10",
        "https://www.hivepro.com/threat-advisory/ai-driven-actor-hijacks-vcenter-sso-via-cve-2026-123903",
    ),
    "mandiant": Source(
        "mandiant",
        "ARMORY CASTLE Exploits vSphere",
        "Mandiant and Google Threat Intelligence Group",
        "2026-11-19",
        "https://cloud.google.com/blog/topics/threat-intelligence/armory-castle-exploits-vsphere",
    ),
    "kev": Source(
        "kev",
        "Known Exploited Vulnerabilities Catalog (CVE-2026-123903 added 2026-12-15; CVE-2026-123890 added 2026-11-20)",
        "CISA",
        "catalog 2026.12.15",
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    ),
    "bod2604": Source(
        "bod2604",
        "BOD 26-04 Implementation Guidance: Prioritizing Security Updates Based on Risk (Forensic Triage Steps)",
        "CISA",
        "read 2026-12-16",
        "https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk",
    ),
    "vmsa": Source(
        "vmsa",
        "VMSA-2026-0011: Questions & Answers",
        "Broadcom (vmware/vcf-security-and-compliance-guidelines)",
        "2026-11-24",
        "https://github.com/vmware/vcf-security-and-compliance-guidelines/blob/main/security-advisories/vmsa-2026-0011/README.md",
    ),
    "lw_log": Source(
        "lw_log",
        "lightwave vmdir/server/middle-layer/util.c (entry change log line)",
        "VMware lightwave, archived open-source tree",
        "commit a04d917",
        f"{LIGHTWAVE}/vmdir/server/middle-layer/util.c",
    ),
    "lw_bind_head": Source(
        "lw_bind_head",
        "lightwave vmdir/server/ldap-head/bind.c (bind result log lines)",
        "VMware lightwave, archived open-source tree",
        "commit a04d917",
        f"{LIGHTWAVE}/vmdir/server/ldap-head/bind.c",
    ),
    "lw_bind_ml": Source(
        "lw_bind_ml",
        "lightwave vmdir/server/middle-layer/bind.c (SASL bind error path)",
        "VMware lightwave, archived open-source tree",
        "commit a04d917",
        f"{LIGHTWAVE}/vmdir/server/middle-layer/bind.c",
    ),
    "lw_schema": Source(
        "lw_schema",
        "lightwave vmdir/config/vmdirschema.ldif (STS object classes)",
        "VMware lightwave, archived open-source tree",
        "commit a04d917",
        f"{LIGHTWAVE}/vmdir/config/vmdirschema.ldif",
    ),
}

Q: dict[str, Quote] = {
    # Hive Pro TA2026374
    "hp_bind": Quote(
        "hivepro",
        "The exploit claims the SSO administrator identity in a SASL SRP bind and then sends a deliberately invalid proof made of 20 zero bytes.",
    ),
    "hp_session": Quote(
        "hivepro",
        'The server rejects the bind with an "invalidCredentials" error but never clears the claimed identity from the connection, so every later LDAP request on that same TCP session runs with full administrator rights, no password or key needed.',
    ),
    "hp_svcmon": Quote(
        "hivepro",
        'Using the hijacked session, the actor created a new directory user named "Service Monitor" (svcmon) to blend in with real service accounts and added it to the built-in Administrators group, inheriting system configuration and licensing admin roles.',
    ),
    "hp_persist": Quote(
        "hivepro",
        "It then logged in with the account's own password, so its access no longer depended on the flaw and would survive patching.",
    ),
    "hp_dump": Quote(
        "hivepro",
        "Within 69 seconds of first exploitation, the actor dumped the entire SSO directory over the same LDAP session, pulling more than 1,500 entries.",
    ),
    "hp_forge": Quote(
        "hivepro",
        "With it, an attacker can forge SAML tokens for any vCenter user, bypassing passwords and MFA until the signing certificate is rotated.",
    ),
    "hp_verifiers": Quote(
        "hivepro", "No passwords were recovered, but the stolen verifiers remain open to future cracking."
    ),
    "hp_review": Quote(
        "hivepro",
        "Review every member of the Administrators, SystemConfiguration.Administrators, LicenseService.Administrators and BashShellAdministrators groups.",
    ),
    "hp_service_style": Quote(
        "hivepro",
        'Look for unknown or service-style accounts such as "Service Monitor" (svcmon) and remove any not tied to an approved change, as patching does not remove planted accounts.',
    ),
    "hp_rotate": Quote(
        "hivepro", "If vCenter was exposed before patching, assume the SAML token-signing key was stolen."
    ),
    "hp_idp": Quote(
        "hivepro",
        "Replace the STS signing certificate and private key so forged Golden SAML tokens stop working, then confirm the identity source settings have not been repointed to attacker infrastructure.",
    ),
    "hp_monitor": Quote(
        "hivepro",
        "Alert on failed SASL SRP binds (error 49) for privileged identities that are followed by directory writes, group changes or large subtree searches, especially reads of vmwSTSPrivateKey, krbPrincipalKey or vmwSRPSecret.",
    ),
    "hp_sigma": Quote(
        "hivepro",
        'Detects vmdir log entries for the Vcenterkit rogue SSO admin "Service Monitor" (svcmon) being created, or making directory changes as that account',
    ),
    "hp_summary": Quote(
        "hivepro",
        "Using a public proof-of-concept, the actor gained unauthenticated administrator rights over the vCenter Single Sign-On directory of an internet-facing, unpatched vCenter appliance in under a second.",
    ),
    "hp_ports": Quote(
        "hivepro",
        "Block external access to vCenter LDAP (TCP 389/636), the vmdir RPC ports (2012, 2014, 2020), VAMI (5480), SSH (22) and the web interface (443).",
    ),
    # Mandiant / GTIG
    "m_sept": Quote(
        "mandiant",
        "ARMORY CASTLE exploited this vulnerability in early September 2026 using BONESAW, according to forensic evidence.",
    ),
    "m_bonesaw": Quote(
        "mandiant",
        "BONESAW also provides the ability to stream the raw underlying LMDB file for offline parsing, extract the VMware Security Token Service (STS) SAML private RSA signing key, create a backdoor machine account via vmdir, forge administrative SAML 2.0 assertion tokens, and assign Global Administrator privileges on the vCenter root folder via the vSphere SOAP API.",
    ),
    "m_59309": Quote(
        "mandiant",
        "CVE-2026-59309 is a flaw in the vCenter Server vmdir daemon that allows a remote, unauthenticated attacker with network access to TCP ports 389 or 636 to send crafted LDAP packets with malformed authorization tokens, bypassing authentication to forge administrative sessions and create rogue Single Sign-On (SSO) accounts in the vSphere directory.",
    ),
    "m_sps": Quote(
        "mandiant",
        "ARMORY CASTLE moved laterally to the vCenter appliance as the Administrator and created a local administrator account named sps-<REDACTED>@vsphere.local.",
    ),
    "m_ssh": Quote(
        "mandiant",
        "Notably, ARMORY CASTLE enabled SSH on vCenter via the vCenter Server Appliance Management Interface (VAMI) API through a PUT request to /rest/appliance/access/ssh.",
    ),
    "m_output": Quote(
        "mandiant",
        "<output_root>/temp/extracted_tenant_signer_<sanitized_host>/<tenant>-tenantcredential-<N>.key.pem (Extracted RSA private key in PEM format)",
    ),
    # CISA
    "kev_123903": Quote(
        "kev",
        "An unauthenticated remote attacker with network access to the affected service can bypass authentication and perform unauthorized privileged directory operations, potentially allowing administrator account creation and access to sensitive vCenter SSO information.",
    ),
    "bod_log": Quote(
        "bod2604",
        "Maintain an evidence/artifact collection log documenting each item collected, the system it came from, date/time of collection, and the collector\u2019s name).",
    ),
    "bod_preserve": Quote(
        "bod2604", "Do not alter or remediate systems prior to evidence/artifact collection when possible."
    ),
    "bod_persistence": Quote(
        "bod2604", "Identify whether any of the following has occurred and document supporting evidence:"
    ),
    # Broadcom
    "vmsa_severe": Quote(
        "vmsa",
        "The most severe issues permit an attacker with network access to vCenter to bypass authentication and gain unauthorized access to the system",
    ),
    # lightwave source (code quotes)
    "lw_entry_log": Quote(
        "lw_log", '"%s Entry (%s)(from %s)(by %s)(via %s)(USN %llu,%llu) (conv Time: %llu)"'
    ),
    "lw_by": Quote("lw_log", "pszBy = pConn->AccessInfo.pszBindedDn;"),
    "lw_bind_failed": Quote(
        "lw_bind_head",
        '"Bind Request Failed (%s) error %u: Protocol version: %d, Bind DN: \\"%s\\", Method: %s",',
    ),
    "lw_sasl_error": Quote(
        "lw_bind_ml", "_VmDirBindSetupAccessInfo( &pOperation->conn->AccessInfo, pLocalEntry ) == 0"
    ),
    "lw_tenantcred": Quote("lw_schema", "DESC 'VMware Identity Service - Privatekey and Certificate Chain'"),
    "lw_idstore": Quote("lw_schema", "DESC 'VMware Identity Service - IdentityStore'"),
    "lw_rp": Quote("lw_schema", "DESC 'VMware Identity Service - RelyingParty'"),
}


def cite(key: str) -> str:
    """The quote in typographic quotation marks, for report text."""
    return f"\u201c{Q[key].text}\u201d"
