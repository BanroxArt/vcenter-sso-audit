# vcenter-sso-audit

Offline audit of a vCenter Single Sign-On directory export (LDIF) and the vmdird log, for the questions a responder has to answer after the vmdir authentication bypasses: who was added to the SSO admin groups and when, whether the STS signing certificate was replaced after the exposure window, whether an identity source was repointed, and whether any address wrote to the directory right after its SASL bind failed. A second command compares exports taken before and after remediation and says whether the signing certificate actually changed.

Built and maintained by Art Akopian, CEO of Banrox.

Engineering checklist, not legal advice. Tested on synthetic data only.

## Why

Three vmdir flaws disclosed between July and November 2026 let an unauthenticated attacker act as the vCenter SSO administrator:

- CVE-2026-59309 (disclosed July 29, 2026). Mandiant: "CVE-2026-59309 is a flaw in the vCenter Server vmdir daemon that allows a remote, unauthenticated attacker with network access to TCP ports 389 or 636 to send crafted LDAP packets with malformed authorization tokens, bypassing authentication to forge administrative sessions and create rogue Single Sign-On (SSO) accounts in the vSphere directory."
- CVE-2026-123890 (VMSA-2026-0009, November 19; CISA KEV November 20). Mandiant and Google Threat Intelligence Group report that ARMORY CASTLE "exploited this vulnerability in early September 2026 using BONESAW, according to forensic evidence", and that BONESAW can "extract the VMware Security Token Service (STS) SAML private RSA signing key, create a backdoor machine account via vmdir, forge administrative SAML 2.0 assertion tokens". The group later "created a local administrator account named sps-<REDACTED>@vsphere.local."
- CVE-2026-123903 (VMSA-2026-0011, November 24; CISA KEV December 15, federal due date December 18, forensic triage required). CISA's entry: "An unauthenticated remote attacker with network access to the affected service can bypass authentication and perform unauthorized privileged directory operations, potentially allowing administrator account creation and access to sensitive vCenter SSO information."

Hive Pro's advisory TA2026374 (December 10) describes the first in-the-wild use of CVE-2026-123903, against an internet-facing vCenter 8.0 appliance, five days after the fix shipped:

> "The exploit claims the SSO administrator identity in a SASL SRP bind and then sends a deliberately invalid proof made of 20 zero bytes."

> "The server rejects the bind with an "invalidCredentials" error but never clears the claimed identity from the connection, so every later LDAP request on that same TCP session runs with full administrator rights, no password or key needed."

The actor then created a user called "Service Monitor" (svcmon), put it in the built-in Administrators group, dumped the directory within 69 seconds and took the STS signing key. Hive Pro: "With it, an attacker can forge SAML tokens for any vCenter user, bypassing passwords and MFA until the signing certificate is rotated."

Patching closes the hole. It does not remove a planted administrator, and it does not replace a stolen signing key. Hive Pro's recommendations are the checklist this tool automates: "Review every member of the Administrators, SystemConfiguration.Administrators, LicenseService.Administrators and BashShellAdministrators groups.", "If vCenter was exposed before patching, assume the SAML token-signing key was stolen.", confirm "the identity source settings have not been repointed to attacker infrastructure", and "Alert on failed SASL SRP binds (error 49) for privileged identities that are followed by directory writes, group changes or large subtree searches".

In many banks and processors, vCenter manages the VMs that run core banking, card and payment systems. A forged SAML token for vCenter is a path to every disk those VMs hold. Version scanners such as [foxcornlab/vmware-vcenter-scanner](https://github.com/foxcornlab/vmware-vcenter-scanner) answer "are we patched" and grep for the published CVE-2026-123890 malware names; this tool works on the directory itself and on the vmdird log, which is where the CVE-2026-123903 sequence shows up. It never connects to vCenter.

## The log sequence

vmdir does not log connection IDs, so the client address is the join key. The line shapes come from the archived open-source vmdir code in [vmware/lightwave](https://github.com/vmware/lightwave) (commit a04d917), and Hive Pro's Sigma rule for vCenter 8 matches on the same `Add Entry` and `(by svcmon@` text:

```
Bind Request Failed (<ip>) error 49: Protocol version: 3, Bind DN: "<dn>", Method: SASL
Add Entry (<dn>)(from <ip>)(by <who>)(via Ext)(USN n,m) (conv Time: n)
```

The `by` field is filled from `pConn->AccessInfo.pszBindedDn` when no SASL session is left on the connection. In the same lightwave tree, the SASL error path for invalid credentials looks up the claimed user and calls `_VmDirBindSetupAccessInfo( &pOperation->conn->AccessInfo, pLocalEntry )` to handle the failed password. Our reading, not Broadcom's: that is the shape Hive Pro describes, and it means a write made on a hijacked connection is logged as made by the administrator DN, from the attacker's address, shortly after a SASL failure from that same address. VSA301 looks for exactly that.

## Collecting the artefacts

CISA's forensic triage steps for KEV entries say: "Do not alter or remediate systems prior to evidence/artifact collection when possible." Run `vcenter-sso-audit collect` for the full checklist. In short:

| What | How | Rules |
| --- | --- | --- |
| Directory export | `ldapsearch -LLL` from a jump host, base `dc=vsphere,dc=local`, named attributes only (`cn objectClass member sAMAccountName userPrincipalName displayName createTimeStamp modifyTimeStamp userCertificate vmwSTSConnectionStrings vmwSTSProviderType vmwSTSDomainName vmwSTSRelyingPartyURL`). Never `*`: an administrator bind gets `vmwSTSPrivateKey` back. | VSA1xx, VSA2xx |
| vmdird log | the vmdird folder under `/var/log/vmware/` on the appliance, rotated `.gz` files included, or the same lines from syslog or the SIEM | VSA3xx |
| Anything else | VAMI and reverse proxy access logs, firewall or NetFlow exports for TCP 389, 636 and 2012, file listings of `/tmp` and of jump hosts | VSA4xx |
| After remediation | a second LDIF export taken the same way | `rotation` |

If an export does contain secret attributes anyway, the reader drops their values as it parses and reports only that they were there (VSA206). Treat the file as key material.

## Install and run

```sh
pip install .            # Python 3.11+, standard library only at runtime

vcenter-sso-audit scan evidence/ \
  --approved approved-admins.txt \
  --admin-net 198.51.100.0/24 \
  --allow-idp-host dc1.corp.example.test \
  --patched-on 2026-12-01 \
  --json report.json
```

`evidence/` is any folder holding the files above, in any layout; LDIF files are recognised by content, everything else is read as text (gzip is fine). `--approved` lists accounts allowed in the admin groups (name, UPN or DN per line). `--admin-net` names the networks that may manage vCenter; writes from elsewhere become VSA302. `--since` opens the exposure window (default 2026-09-01, from Mandiant's "early September 2026"); `--patched-on` closes it, and the STS certificate must be newer than that. `--extra-group` adds groups such as `CAAdmins` or `DCAdmins` to the four Hive Pro names.

```sh
vcenter-sso-audit rotation sso-before.ldif sso-after.ldif
vcenter-sso-audit rules         # every rule with the sentence it rests on
vcenter-sso-audit indicators    # published names and addresses, defanged
vcenter-sso-audit collect       # what to copy off the appliance
```

See [examples/](examples/README.md) for a synthetic case and its reports.

## Rules

Directory accounts and privileged groups (LDIF):

| Rule | Severity | What | Source |
| --- | --- | --- | --- |
| VSA101 | medium | member of a privileged group not on `--approved` | Hive Pro: review every member |
| VSA102 | low | member of a privileged group, listed because no `--approved` file was given | Hive Pro |
| VSA103 | high | privileged member whose `createTimeStamp` is on or after `--since` | Hive Pro: svcmon added to Administrators |
| VSA104 | high | account named Service Monitor or svcmon, or starting `sps-` | Hive Pro, Mandiant |
| VSA105 | medium | privileged group entry modified on or after `--since` | Hive Pro |
| VSA106 | low | service-style name (svc, service, monitor, backup, sync, agent...) in a privileged group | Hive Pro: "service-style accounts" |
| VSA107 | medium | user, solution user or computer created on or after `--since` (not in a privileged group) | Mandiant: backdoor machine account |
| VSA108 | medium | privileged `member` DN with no entry in the export | our own |

STS signing credential, identity sources and relying parties (LDIF):

| Rule | Severity | What | Source |
| --- | --- | --- | --- |
| VSA201 | medium | `vmwSTSTenantCredential` leaf certificate `notBefore` earlier than the end of the window | Hive Pro: assume the key was stolen |
| VSA202 | high | credential entry modified in the window but the certificate is still the old one | Hive Pro: forgery works until rotation |
| VSA203 | high | identity source `vmwSTSConnectionStrings` host not on `--allow-idp-host` | Hive Pro: repointed identity source |
| VSA204 | medium | identity source or external IdP created or modified in the window | Hive Pro |
| VSA205 | medium | relying party created or modified in the window | lightwave schema |
| VSA206 | info | export contains secret attributes; values dropped, counts only | Hive Pro attribute names |
| VSA207 | low | no `vmwSTSTenantCredential` entry in the export (rotation cannot be judged) | lightwave schema |

vmdird log:

| Rule | Severity | What | Source |
| --- | --- | --- | --- |
| VSA301 | high | `Add/Modify/Delete... Entry (via Ext)` from an address within `--window` seconds (default 300) of a SASL bind failure with error 49 from the same address, no good bind logged in between | Hive Pro: failed SRP bind followed by writes |
| VSA302 | high | write to an account container, privileged group or STS configuration from outside `--admin-net` | CISA KEV entry |
| VSA303 | medium | the same write from a non-loopback address (inside the admin networks, or when none were given) | CISA KEV entry |
| VSA304 | low | failed SASL binds with error 49 from outside the admin networks, counted per address | Hive Pro |
| VSA305 | high | line naming Service Monitor, svcmon or an `sps-` account | Hive Pro Sigma rule, Mandiant |
| VSA306 | high | line naming vmwSTSPrivateKey, krbPrincipalKey or vmwSRPSecret together with a non-loopback address | Hive Pro |
| VSA307 | medium | write logged as made by a DN whose bind from that address failed, when successful binds are being logged and none came from there | lightwave `by` field |

Published indicators in any text file or file name:

| Rule | Severity | What | Source |
| --- | --- | --- | --- |
| VSA401 | high | Hive Pro's published address (shown defanged) | Hive Pro section 08 |
| VSA402 | high | BONESAW output names (`extracted_tenant_signer_`, `-tenantcredential-N.key.pem` and siblings, `anon_*_data.mdb`), build names, `/tmp/123`, `/tmp/sss`, `/tmp/dbr`, SAWSNAKE `idp_key.pem` with `trusted_cert_2.pem` | Mandiant |
| VSA403 | medium | `PUT .../appliance/access/ssh` in an access log | Mandiant |

## Triage labels and exit codes

| Label | Meaning | Exit |
| --- | --- | --- |
| `compromise_likely` | at least one of VSA103, VSA104, VSA301, VSA305, VSA306, VSA401, VSA402 | 1 |
| `investigate` | high or medium findings, none of the above | 1 |
| `leads_only` | low or info findings only | 0 |
| `nothing_found` | inputs were read and nothing matched | 0 |
| `insufficient_data` | no LDIF and no vmdird lines were recognised | 2 |

Usage errors exit 3. `rotation` exits 0 for `rotated`, 1 for `not_rotated`, 2 for `insufficient_data`.

The JSON report carries a `collection_log` with size, SHA-256 and modification time for every file read, which covers part of CISA's ask to "Maintain an evidence/artifact collection log documenting each item collected, the system it came from, date/time of collection, and the collector’s name)." The system and collector are for you to add.

## Limits

- `nothing_found` is not a clean bill. A planted account can be renamed and its timestamps reflect the last change, and vmdird logs rotate. A missing log for the window is a gap, and the report says which checks did not run.
- vmdir logs no connection ID. Two clients behind one NAT address look like one client to VSA301. Successful binds are logged at auth debug level only; when that level is off, the tool cannot see a legitimate retry between the failure and the write, and says so.
- Log formats are taken from the open-source lightwave code and Hive Pro's Sigma rule, not from a Broadcom document. If your build words the lines differently, VSA3xx finds nothing; the coverage block shows how many vmdird lines were recognised.
- CVE-2026-123890 runs over DCE/RPC on TCP 2012 and is not a failed LDAP bind, so VSA301 will not see it. The directory checks (new admins, old signing certificate) apply to all three flaws.
- The STS check reads certificate dates. It does not read or verify keys, and cannot tell whether a key was copied.
- It reads copies. It never connects to vCenter, ESXi or any address in the evidence.
- It does not tell anyone whether to report an incident or what a regulator expects. That is for security, legal and compliance staff.

## Development

```sh
pip install -e '.[dev]'
make check      # ruff, ruff format, content lint, mypy --strict, pytest
```

Sources and the choices that are our own: [docs/sources.md](docs/sources.md).

MIT licence. Copyright (c) 2026 Banrox Inc.
