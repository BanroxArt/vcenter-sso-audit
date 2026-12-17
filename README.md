# vcenter-sso-audit

Offline audit of a vCenter Single Sign-On directory export (LDIF) and the vmdird log, for the questions a responder has to answer after the vmdir authentication bypasses: who was added to the SSO admin groups and when, whether the STS signing certificate was replaced after the exposure window, whether an identity source was repointed, and whether any address wrote to the directory right after its SASL bind failed. A second command compares exports taken before and after remediation and says whether the STS signing key actually changed. It compares the public key in each signing certificate, so a new certificate issued over the old key does not count as rotated.

Built and maintained by Art Akopian, CEO of Banrox.

Engineering checklist, not legal advice. Tested on synthetic data only.

## Why

Three authentication bypass flaws in vmdir, disclosed between July and November 2026, let an unauthenticated attacker act as the vCenter SSO administrator:

- CVE-2026-59309 (disclosed July 29, 2026; not in CISA's Known Exploited Vulnerabilities catalog as of version 2026.12.15). Mandiant: "CVE-2026-59309 is a flaw in the vCenter Server vmdir daemon that allows a remote, unauthenticated attacker with network access to TCP ports 389 or 636 to send crafted LDAP packets with malformed authorization tokens, bypassing authentication to forge administrative sessions and create rogue Single Sign-On (SSO) accounts in the vSphere directory."
- CVE-2026-123890 (VMSA-2026-0009, November 19; CISA KEV November 20). Mandiant and Google Threat Intelligence Group attribute the activity to the "suspected PRC-nexus espionage actor ARMORY CASTLE (formerly tracked as UNC5221)". They report that ARMORY CASTLE "exploited this vulnerability in early September 2026 using BONESAW, according to forensic evidence", and that BONESAW can "extract the VMware Security Token Service (STS) SAML private RSA signing key, create a backdoor machine account via vmdir, forge administrative SAML 2.0 assertion tokens". The group later "created a local administrator account named sps-<REDACTED>@vsphere.local." Mandiant describes SAWSNAKE, the SAML utility in the intrusion, as "ultimately enabling ARMORY CASTLE to conduct Golden SAML attacks against vCenter". That shows the signing key was taken and a tool able to forge tokens was deployed; the report does not say that a forged token was used to log in.
- CVE-2026-123903 (VMSA-2026-0011, November 24; CISA KEV December 15, federal due date December 18, forensic triage required). CISA's entry: "An unauthenticated remote attacker with network access to the affected service can bypass authentication and perform unauthorized privileged directory operations, potentially allowing administrator account creation and access to sensitive vCenter SSO information."

The same Broadcom advisory lists three denial-of-service issues in the VMware Directory Service, CVE-2026-123905, CVE-2026-123906 and CVE-2026-123907. Those crash vmdir; they are not authentication bypasses, and this tool does not look for them.

Hive Pro's advisory TA2026374 (December 10) describes the first in-the-wild use of CVE-2026-123903, against an internet-facing vCenter 8.0 appliance, five days after the fix shipped:

> "The exploit claims the SSO administrator identity in a SASL SRP bind and then sends a deliberately invalid proof made of 20 zero bytes."

> "The server rejects the bind with an "invalidCredentials" error but never clears the claimed identity from the connection, so every later LDAP request on that same TCP session runs with full administrator rights, no password or key needed."

The actor then created a user called "Service Monitor" (svcmon), put it in the built-in Administrators group, dumped the directory within 69 seconds and took the STS signing key. Hive Pro: "With it, an attacker can forge SAML tokens for any vCenter user, bypassing passwords and MFA until the signing certificate is rotated." Hive Pro adds: "A Golden SAML plan was drafted, but no forgery was seen."

Patching closes the hole. It does not remove a planted administrator, and it does not replace a stolen signing key. Hive Pro's recommendations are the checklist this tool automates: "Review every member of the Administrators, SystemConfiguration.Administrators, LicenseService.Administrators and BashShellAdministrators groups.", "If vCenter was exposed before patching, assume the SAML token-signing key was stolen.", confirm "the identity source settings have not been repointed to attacker infrastructure", and "Alert on failed SASL SRP binds (error 49) for privileged identities that are followed by directory writes, group changes or large subtree searches".

Where a bank or processor runs core banking, card or payment systems as VMware virtual machines, vCenter controls the hosts those machines run on, and administrator access to vCenter reaches their disks. Version scanners such as [foxcornlab/vmware-vcenter-scanner](https://github.com/foxcornlab/vmware-vcenter-scanner) answer "are we patched" and grep for the published CVE-2026-123890 malware names; this tool works on the directory itself and on the vmdird log, which is where the CVE-2026-123903 sequence shows up. It never connects to vCenter.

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

`evidence/` is any folder holding the files above, in any layout; LDIF files are recognised by content, everything else is read as text (gzip is fine). `--approved` lists accounts allowed in the admin groups (name, UPN or DN per line). `--admin-net` names the networks that may manage vCenter; writes from elsewhere become VSA302. `--since` opens the exposure window. The default is 2026-07-01, which covers CVE-2026-59309 (disclosed July 29, 2026) as well as the "early September 2026" exploitation Mandiant reports for CVE-2026-123890. `--patched-on` closes the window, and the STS signing certificate must have been issued after that date. Without `--patched-on` the window ends at the scan time, and the report says so. `--extra-group` adds groups such as `CAAdmins` or `DCAdmins` to the four Hive Pro names.

```sh
vcenter-sso-audit rotation sso-before.ldif sso-after.ldif --patched-on 2026-12-01
vcenter-sso-audit rules         # every rule with the sentence it rests on
vcenter-sso-audit indicators    # published names and addresses, defanged
vcenter-sso-audit collect       # what to copy off the appliance
```

See [examples/](examples/README.md) for a synthetic case and its reports.

## Rules

Directory accounts and privileged groups (LDIF):

| Rule | Severity | What | Source |
| --- | --- | --- | --- |
| VSA101 | medium | member of a privileged group, direct or through nested groups, not on `--approved` | Hive Pro: review every member |
| VSA102 | low | member of a privileged group, listed because no `--approved` file was given | Hive Pro |
| VSA103 | high | privileged member, direct or through nested groups, whose `createTimeStamp` is on or after `--since` | Hive Pro: svcmon added to Administrators |
| VSA104 | high | account named Service Monitor or svcmon, or starting `sps-` | Hive Pro, Mandiant |
| VSA105 | medium | privileged group entry modified on or after `--since` | Hive Pro |
| VSA106 | low | service-style name (svc, service, monitor, backup, sync, agent...) in a privileged group | Hive Pro: "service-style accounts" |
| VSA107 | medium | user, solution user or computer created on or after `--since` (not in a privileged group) | Mandiant: backdoor machine account |
| VSA108 | medium | privileged `member` DN with no entry in the export | our own |

STS signing credential, identity sources and relying parties (LDIF):

| Rule | Severity | What | Source |
| --- | --- | --- | --- |
| VSA201 | medium | `vmwSTSTenantCredential` leaf certificate `notBefore` earlier than the end of the window (`--patched-on`, or the scan time if not given) | Hive Pro: assume the key was stolen |
| VSA202 | high | credential entry modified in the window but the certificate is still the old one | Hive Pro: forgery works until rotation |
| VSA203 | high | identity source `vmwSTSConnectionStrings` host not on `--allow-idp-host`; every URL in a value is checked | Hive Pro: repointed identity source |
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
| VSA306 | high | line naming vmwSTSPrivateKey, krbPrincipalKey or vmwSRPSecret together with a non-loopback IPv4 or IPv6 address; the finding gives the time, the address and the attribute name only, never the line text, because a value can sit before the name as easily as after it | Hive Pro |
| VSA307 | medium | write logged as made by a DN whose bind from that address failed, when successful binds are being logged and none came from there | lightwave `by` field |

Published indicators in any text file, and in the names of files in the evidence folder:

| Rule | Severity | What | Source |
| --- | --- | --- | --- |
| VSA401 | high | Hive Pro's published address (shown defanged) | Hive Pro, "Indicators of Compromise (IOCs)" table |
| VSA402 | high | BONESAW output names (`extracted_tenant_signer_`, `-tenantcredential-N.key.pem` and siblings, `anon_*_data.mdb`), build names, `/tmp/123`, `/tmp/sss`, `/tmp/dbr` (also as relative `tmp/...` paths in copied evidence), SAWSNAKE `idp_key.pem` with `trusted_cert_2.pem` as whole file names | Mandiant |
| VSA403 | medium | `PUT .../appliance/access/ssh` in an access log; low when the response status is 4xx or 5xx, because the request did not enable SSH | Mandiant |

## Triage labels and exit codes

| Label | Meaning | Exit |
| --- | --- | --- |
| `compromise_likely` | at least one of VSA103, VSA104, VSA301, VSA305, VSA306, VSA401, VSA402 | 1 |
| `investigate` | high or medium findings, none of the above | 1 |
| `leads_only` | low or info findings only | 0 |
| `nothing_found` | inputs were read and nothing matched | 0 |
| `insufficient_data` | no LDIF and no vmdird lines were recognised | 2 |

Usage errors exit 3. `rotation` exits 0 for `rotated`, 1 for `not_rotated`, 2 for `insufficient_data`.

## The rotation command

`rotation before.ldif after.ldif` reads the `vmwSTSTenantCredential` entries in both exports and compares the SubjectPublicKeyInfo of each signing leaf, that is, the public half of the signing key. `rotated` means no public key from the `before` export is still in the `after` export. If the certificate changed but the key did not, the verdict is `not_rotated` and a note says so. With `--patched-on`, every signing certificate in the `after` export must also have been issued on or after that date; a replacement issued before the patch was itself exposed. Without `--patched-on` the dates are printed but not judged. ldapsearch returns the `userCertificate` values of an entry in no fixed order, so the signing leaf is picked by rule, not by position: a certificate is ruled out when basicConstraints marks it as a CA, when it issued another certificate in the same entry, or when it is self-issued next to others; a tie goes to subject CN `ssoserverSign`. If the rule cannot single out one certificate, the verdict is never `rotated`: it drops to `insufficient_data` with a note naming the entry. The command cannot see the private key, so it shows that the key pair behind the certificate changed, not that nobody kept a copy of the old private key.

Addresses in findings are defanged in both the text and JSON reports (`203[.]0[.]113[.]50`, `2001[:]db8[:][:]1`).

The JSON report carries a `collection_log` with size, SHA-256 and modification time for every file read, which covers part of CISA's ask to "Maintain an evidence/artifact collection log documenting each item collected, the system it came from, date/time of collection, and the collector’s name)." The system and collector are for you to add.

## Limits

- `nothing_found` is not a clean bill. A planted account can be renamed and its timestamps reflect the last change, and vmdird logs rotate. A missing log for the window is a gap, and the report says which checks did not run.
- vmdir logs no connection ID. Two clients behind one NAT address look like one client to VSA301. Successful binds are logged at auth debug level only; when that level is off, the tool cannot see a legitimate retry between the failure and the write, and says so.
- Log formats are taken from the open-source lightwave code and Hive Pro's Sigma rule, not from a Broadcom document. If your build words the lines differently, VSA3xx finds nothing; the coverage block shows how many vmdird lines were recognised.
- CVE-2026-123890 runs over DCE/RPC on TCP 2012 and is not a failed LDAP bind, so VSA301 will not see it. The directory checks (new admins, old signing certificate) apply to all three flaws.
- VSA201 reads certificate dates. It cannot tell whether a key was copied. The `rotation` command compares public keys between two exports; it cannot tell whether the old private key was kept somewhere else.
- Nested groups are expanded through the `member` attribute, with a guard against group cycles. A member reached by more than one route is reported once, with every route. Membership granted some other way, for example through an external identity source group, is not visible in the export.
- Without `--patched-on`, VSA201 treats every signing certificate issued before the scan as suspect, including one replaced after patching if the appliance was patched before the scan. Pass `--patched-on` when you know the date.
- It reads copies. It never connects to vCenter, ESXi or any address in the evidence.
- It does not tell anyone whether to report an incident or what a regulator expects. That is for security, legal and compliance staff.

## Development

```sh
pip install -e '.[dev]'
make check      # ruff, ruff format, content lint, mypy --strict, pytest
```

Sources and the choices that are our own: [docs/sources.md](docs/sources.md).

MIT licence. Copyright (c) 2026 Banrox Inc.
