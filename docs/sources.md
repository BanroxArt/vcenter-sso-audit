# Sources

Every rule cites one sentence from the sources below, word for word, in `src/vcenterssoaudit/sources.py`. Quotes were checked against copies saved on December 16, 2026 (Pacific time).

## Incident reports and advisories

- Hive Pro, HiveForce Labs, "AI-Driven Actor Hijacks vCenter SSO via CVE-2026-123903", threat advisory TA2026374, published December 10, 2026. Web page: https://www.hivepro.com/threat-advisory/ai-driven-actor-hijacks-vcenter-sso-via-cve-2026-123903 . The PDF linked from that page carries the same text, the Suricata and Sigma rules and the IOC table. Read with curl; quotes taken from the web page text because the PDF's two-column layout interleaves sentences when extracted.
- Mandiant and Google Threat Intelligence Group, "ARMORY CASTLE Exploits vSphere", November 19, 2026: https://cloud.google.com/blog/topics/threat-intelligence/armory-castle-exploits-vsphere . Source for CVE-2026-59309 and CVE-2026-123890 behaviour, BONESAW and SAWSNAKE file names, the `sps-` account and the VAMI SSH step.
- CISA Known Exploited Vulnerabilities catalog, version 2026.12.15 (JSON feed): https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json . CVE-2026-123903 added December 15, 2026, due December 18, `forensicTriage: Yes`; CVE-2026-123890 added November 20, 2026. CVE-2026-59309 is not in version 2026.12.15.
- CISA, BOD 26-04 implementation guidance, forensic triage steps: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk .
- Broadcom, VMSA-2026-0011 Questions & Answers (November 24, 2026): https://github.com/vmware/vcf-security-and-compliance-guidelines/blob/main/security-advisories/vmsa-2026-0011/README.md . The advisory itself is VMSA-2026-0011 (Broadcom support notification 39626); it lists no workaround and the Q&A gives no compromise indicators.

## vmdir code and schema

The vmdir server in vCenter descends from VMware's open-source lightwave project, archived in 2022. We use it for log line formats and object class names only, pinned to commit a04d91710cc997d3ba746c977cabe5b75b16b20e:

- Entry change log line: https://github.com/vmware/lightwave/blob/a04d91710cc997d3ba746c977cabe5b75b16b20e/vmdir/server/middle-layer/util.c
- Bind result log lines: https://github.com/vmware/lightwave/blob/a04d91710cc997d3ba746c977cabe5b75b16b20e/vmdir/server/ldap-head/bind.c
- SASL bind error path: https://github.com/vmware/lightwave/blob/a04d91710cc997d3ba746c977cabe5b75b16b20e/vmdir/server/middle-layer/bind.c
- Schema (`vmwSTSTenantCredential`, `vmwSTSIdentityStore`, `vmwSTSRelyingParty`, `vmwSTSExternalIdp`, secret attributes): https://github.com/vmware/lightwave/blob/a04d91710cc997d3ba746c977cabe5b75b16b20e/vmdir/config/vmdirschema.ldif

Hive Pro's Sigma rule matches `Add Entry` and `(by svcmon@` in vCenter 8 vmdird logs, which is the lightwave layout. We have not seen a Broadcom document describing vmdird log lines.

## Choices that are our own

- Default `--since` of 2026-07-01. The earliest of the three bypasses, CVE-2026-59309, was disclosed on July 29, 2026, and Mandiant reports a BONESAW build timestamp of July 13, 2026 (with its own caveat that Go build metadata can be modified). A September start would miss activity against CVE-2026-59309. Set it to the date the appliance first became reachable by an untrusted network if you know it.
- Without `--patched-on`, the exposure window ends at the scan time rather than at `--since`.
- `rotation` compares the SubjectPublicKeyInfo of the signing leaves, so a reissued certificate over the same key is `not_rotated`.
- Addresses are defanged in every finding, IPv4 as `[.]` and IPv6 as `[:]`.
- The 300 second default for VSA301. Hive Pro saw the whole sequence inside 69 seconds; 300 leaves room for clock skew between log sources.
- The service-style word list for VSA106 and its low severity.
- The secret attribute list beyond Hive Pro's three names (other password and key attributes in the lightwave schema).
- Treating the client address as the session key, since vmdir logs no connection ID.
- Matching `sps-` as a prefix, because Mandiant redacted the rest of the name.
