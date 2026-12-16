---
name: vcenter-sso-audit
description: Audit an LDIF export of the vCenter SSO directory and the vmdird log, copied off the appliance, after the vmdir authentication bypasses (CVE-2026-123903, CVE-2026-123890, CVE-2026-59309). Finds planted SSO administrators, an STS signing certificate that was not replaced after exposure, repointed identity sources and writes that follow a failed SASL bind. Gives a triage label, not a verdict.
---

# vcenter-sso-audit

Use this when a bank, fintech, processor or MSP runs vCenter and has to show that it checked for compromise after one of the vmdir bypasses, or when CISA's KEV entry asks for forensic triage. Typical asks: "we patched, are we done?", "was our vCenter touched?", "did the STS signing key actually change?", "who is in the SSO admin groups?".

Do not run it against the live appliance. It reads copies and never connects anywhere.

## Steps

1. Run `vcenter-sso-audit collect` and pass the checklist on. Stress: collect before patching or cleanup, and export named attributes only. An LDIF taken with `*` holds the STS private key.
2. Ask for the list of approved SSO admin accounts, the management networks, the expected identity source hosts, and the date the fix went in.
3. Run `vcenter-sso-audit scan <folder> --approved approved.txt --admin-net <cidr> --allow-idp-host <host> --patched-on <date> --json report.json --quiet`.
4. Read `triage_label`, `coverage` and `notes` first. `insufficient_data` means nothing usable was read: fix the inputs before saying anything else.
5. Lead with VSA103, VSA104, VSA301, VSA305 and VSA201. Quote `evidence` as given.
6. After remediation, run `vcenter-sso-audit rotation before.ldif after.ldif --patched-on <date>`. `rotated` is the only answer that shows the signing key changed: the command compares public keys, so a new certificate over the old key is `not_rotated`. Always pass `--patched-on` to `scan` as well; without it the window ends at the scan time.

## Rules for the agent

- An empty report is not a clean appliance. Logs rotate, and CVE-2026-123890 does not leave the failed-bind sequence.
- If the appliance was reachable from an untrusted network before the fix, repeat Hive Pro's advice: assume the signing key was taken, replace the STS certificate, reset SSO and ESXi credentials.
- VSA102 and VSA106 alone are review items, not signs of compromise.
- Never print or ask for the values of vmwSTSPrivateKey, krbPrincipalKey, vmwSRPSecret or passwords. The tool drops them; do not go looking for them.
- Do not tell anyone whether an incident must be reported or to whom. Point them to their security, legal and compliance staff.
