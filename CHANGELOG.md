# Changelog

## 0.1.0 (2026-12-16)

- `scan`: LDIF exports (folded lines, base64 values, URL values recorded and never fetched, change records skipped, secret attribute values dropped while parsing) and any text or gzip file, routed by content. Every file hashed into a collection log.
- Directory rules VSA101-VSA108: privileged group members against an approved list, members and accounts created in the exposure window, published account names, group changes, service-style names, dangling members.
- STS and identity rules VSA201-VSA207: signing certificate date against the window end, credential entry changed without a new certificate, identity source hosts, identity source and relying party changes, secret attributes present, credential missing.
- vmdird log rules VSA301-VSA307: SASL bind failure with error 49 followed by a write from the same address, writes from outside the admin networks, failed bind counts, published names, secret attribute names with a remote address, writes attributed to a DN that never bound.
- Indicator rules VSA401-VSA403: Hive Pro's address, Mandiant's BONESAW and SAWSNAKE names and tool paths, VAMI SSH enable.
- `rotation`: signing certificate fingerprints, trusted chains, privileged membership, accounts and identity source hosts compared between two exports.
- `rules`, `indicators` and `collect` subcommands. Text and JSON reports. Exit codes 0, 1, 2, 3.

## 0.1.0, review fixes (2026-12-16, not released)

- Without `--patched-on`, the exposure window now ends at the scan time instead of at `--since`, and the report says the patch date was not given.
- `rotation` compares the SubjectPublicKeyInfo of the signing leaves. A new certificate over the same key is `not_rotated`. New `--patched-on` option: an `after` certificate issued before the patch is `not_rotated`.
- Privileged group members are resolved through nested groups, with a guard against cycles. The evidence shows the path, for example `member of OpsTeam via Infra via Administrators`.
- VSA306 excerpts stop at the secret attribute name, so values that follow it in a SIEM export are not printed.
- VSA401 and VSA402 also match file names in the evidence folder. The SAWSNAKE pair matches when the two files sit in the same folder.
- Default `--since` moved from 2026-09-01 to 2026-07-01 to cover CVE-2026-59309.
- VSA203 checks every URL in a `vmwSTSConnectionStrings` value.
- Addresses in every finding are defanged in text and JSON, IPv6 included.
- VSA403 is low when the SSH enable request got a 4xx or 5xx response.
- README: all three bypass CVEs named, CVE-2026-59309 noted as not in KEV, the crash-only CVEs kept separate, Mandiant's "suspected" kept, forgery claims limited to what the sources say, the bank sentence made conditional, and the Hive Pro indicator citation pointed at the IOC table.

## 0.1.0, second re-check fixes (2026-12-16, not released)

- VSA306 no longer quotes the log line. It reports the time, the address and the secret attribute name, so a value placed before the name (`... <value> returned vmwSTSPrivateKey`, `<value> attrs=vmwSTSPrivateKey`) is not printed in any log format.
- VSA306 accepts lines whose only address is IPv6, bracketed or with a port.
- The signing leaf of a credential entry is picked by rule (basicConstraints, issuer links, self-issued, then CN ssoserverSign) instead of taking the first certificate. A reordered chain no longer reads as a rotation, and `rotation` says `insufficient_data` instead of `rotated` when the rule cannot pick a leaf.
- Identity source hosts in the JSON directory summary are defanged.
- `tmp/123`, `tmp/sss` and `tmp/dbr` match as relative paths, for files copied off the appliance.
- The SAWSNAKE pair matches whole file names only, so `idp_key.pem.txt` or `my_trusted_cert_2.pem` do not count.
- A member reached through several nested routes is reported once, with all routes in the evidence.
