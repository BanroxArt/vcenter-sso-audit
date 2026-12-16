# Changelog

## 0.1.0 (2026-12-16)

- `scan`: LDIF exports (folded lines, base64 values, URL values recorded and never fetched, change records skipped, secret attribute values dropped while parsing) and any text or gzip file, routed by content. Every file hashed into a collection log.
- Directory rules VSA101-VSA108: privileged group members against an approved list, members and accounts created in the exposure window, published account names, group changes, service-style names, dangling members.
- STS and identity rules VSA201-VSA207: signing certificate date against the window end, credential entry changed without a new certificate, identity source hosts, identity source and relying party changes, secret attributes present, credential missing.
- vmdird log rules VSA301-VSA307: SASL bind failure with error 49 followed by a write from the same address, writes from outside the admin networks, failed bind counts, published names, secret attribute names with a remote address, writes attributed to a DN that never bound.
- Indicator rules VSA401-VSA403: Hive Pro's address, Mandiant's BONESAW and SAWSNAKE names and tool paths, VAMI SSH enable.
- `rotation`: signing certificate fingerprints, trusted chains, privileged membership, accounts and identity source hosts compared between two exports.
- `rules`, `indicators` and `collect` subcommands. Text and JSON reports. Exit codes 0, 1, 2, 3.
