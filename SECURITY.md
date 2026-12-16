# Security

Report a vulnerability privately through GitHub's "Report a vulnerability" button on this repository (Security tab). Please do not open a public issue for it.

In scope: the vcenterssoaudit package, its CLI and the examples.

Things worth a private report:

- A crafted LDIF, log or certificate that makes the tool hang, use unbounded memory, follow a link, write anywhere other than the requested report paths, or open a network connection.
- Any way to get a value of vmwSTSPrivateKey, krbPrincipalKey, vmwSRPSecret, a password attribute or another secret attribute into a report.
- A report that carries the published indicator address undefanged in a VSA4xx finding.
- Input that contains one of the documented high-severity patterns but yields `nothing_found` or `insufficient_data`.
