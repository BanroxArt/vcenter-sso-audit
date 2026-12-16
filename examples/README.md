# Example

Everything here is synthetic. `build_case.py` writes the case from the helpers in `tests/synth.py`.

The story: an internet-facing vCenter whose SSO domain is `vsphere.local` was patched on December 1, 2026. On November 29 an address from the documentation range (203.0.113.50) failed a SASL bind as the administrator, then within two seconds added "Service Monitor" and put it in Administrators. Ninety seconds later the new account modified itself from localhost. A VAMI access log shows a rejected attempt to switch SSH on. The STS signing certificate dates from January 2025. A second export taken on December 4, after cleanup, has the account gone and a new signing certificate over a new key.

```sh
python examples/build_case.py
cd examples
vcenter-sso-audit scan case/sso-2026-12-02.ldif case/logs \
  --approved approved-admins.txt --admin-net 198.51.100.0/24 \
  --patched-on 2026-12-01 --allow-idp-host dc1.corp.example.test \
  --json report.json > report.txt              # exit 1, compromise_likely
vcenter-sso-audit rotation case/sso-2026-12-02.ldif case/after/sso-2026-12-04.ldif --patched-on 2026-12-01 \
  --json rotation.json > rotation.txt          # exit 0, rotated
```

- [report.txt](report.txt) and [report.json](report.json): the scan
- [rotation.txt](rotation.txt) and [rotation.json](rotation.json): the comparison
- [approved-admins.txt](approved-admins.txt): the approved list used above
