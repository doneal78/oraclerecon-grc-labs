# Sample evidence

Date: 2026-12-02
Source: disposable test machine used for this lab. It is not a company system, and it is not kept.
Tool: Lynis 3.0.9

What was redacted before these files were saved: the hostname, the Lynis host id, MAC addresses, non-loopback IP addresses, the nameserver, the default gateway, listening ports, password-hash prefixes, and a few local tool paths. Loopback addresses were left in place.

Files:

- `lynis-report.dat` and `lynis.log` are the scan output after that redaction.
- `login.defs.excerpt` is the active settings from `/etc/login.defs` at scan time.
- `common-password` is `/etc/pam.d/common-password` at scan time. `/etc/shadow` was not copied.
- `password-policy-result.json` and `password-policy-result.csv` are ITGC-ACC-02.
- `patch-compliance-result.json` and `patch-compliance-result.csv` are ITGC-PAT-01.

The pass/fail files are produced by the scripts in `../../scripts`. A failed control is a test result. It does not mean the scan command crashed.
