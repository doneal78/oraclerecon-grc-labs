# Findings log

This log is the worked example for the lab scan on the disposable test machine. Hartwell Assembly Co., Samir Haddad, and Dana Okonkwo are fictional. The scan results are real for that one machine.

## F-2026-01 ITGC-ACC-02 Local password configuration

Status: Risk accepted for the disposable lab host only

### Condition

On 2 December 2026, Lynis 3.0.9 on the disposable test host scored ITGC-ACC-02 as Fail. /etc/login.defs has PASS_MAX_DAYS 99999, PASS_MIN_DAYS 0, and PASS_WARN_AGE 7. The password strength check actual was: no strength module on the stack.

### Criteria

Pass needs all four. PASS_MAX_DAYS is an integer from 1 to 90. PASS_MIN_DAYS is an integer of 1 or more. PASS_WARN_AGE is an integer of 7 or more. An uncommented line in the password PAM stack names pam_pwquality.so, pam_cracklib.so, or pam_passwdqc.so. On this scan, maximum age was 99999, minimum age was 0, warning age was 7, and the strength-module check was fail.

### Cause

PASS_MAX_DAYS on this host is 99999. That is the Ubuntu default, and it means a password does not expire. Lynis stores password_max_days as -1 for 99999. The -1 is a flag, not a day count. PASS_MIN_DAYS of 0 is stored the same way. I scored the PAM stack. A pwquality.conf file with every setting commented out does not load a module, so I treated the stack as the evidence. login.defs says ENCRYPT_METHOD SHA512, and the PAM stack uses yescrypt. Lynis test AUTH-9230 looks for SHA_CRYPT rounds in login.defs. Those rounds apply to SHA-crypt. I left AUTH-9230 out of the fail rule because it does not describe the hash this stack actually uses. Lynis authentication suggestions in this report: AUTH-9230, AUTH-9262, AUTH-9284, AUTH-9286, AUTH-9328.

### Effect

On a server that people log into, a password could remain valid with no expiry, and a new password would not have to meet a length and character-class rule. On this host the chance of that happening is low. SSH is not installed, the same Lynis run recorded ssh_daemon_running=0, and nothing was listening on port 22. The host is disposable and holds no production data. The control still fails, because the rule is about the settings and the settings miss it.

### Recommendation

If this image is kept, set PASS_MAX_DAYS to 90 and PASS_MIN_DAYS to 1, keep PASS_WARN_AGE at 7 or higher, install libpam-pwquality, and add pam_pwquality.so to the password stack with a minimum length of 14. Re-run scripts/run_automated_tests.py and keep the new JSON with the workpaper. A copy of pwquality.conf with only comments in it would not clear the finding.

### Owner

Samir Haddad, Linux platform owner, Hartwell Assembly Co. (fictional name and company)

### Due date

31 January 2027, if this image is reused. The lab host itself is not kept.

## Exception E-2026-01

Finding: F-2026-01, control ITGC-ACC-02.

### Scope

The single disposable test host scanned on 2 December 2026. This acceptance does not cover any other machine. Hartwell Assembly Co. is a fictional company used so the workbook has a name on it, and this exception does not cover a Hartwell system.

### Compensating controls

The same Lynis run found no SSH daemon (ssh_daemon_running=0) and no listener on TCP port 22. The host is a disposable lab machine with no production data. The acceptance names this one scan and this one host.

### Residual risk and why it is accepted here

Someone with local access could set a weak password that does not expire. I accept that on this host until the expiry date because the machine is thrown away and people do not log into it over SSH. The patch finding stays open. Those packages already have a fix in the security pocket, so that item stays a remediation ticket.

### Approval

Dana Okonkwo, IT risk manager (fictional approver for this write-up), on 2 December 2026.

### Expiry

16 December 2026. After this date the acceptance is dead. A host that still exists fails ITGC-ACC-02 with no acceptance on file.

## F-2026-02 ITGC-PAT-01 Security update compliance

Status: Open. No risk acceptance.

### Condition

On 2 December 2026, Lynis 3.0.9 on the disposable test host scored ITGC-PAT-01 as Fail. PKGS-7392 reported 56 package(s). apt-check status on this run: not installed. Examples from the list: libc6, git, openjdk-21-jre-headless, python3.12, ca-certificates. The full list is in the Lynis report and in patch-compliance-result.json.

### Criteria

Pass needs PKGS-7392 in tests_executed, vulnerable_packages_found of 0, no PKGS-7392 warning, an empty package list, and the clean result line in the log. A warning, a flag of 1, or any listed package is a fail.

### Cause

The image has pending upgrades from the Ubuntu security pocket. Lynis test PKGS-7392 lists a package when apt-get's dry run shows an upgrade from a repository line containing -security, or when apt-check reports a security update count above zero. On this host apt-check was not installed, so the list came from apt-get. The word vulnerable in the Lynis warning means that pending update. Lynis did not assign a CVE or a CVSS score.

### Effect

A published security update is waiting for 56 package(s), including libc6, git, openjdk-21-jre-headless, python3.12, ca-certificates. Until those updates are applied, the host is running the older builds. On a disposable machine the window is short. The gap is still an open finding, because a fix is already available.

### Recommendation

Apply the pending security-pocket updates, then re-run scripts/run_automated_tests.py and expect zero packages. If the disposable host is destroyed before the due date, close the item by recording that the asset no longer exists. If the host is kept, the updates are due on the date below.

### Owner

Samir Haddad, Linux platform owner, Hartwell Assembly Co. (fictional name and company)

### Due date

16 December 2026
