"""The ten ITGCs in this lab workbook.

Hartwell Assembly Co. is a fictional company. The names in the finding are
fictional too. The two automated results are filled in later from a real scan
of one disposable test machine.
"""

from __future__ import annotations

PERIOD = "1 January 2026 to 30 September 2026"
COMPANY = "Hartwell Assembly Co."

SAMPLING_INTRO = (
    "I used one frequency table for the manual tests in this workbook. "
    "A control that runs more often gets a larger sample. If the population "
    "is smaller than the sample size, test every item. I made this table for the lab."
)

SAMPLING_ROWS = [
    ("Annual", "1", "One occurrence is the whole population."),
    ("Quarterly", "2", "Two quarters show the control happened more than once."),
    ("Monthly", "3", "Three months, spread through the period."),
    ("Weekly", "5", "Five weeks is enough to see a break in a weekly routine."),
    ("Daily", "15", "Fifteen days, spread through the period."),
    (
        "Many times a day, or any large event population",
        "25",
        "This is the size I use when the control runs constantly. Test every item when the population is under 25.",
    ),
    (
        "Configuration, always on",
        "1 per image, plus this lab's one host",
        "A single setting is not a transaction. Frequency-based sampling does not fit. Inspect the setting.",
    ),
    (
        "Design",
        "1",
        "Design is inspected once in the period. The population is the procedure and the workflow, not the individual transactions.",
    ),
]

# result and workpaper for the two automated controls are replaced from the scan.
CONTROLS = [
    {
        "id": "ITGC-ACC-01",
        "name": "User access provisioning",
        "domain": "Access",
        "cis": "CIS Controls v8, 6.1 Establish an Access Granting Process",
        "objective": (
            f"A new or changed account at {COMPANY} is requested, approved by someone other than "
            "the requester, and granted to match the request."
        ),
        "risk": "Someone gets access with no approval, or gets more access than the request allowed.",
        "test_type": "Design",
        "procedure": (
            "Read the access procedure and the ticket workflow. Confirm the procedure names a "
            "requester, an approver, and the person who grants the access. Confirm the workflow "
            "cannot be closed as granted until an approval is stored on the ticket. A walkthrough "
            "of one recent request would support the design test. This lab did not walk a real ticket."
        ),
        "evidence": "The access procedure, a screenshot or export of the required approval field, and the walkthrough notes if one is done.",
        "population": f"The access procedure and the ticket workflow for {COMPANY}, during {PERIOD}.",
        "sample": (
            "Design test, sample size 1. Design is inspected once in the period. "
            "The population is the procedure, not the individual requests. "
            "Operating effectiveness of the same control would use a frequency-based sample of requests. "
            "That operating test is not in this sheet."
        ),
        "rule": (
            "Pass if the procedure names a requester, an approver, and a grantor, the approver role "
            "is different from the grantor role, and the workflow stores an approval before the ticket "
            "can close as granted. Fail if any of those three roles is missing, the same role can both "
            "request and approve, or the workflow allows access to be marked granted with the approval field empty."
        ),
        "automated": "N",
        "result": "Not tested in this lab",
        "workpaper": "Not prepared. This manual test was not run.",
    },
    {
        "id": "ITGC-ACC-02",
        "name": "Local password configuration",
        "domain": "Access",
        "cis": "CIS Controls v8, 4.1 Establish and Maintain a Secure Configuration Process",
        "objective": (
            "Local passwords expire on a schedule, cannot be changed and immediately reused, "
            "warn the user before expiry, and are checked by a password-strength PAM module."
        ),
        "risk": "A password stays valid with no expiry, or a weak password is accepted.",
        "test_type": "Operating effectiveness",
        "procedure": (
            "On the host under test, run scripts/run_automated_tests.py. The script runs Lynis, "
            "keeps /etc/login.defs and /etc/pam.d/common-password, and applies the rule in "
            "scripts/test_password_policy.py. Read the four checks in password-policy-result.json. "
            "Do not score the Lynis field password_max_days by itself. Lynis stores -1 when "
            "PASS_MAX_DAYS is missing or 99999, so that field is a flag and not a day count."
        ),
        "evidence": "Redacted Lynis report and log, login.defs excerpt, common-password, and password-policy-result.json.",
        "population": (
            f"Linux hosts at {COMPANY} that authenticate with local accounts. "
            "This lab did not have that fleet. The scan that was actually run used one disposable "
            "test machine, which is the whole population for the lab."
        ),
        "sample": (
            "Configuration inspection, sample size 1 host. Frequency-based sampling is for transactions, "
            "and a password setting is one configuration item. In a real fleet I would test each standard "
            "image and a few deployed hosts, because an image can be right while a single host has drifted. "
            "This lab has one host, so the sample is the whole lab population."
        ),
        "rule": (
            "Pass only if all four are true. PASS_MAX_DAYS is an integer from 1 to 90. "
            "PASS_MIN_DAYS is an integer of 1 or more. PASS_WARN_AGE is an integer of 7 or more. "
            "An uncommented line in the password PAM stack names pam_pwquality.so, pam_cracklib.so, "
            "or pam_passwdqc.so. Fail if any one of those is false. Unable to conclude if the Lynis "
            "report, login.defs, or the PAM file is missing. pam_unix.so obscure does not pass the "
            "strength check. AUTH-9230 (SHA_CRYPT rounds) is recorded and is not part of this rule, "
            "because those rounds apply to SHA-crypt and this host's PAM stack uses yescrypt."
        ),
        "automated": "Y",
        "result": "Pending scan",
        "workpaper": "evidence/<scan-date>-disposable-test-host/password-policy-result.json",
    },
    {
        "id": "ITGC-ACC-03",
        "name": "Privileged access review",
        "domain": "Access",
        "cis": "CIS Controls v8, 5.4 Restrict Administrator Privileges to Dedicated Administrator Accounts",
        "objective": "Accounts with admin or sudo rights are reviewed each quarter, and access the review rejects is removed.",
        "risk": "Admin rights stay in place after someone changes role or leaves the team.",
        "test_type": "Operating effectiveness",
        "procedure": (
            "List the quarterly reviews in the period. For each review in the sample, read the reviewer, "
            "the date, and the privileged-account list that was attached. Compare every account marked "
            "for removal with the next system listing."
        ),
        "evidence": "The review record, the privileged-account list that was reviewed, and the system listing from the following quarter.",
        "population": f"Quarterly privileged-access reviews at {COMPANY} during {PERIOD}. A full quarter set in that window is 3 reviews.",
        "sample": (
            "Frequency-based sample. The control runs quarterly, so the sample size is 2. "
            "Two reviews show it happened in more than one quarter. If a quarter has no review, "
            "that missing quarter fails. I would not replace it with an extra review from another quarter."
        ),
        "rule": (
            "Pass if each sampled review names the reviewer and the date, the reviewer is not the "
            "day-to-day administrator of that same list, and every account marked for removal is gone "
            "from the next listing. Fail if a sampled quarter has no review, the review has no date, "
            "the reviewer administers the list, or a removal is still present on the next listing."
        ),
        "automated": "N",
        "result": "Not tested in this lab",
        "workpaper": "Not prepared. This manual test was not run.",
    },
    {
        "id": "ITGC-ACC-04",
        "name": "Access removal on termination",
        "domain": "Access",
        "cis": "CIS Controls v8, 6.2 Establish an Access Revoking Process",
        "objective": "Access is removed within one business day of the HR termination date.",
        "risk": "A person who has left can still sign in.",
        "test_type": "Operating effectiveness",
        "procedure": (
            "Take the HR termination list for the period. For each person in the sample, compare the "
            "HR termination date with the date the central account was disabled and the date the account "
            "was removed from local admin or sudo."
        ),
        "evidence": "The HR termination list with dates, the directory disable event, and the admin or sudo removal event.",
        "population": f"Worker terminations at {COMPANY} during {PERIOD}.",
        "sample": (
            "Frequency-based sample, with a full-population rule because a missed termination is the finding. "
            "Test every termination when the population is 25 or smaller. When it is larger, sample 25. "
            "The larger size is the one I use for a control that can run many times in a period."
        ),
        "rule": (
            "Pass if each sampled account is disabled in the directory and removed from admin or sudo "
            "within one business day of the HR date, and both dates are on the evidence. Fail if either "
            "date is missing, the disable date is more than one business day after the HR date, or the account is still enabled."
        ),
        "automated": "N",
        "result": "Not tested in this lab",
        "workpaper": "Not prepared. This manual test was not run.",
    },
    {
        "id": "ITGC-CHG-01",
        "name": "Change approval before deployment",
        "domain": "Change management",
        "cis": "CIS Controls v8, 4.1 Establish and Maintain a Secure Configuration Process",
        "objective": "A production change is approved before it is deployed, by someone other than the person who built it.",
        "risk": "An unreviewed change reaches production and breaks a process or opens a hole.",
        "test_type": "Operating effectiveness",
        "procedure": (
            "Take the list of production changes in the period. For each change in the sample, read the "
            "approval time, the deploy time, the approver, and the person who built the change."
        ),
        "evidence": "The change ticket, the approval event with a timestamp, and the deploy record with a timestamp.",
        "population": f"Production changes at {COMPANY} during {PERIOD}.",
        "sample": (
            "Frequency-based sample. Changes happen many times a week, so the sample size is 25. "
            "Test every change when the population is smaller than 25."
        ),
        "rule": (
            "Pass if every sampled change has an approval time earlier than the deploy time, both times "
            "are present, and the approver is not the person who built the change. Fail if any item is "
            "missing a prior approval, a timestamp is missing, the approval is after the deploy, or the approver built the change."
        ),
        "automated": "N",
        "result": "Not tested in this lab",
        "workpaper": "Not prepared. This manual test was not run.",
    },
    {
        "id": "ITGC-CHG-02",
        "name": "Separation of duties in the change path",
        "domain": "Change management",
        "cis": "CIS Controls v8, 4.1 Establish and Maintain a Secure Configuration Process",
        "objective": "The same account cannot build a change and move it to production with no second person.",
        "risk": "One person can put an unreviewed change into production.",
        "test_type": "Design",
        "procedure": (
            "Read the change procedure and the role settings in the deploy tool. Confirm both of them "
            "require a second person to approve or to deploy. ITGC-CHG-01 is the operating test of the same idea."
        ),
        "evidence": "The change procedure and an export of the deploy-tool roles.",
        "population": f"The change procedure and the production deploy workflow at {COMPANY}, during {PERIOD}.",
        "sample": (
            "Design test, sample size 1. Design is inspected once in the period. "
            "I would read the workflow once and confirm a second person is required."
        ),
        "rule": (
            "Pass if the procedure and the tool settings both require a second person to approve or to deploy. "
            "Fail if either one allows a single account to build and deploy the same change with no second approval."
        ),
        "automated": "N",
        "result": "Not tested in this lab",
        "workpaper": "Not prepared. This manual test was not run.",
    },
    {
        "id": "ITGC-BCK-01",
        "name": "Backup job completion",
        "domain": "Backup",
        "cis": "CIS Controls v8, 11.2 Perform Automated Backups",
        "objective": "The scheduled backup finishes, and a failed job gets a ticket the same day.",
        "risk": "A restore is impossible because the backup has been failing with nobody watching.",
        "test_type": "Operating effectiveness",
        "procedure": (
            "Take the backup calendar for the period. For each day in the sample, read the job status, "
            "the completion time, and the size or file count. If the job failed, look for a ticket opened the same day."
        ),
        "evidence": "The backup job log for the sampled day, and the failure ticket when the job did not succeed.",
        "population": f"Daily backup jobs for in-scope systems at {COMPANY} during {PERIOD}.",
        "sample": (
            "Frequency-based sample. The job runs daily, so the sample size is 15 days, spread through the period. "
            "Fifteen days is enough to see a bad week without reading every day."
        ),
        "rule": (
            "Pass if each sampled day has a job record with a success status, a completion time, and a size "
            "or file count. A failed job still passes this test when the same record shows a ticket opened "
            "that day. Fail if a sampled day has no job record, a success record has no size or file count, "
            "or a failure has no same-day ticket."
        ),
        "automated": "N",
        "result": "Not tested in this lab",
        "workpaper": "Not prepared. This manual test was not run.",
    },
    {
        "id": "ITGC-BCK-02",
        "name": "Annual restore test",
        "domain": "Backup",
        "cis": "CIS Controls v8, 11.1 Establish and Maintain a Data Recovery Process",
        "objective": "A restore from backup is tested once in the period, and the restored data matches the source.",
        "risk": "The backup job looks healthy and the data still cannot be restored.",
        "test_type": "Operating effectiveness",
        "procedure": (
            "Find the restore test for the period. Read which backup was used, the date, who ran it, "
            "and the file-count or checksum comparison to the source. Confirm a second person acknowledged the result."
        ),
        "evidence": "The restore-test record, the comparison output, and the second person's acknowledgement.",
        "population": f"The annual restore test at {COMPANY} for {PERIOD}.",
        "sample": (
            "Frequency-based sample. The control runs once a year, so the sample size is 1. "
            "That one test is the population."
        ),
        "rule": (
            "Pass if the period contains one restore test that names the backup, the date, and the person "
            "who ran it, the file-count or checksum comparison matches the source, and a second person "
            "acknowledged the result. Fail if there is no restore test, the comparison is missing, the "
            "comparison does not match, or nobody else acknowledged it."
        ),
        "automated": "N",
        "result": "Not tested in this lab",
        "workpaper": "Not prepared. This manual test was not run.",
    },
    {
        "id": "ITGC-PAT-01",
        "name": "Security update compliance",
        "domain": "Patching",
        "cis": "CIS Controls v8, 7.3 Perform Automated Operating System Patch Management, and 7.1 Establish and Maintain a Vulnerability Management Process",
        "objective": "Security updates from the vendor security repository are applied. A host with one still waiting fails.",
        "risk": "A known fix is published and the host is still running the older package.",
        "test_type": "Operating effectiveness",
        "procedure": (
            "On the host under test, run scripts/run_automated_tests.py. Read patch-compliance-result.json. "
            "The script scores Lynis test PKGS-7392. That test lists a package when apt-get's dry run shows "
            "an upgrade from a repository whose name contains -security, or when apt-check reports a security "
            "update count above zero. The Lynis word 'vulnerable' means that pending update. It does not assign "
            "a CVE or a CVSS score. If apt-check is missing and the log says the test was not fully executed, "
            "the result is unable to conclude."
        ),
        "evidence": "Redacted Lynis report and log, and patch-compliance-result.json with the package list.",
        "population": (
            f"Linux hosts at {COMPANY}. This lab population is the one disposable test machine that was scanned."
        ),
        "sample": (
            "Full population. The check is per host and it is cheap to run, so sampling would hide the host "
            "that is behind. Frequency-based sampling fits a manual ticket review better than this check. "
            "This lab population is 1 host, and that host was tested."
        ),
        "rule": (
            "Pass only if PKGS-7392 is in tests_executed, vulnerable_packages_found is 0, the report has no "
            "PKGS-7392 warning, the vulnerable_package list is empty, and the log contains the clean result "
            "line. Fail if the warning is present, the flag is 1, or the list has any package. "
            "Unable to conclude if PKGS-7392 did not run, or if it ran and the log says the test was not fully executed "
            "with no warning and no package list."
        ),
        "automated": "Y",
        "result": "Pending scan",
        "workpaper": "evidence/<scan-date>-disposable-test-host/patch-compliance-result.json",
    },
    {
        "id": "ITGC-LOG-01",
        "name": "Security event logging",
        "domain": "Logging",
        "cis": "CIS Controls v8, 8.2 Collect Audit Logs",
        "objective": "Authentication and admin events are written to a log, audit rules are loaded, and the log directory is not world-writable.",
        "risk": "An action happens and there is no record of it afterward.",
        "test_type": "Operating effectiveness",
        "procedure": (
            "On a host whose PID 1 is systemd, confirm a syslog daemon or systemd-journald is running, "
            "auditd is running, at least one audit rule is loaded, an authentication event appears in the "
            "last 24 hours of the log, and the log directory is not world-writable. I did not automate this "
            "one. On the disposable machine, PID 1 was not systemd, Lynis reported systemd=0, and journald "
            "and auditd were not running. A fail there would have described the sandbox. The rule below "
            "sends that case to unable to conclude."
        ),
        "evidence": "Process listing, auditctl -l output, a log excerpt from the last 24 hours, and the mode of the log directory.",
        "population": f"In-scope servers at {COMPANY}. This lab did not score a host for this control.",
        "sample": (
            "Configuration inspection, sample size 1 per standard image in a real test. "
            "Frequency-based sampling does not fit a logging configuration. "
            "This lab sample was not drawn."
        ),
        "rule": (
            "Pass if all five are true: a syslog daemon or systemd-journald is running, auditd is running, "
            "at least one audit rule is loaded, the last 24 hours of logs contain an authentication event, "
            "and the log directory is not world-writable. Fail if any item is false on a host whose PID 1 "
            "is systemd. If PID 1 is not systemd, the result is unable to conclude. journald and auditd "
            "depend on that init system, and a fail would describe the sandbox rather than the control."
        ),
        "automated": "N",
        "result": "Not tested in this lab",
        "workpaper": "Not prepared. This manual test was not run. See the folder README for why it stayed manual.",
    },
]

CONTROL_COLUMNS = [
    ("id", "Control ID"),
    ("name", "Control name"),
    ("domain", "Domain"),
    ("cis", "CIS Controls v8"),
    ("objective", "Control objective"),
    ("risk", "Risk"),
    ("test_type", "Test type"),
    ("procedure", "Test procedure"),
    ("evidence", "Evidence requested"),
    ("population", "Population"),
    ("sample", "Sample method and sample size"),
    ("rule", "Pass/fail rule"),
    ("automated", "Automated"),
    ("result", "Result"),
    ("workpaper", "Workpaper reference"),
]
