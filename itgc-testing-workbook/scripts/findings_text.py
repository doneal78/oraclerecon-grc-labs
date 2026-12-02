"""Audit write-up for the two controls the lab scan actually scored.

The company and the people's names are fictional. The condition is the scan.
"""

from __future__ import annotations

MONTHS = [
    "",
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
]

OWNER = "Samir Haddad, Linux platform owner, Hartwell Assembly Co. (fictional name and company)"
APPROVER = "Dana Okonkwo, IT risk manager (fictional approver for this write-up)"
EXCEPTION_ID = "E-2026-01"
PASSWORD_FINDING_ID = "F-2026-01"
PATCH_FINDING_ID = "F-2026-02"


def password_finding(result: dict | None) -> dict:
    if not result or result.get("result") == "pending":
        return _pending(PASSWORD_FINDING_ID, "ITGC-ACC-02", EXCEPTION_ID)
    checks = {item["id"]: item for item in result["checks"]}
    scan = long_date(result.get("scan_date") or "")
    version = result.get("lynis_version") or "unknown"
    max_days = checks.get("pass_max_days", {}).get("actual", "unknown")
    min_days = checks.get("pass_min_days", {}).get("actual", "unknown")
    warn_days = checks.get("pass_warn_age", {}).get("actual", "unknown")
    pam_actual = checks.get("pam_strength_module", {}).get("actual", "unknown")
    outcome = {"fail": "Fail", "pass": "Pass", "unable_to_conclude": "Unable to conclude"}.get(
        result["result"], result["result"]
    )
    extra_notes = [
        note
        for note in result.get("notes") or []
        if "ENCRYPT_METHOD" in note or note.startswith("Lynis authentication suggestions")
    ]
    note_text = " ".join(extra_notes)
    return {
        "finding_id": PASSWORD_FINDING_ID,
        "control_id": "ITGC-ACC-02",
        "status": "Risk accepted for the disposable lab host only" if result["result"] == "fail" else outcome,
        "exception_id": EXCEPTION_ID if result["result"] == "fail" else "",
        "condition": (
            f"On {scan}, Lynis {version} on the disposable test host scored ITGC-ACC-02 as {outcome}. "
            f"/etc/login.defs has PASS_MAX_DAYS {max_days}, PASS_MIN_DAYS {min_days}, and PASS_WARN_AGE {warn_days}. "
            f"The password strength check actual was: {pam_actual}."
        ),
        "criteria": (
            "Pass needs all four. PASS_MAX_DAYS is an integer from 1 to 90. PASS_MIN_DAYS is an integer of 1 or more. "
            "PASS_WARN_AGE is an integer of 7 or more. An uncommented line in the password PAM stack names "
            "pam_pwquality.so, pam_cracklib.so, or pam_passwdqc.so. "
            f"On this scan, maximum age was {max_days}, minimum age was {min_days}, warning age was {warn_days}, "
            f"and the strength-module check was {checks.get('pam_strength_module', {}).get('status', 'unknown')}."
        ),
        "cause": (
            (
                f"PASS_MAX_DAYS on this host is {max_days}. That is the Ubuntu default, and it means a password "
                "does not expire. Lynis stores password_max_days as -1 for 99999. The -1 is a flag, not a day count. "
                "PASS_MIN_DAYS of 0 is stored the same way. "
                if max_days == "99999"
                else f"PASS_MAX_DAYS on this host is {max_days}. "
            )
            + "I scored the PAM stack. A pwquality.conf file with every setting commented out does not load a module, "
            "so I treated the stack as the evidence. "
            + note_text
        ),
        "effect": (
            "On a server that people log into, a password could remain valid with no expiry, and a new password "
            "would not have to meet a length and character-class rule. On this host the chance of that happening "
            "is low. SSH is not installed, the same Lynis run recorded ssh_daemon_running=0, and nothing was "
            "listening on port 22. The host is disposable and holds no production data. The control still fails, "
            "because the rule is about the settings and the settings miss it."
        ),
        "recommendation": (
            "If this image is kept, set PASS_MAX_DAYS to 90 and PASS_MIN_DAYS to 1, keep PASS_WARN_AGE at 7 or "
            "higher, install libpam-pwquality, and add pam_pwquality.so to the password stack with a minimum length "
            "of 14. Re-run scripts/run_automated_tests.py and keep the new JSON with the workpaper. A copy of "
            "pwquality.conf with only comments in it would not clear the finding."
        ),
        "owner": OWNER,
        "due_date": "31 January 2027, if this image is reused. The lab host itself is not kept.",
    }


def patch_finding(result: dict | None) -> dict:
    if not result or result.get("result") == "pending":
        return _pending(PATCH_FINDING_ID, "ITGC-PAT-01", "")
    scan = long_date(result.get("scan_date") or "")
    version = result.get("lynis_version") or "unknown"
    count = result.get("package_count", 0)
    names = _sample_packages(result.get("packages") or [])
    outcome = {"fail": "Fail", "pass": "Pass", "unable_to_conclude": "Unable to conclude"}.get(
        result["result"], result["result"]
    )
    if result["result"] != "fail":
        status = outcome
        recommendation = "No open patch finding from this scan. Keep the JSON with the workpaper."
        due = ""
    else:
        status = "Open. No risk acceptance."
        recommendation = (
            "Apply the pending security-pocket updates, then re-run scripts/run_automated_tests.py and expect "
            "zero packages. If the disposable host is destroyed before the due date, close the item by recording "
            "that the asset no longer exists. If the host is kept, the updates are due on the date below."
        )
        due = "16 December 2026"
    return {
        "finding_id": PATCH_FINDING_ID,
        "control_id": "ITGC-PAT-01",
        "status": status,
        "exception_id": "",
        "condition": (
            f"On {scan}, Lynis {version} on the disposable test host scored ITGC-PAT-01 as {outcome}. "
            f"PKGS-7392 reported {count} package(s). apt-check status on this run: {result.get('apt_check', 'unknown')}. "
            f"Examples from the list: {names}. The full list is in the Lynis report and in patch-compliance-result.json."
        ),
        "criteria": (
            "Pass needs PKGS-7392 in tests_executed, vulnerable_packages_found of 0, no PKGS-7392 warning, "
            "an empty package list, and the clean result line in the log. A warning, a flag of 1, or any listed package is a fail."
        ),
        "cause": (
            "The image has pending upgrades from the Ubuntu security pocket. Lynis test PKGS-7392 lists a package "
            "when apt-get's dry run shows an upgrade from a repository line containing -security, or when apt-check "
            "reports a security update count above zero. On this host apt-check was not installed, so the list came "
            "from apt-get. The word vulnerable in the Lynis warning means that pending update. Lynis did not assign a CVE or a CVSS score."
        ),
        "effect": (
            f"A published security update is waiting for {count} package(s), including {names}. "
            "Until those updates are applied, the host is running the older builds. On a disposable machine the "
            "window is short. The gap is still an open finding, because a fix is already available."
        ),
        "recommendation": recommendation,
        "owner": OWNER,
        "due_date": due,
    }


def exception_record(password: dict | None) -> dict | None:
    if not password or password.get("result") != "fail":
        return None
    scan = long_date(password.get("scan_date") or "")
    return {
        "exception_id": EXCEPTION_ID,
        "finding_id": PASSWORD_FINDING_ID,
        "control_id": "ITGC-ACC-02",
        "scope": (
            f"The single disposable test host scanned on {scan}. "
            "This acceptance does not cover any other machine. Hartwell Assembly Co. is a fictional company "
            "used so the workbook has a name on it, and this exception does not cover a Hartwell system."
        ),
        "compensating_controls": (
            "The same Lynis run found no SSH daemon (ssh_daemon_running=0) and no listener on TCP port 22. "
            "The host is a disposable lab machine with no production data. "
            "The acceptance names this one scan and this one host."
        ),
        "residual_risk": (
            "Someone with local access could set a weak password that does not expire. I accept that on this "
            "host until the expiry date because the machine is thrown away and people do not log into it over SSH. "
            "The patch finding stays open. Those packages already have a fix in the security pocket, so that item "
            "stays a remediation ticket."
        ),
        "approver": APPROVER,
        "approval_date": scan,
        "expiry": "16 December 2026",
    }


def render_markdown(password: dict | None, patch: dict | None) -> str:
    finding = password_finding(password)
    patches = patch_finding(patch)
    accepted = exception_record(password)
    parts = [
        "# Findings log",
        "",
        "This log is the worked example for the lab scan on the disposable test machine. "
        "Hartwell Assembly Co., Samir Haddad, and Dana Okonkwo are fictional. "
        "The scan results are real for that one machine.",
        "",
        f"## {finding['finding_id']} {finding['control_id']} Local password configuration",
        "",
        f"Status: {finding['status']}",
        "",
        "### Condition",
        "",
        finding["condition"],
        "",
        "### Criteria",
        "",
        finding["criteria"],
        "",
        "### Cause",
        "",
        finding["cause"],
        "",
        "### Effect",
        "",
        finding["effect"],
        "",
        "### Recommendation",
        "",
        finding["recommendation"],
        "",
        "### Owner",
        "",
        finding["owner"],
        "",
        "### Due date",
        "",
        finding["due_date"],
        "",
        "## Exception E-2026-01",
        "",
    ]
    if accepted:
        parts.extend(
            [
                f"Finding: {accepted['finding_id']}, control {accepted['control_id']}.",
                "",
                "### Scope",
                "",
                accepted["scope"],
                "",
                "### Compensating controls",
                "",
                accepted["compensating_controls"],
                "",
                "### Residual risk and why it is accepted here",
                "",
                accepted["residual_risk"],
                "",
                "### Approval",
                "",
                f"{accepted['approver']}, on {accepted['approval_date']}.",
                "",
                "### Expiry",
                "",
                accepted["expiry"]
                + ". After this date the acceptance is dead. A host that still exists fails ITGC-ACC-02 with no acceptance on file.",
                "",
            ]
        )
    else:
        parts.extend(["No exception. The password control did not fail on the scan that was loaded.", ""])
    parts.extend(
        [
            f"## {patches['finding_id']} {patches['control_id']} Security update compliance",
            "",
            f"Status: {patches['status']}",
            "",
            "### Condition",
            "",
            patches["condition"],
            "",
            "### Criteria",
            "",
            patches["criteria"],
            "",
            "### Cause",
            "",
            patches["cause"],
            "",
            "### Effect",
            "",
            patches["effect"],
            "",
            "### Recommendation",
            "",
            patches["recommendation"],
            "",
            "### Owner",
            "",
            patches["owner"],
            "",
            "### Due date",
            "",
            patches["due_date"] or "None. This scan did not open a patch finding.",
            "",
        ]
    )
    return "\n".join(parts)


def long_date(iso_date: str) -> str:
    parts = iso_date.split("-")
    if len(parts) != 3:
        return iso_date or "the scan date"
    year, month, day = parts
    try:
        return f"{int(day)} {MONTHS[int(month)]} {year}"
    except (ValueError, IndexError):
        return iso_date


def _sample_packages(packages: list[str]) -> str:
    preferred = [name for name in ("libc6", "git", "openjdk-21-jre-headless", "python3.12", "ca-certificates") if name in packages]
    chosen = preferred or packages[:5]
    if not chosen:
        return "none"
    return ", ".join(chosen)


def _pending(finding_id: str, control_id: str, exception_id: str) -> dict:
    return {
        "finding_id": finding_id,
        "control_id": control_id,
        "status": "Pending scan",
        "exception_id": exception_id,
        "condition": "No scan result was loaded when this workbook was generated.",
        "criteria": "See the pass/fail rule on the control tests sheet.",
        "cause": "",
        "effect": "",
        "recommendation": "Run scripts/run_automated_tests.py and generate the workbook again.",
        "owner": OWNER,
        "due_date": "",
    }
