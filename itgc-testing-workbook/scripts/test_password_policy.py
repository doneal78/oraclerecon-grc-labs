"""ITGC-ACC-02, local password configuration.

This scores a Lynis report together with /etc/login.defs and the password
PAM stack. It does not read /etc/shadow.

Lynis stores password_max_days as -1 when PASS_MAX_DAYS is missing or 99999.
That field is a flag, not a day count, so the pass/fail numbers come from
login.defs. Lynis suggestions are kept as supporting evidence.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from lynis_report import LynisReport, load_report, parse_report

CONTROL_ID = "ITGC-ACC-02"
CONTROL_NAME = "Local password configuration"
STRENGTH_MODULES = ("pam_pwquality.so", "pam_cracklib.so", "pam_passwdqc.so")


def evaluate(report: LynisReport, login_defs_text: str, pam_text: str) -> dict:
    if not report.get("lynis_version") or not login_defs_text.strip() or not pam_text.strip():
        return _result(
            "unable_to_conclude",
            [],
            ["The Lynis report, login.defs, or the PAM password file was missing."],
            report,
        )

    defs = _active_settings(login_defs_text)
    checks = [
        _age_check(
            "pass_max_days",
            "Maximum password age",
            defs.get("PASS_MAX_DAYS"),
            "An integer from 1 to 90",
            lambda value: 1 <= value <= 90,
            "PASS_MAX_DAYS is {actual}. A value of 99999 is the Ubuntu default and means the password does not expire.",
        ),
        _age_check(
            "pass_min_days",
            "Minimum password age",
            defs.get("PASS_MIN_DAYS"),
            "An integer of 1 or more",
            lambda value: value >= 1,
            "PASS_MIN_DAYS is {actual}. Zero lets a person change the password and then change it straight back.",
        ),
        _age_check(
            "pass_warn_age",
            "Password expiry warning",
            defs.get("PASS_WARN_AGE"),
            "An integer of 7 or more",
            lambda value: value >= 7,
            "PASS_WARN_AGE is {actual}.",
        ),
        _pam_check(pam_text),
    ]
    notes = _notes(report, defs, pam_text)
    status = _overall(checks)
    return _result(status, checks, notes, report)


def write_outputs(result: dict, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "password-policy-result.json").write_text(
        json.dumps(result, indent=2) + "\n",
        encoding="utf-8",
    )
    lines = ["check_id,check,expected,actual,status,detail"]
    for check in result["checks"]:
        lines.append(
            ",".join(
                _csv(check[name])
                for name in ("id", "name", "expected", "actual", "status", "detail")
            )
        )
    (out_dir / "password-policy-result.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")


def self_test() -> None:
    passing_report = parse_report(
        "\n".join(
            [
                "lynis_version=3.0.9",
                "report_datetime_start=2026-12-02 16:25:23",
                "password_max_days=90",
                "password_min_days=1",
                "tests_executed=AUTH-9286|AUTH-9262|",
            ]
        )
    )
    passing = evaluate(
        passing_report,
        "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\nENCRYPT_METHOD YESCRYPT\n",
        "password required pam_pwquality.so retry=3 minlen=14\n",
    )
    if passing["result"] != "pass":
        raise SystemExit(f"password self-test expected pass, got {passing['result']}")

    # Lynis treats any max age other than 99999 as configured. 365 still fails this rule.
    too_long = evaluate(
        passing_report,
        "PASS_MAX_DAYS 365\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
        "password required pam_pwquality.so retry=3 minlen=14\n",
    )
    if too_long["result"] != "fail":
        raise SystemExit("password self-test expected 365 days to fail")
    if _by_id(too_long)["pass_max_days"]["status"] != "fail":
        raise SystemExit("password self-test did not fail pass_max_days")

    default_ubuntu = evaluate(
        parse_report(
            "\n".join(
                [
                    "lynis_version=3.0.9",
                    "report_datetime_start=2026-12-02 16:25:23",
                    "password_max_days=-1",
                    "password_min_days=-1",
                    "suggestion[]=AUTH-9286|Configure minimum password age in /etc/login.defs|-|-",
                    "suggestion[]=AUTH-9286|Configure maximum password age in /etc/login.defs|-|-",
                    "suggestion[]=AUTH-9262|Install a PAM module|-|-",
                    "suggestion[]=AUTH-9230|Configure password hashing rounds in /etc/login.defs|-|-",
                ]
            )
        ),
        "PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\nENCRYPT_METHOD SHA512\n",
        "password\t[success=1 default=ignore]\tpam_unix.so obscure yescrypt\n",
    )
    if default_ubuntu["result"] != "fail":
        raise SystemExit("password self-test expected the Ubuntu default to fail")
    failed = {item["id"] for item in default_ubuntu["checks"] if item["status"] == "fail"}
    if failed != {"pass_max_days", "pass_min_days", "pam_strength_module"}:
        raise SystemExit(f"password self-test failed the wrong checks: {failed}")
    if not any("99999" in note and "-1" in note for note in default_ubuntu["notes"]):
        raise SystemExit("password self-test missed the -1 sentinel note")
    if not any("yescrypt" in note for note in default_ubuntu["notes"]):
        raise SystemExit("password self-test missed the yescrypt note")

    missing = evaluate(parse_report("lynis_version=3.0.9\n"), "", "")
    if missing["result"] != "unable_to_conclude":
        raise SystemExit("password self-test expected missing files to be unable to conclude")


def _age_check(check_id, name, raw, expected, predicate, detail_template) -> dict:
    if raw is None:
        return _check(check_id, name, expected, "not set", "fail", f"{name} is not set in login.defs.")
    try:
        value = int(raw)
    except ValueError:
        return _check(check_id, name, expected, raw, "fail", f"{name} is {raw}, which is not an integer.")
    status = "pass" if predicate(value) else "fail"
    detail = detail_template.format(actual=raw)
    if status == "pass":
        detail = f"{detail} This meets the rule."
    return _check(check_id, name, expected, raw, status, detail)


def _pam_check(pam_text: str) -> dict:
    found = []
    for line in pam_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for module in STRENGTH_MODULES:
            if module in stripped and module not in found:
                found.append(module)
    expected = "An uncommented password stack line names pam_pwquality.so, pam_cracklib.so, or pam_passwdqc.so"
    if found:
        return _check(
            "pam_strength_module",
            "Password strength module on the PAM stack",
            expected,
            ", ".join(found),
            "pass",
            "The password stack loads " + ", ".join(found) + ".",
        )
    detail = (
        "The password stack does not load pam_pwquality.so, pam_cracklib.so, or pam_passwdqc.so. "
        "pam_unix.so obscure is not a substitute. obscure is a small set of built-in checks, and it "
        "does not give a length and character-class rule I can measure."
    )
    return _check(
        "pam_strength_module",
        "Password strength module on the PAM stack",
        expected,
        "no strength module on the stack",
        "fail",
        detail,
    )


def _notes(report: LynisReport, defs: dict[str, str], pam_text: str) -> list[str]:
    notes = []
    reported_max = report.get("password_max_days")
    file_max = defs.get("PASS_MAX_DAYS")
    if reported_max == "-1" and file_max == "99999":
        notes.append(
            "Lynis reported password_max_days=-1 while login.defs contains PASS_MAX_DAYS 99999. "
            "Lynis starts that field at -1 and only stores the real number when it is set to something "
            "other than 99999. The -1 is a flag. It is not a day count, and it would also appear if the "
            "setting were missing."
        )
    reported_min = report.get("password_min_days")
    file_min = defs.get("PASS_MIN_DAYS")
    if reported_min == "-1" and file_min == "0":
        notes.append(
            "Lynis reported password_min_days=-1 while login.defs contains PASS_MIN_DAYS 0. "
            "Zero is treated as not configured, so the report field stays at the -1 default."
        )
    encrypt = defs.get("ENCRYPT_METHOD", "")
    if "yescrypt" in pam_text and encrypt.upper().startswith("SHA"):
        notes.append(
            f"login.defs says ENCRYPT_METHOD {encrypt}, and the PAM stack uses yescrypt. "
            "Lynis test AUTH-9230 looks for SHA_CRYPT rounds in login.defs. Those rounds apply to "
            "SHA-crypt. I left AUTH-9230 out of the fail rule because it does not describe the hash "
            "this stack actually uses."
        )
    auth_suggestions = [item for item in report.record_ids("suggestion") if item.startswith("AUTH-")]
    if auth_suggestions:
        notes.append(
            "Lynis authentication suggestions in this report: " + ", ".join(dict.fromkeys(auth_suggestions)) + "."
        )
    return notes


def _active_settings(text: str) -> dict[str, str]:
    found = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) >= 2:
            found[parts[0]] = parts[1]
    return found


def _check(check_id, name, expected, actual, status, detail) -> dict:
    return {
        "id": check_id,
        "name": name,
        "expected": expected,
        "actual": actual,
        "status": status,
        "required": True,
        "detail": detail,
    }


def _overall(checks: list[dict]) -> str:
    if any(check["status"] == "unable" for check in checks):
        return "unable_to_conclude"
    if any(check["status"] == "fail" for check in checks):
        return "fail"
    return "pass"


def _result(status: str, checks: list[dict], notes: list[str], report: LynisReport) -> dict:
    started = report.get("report_datetime_start")
    return {
        "control_id": CONTROL_ID,
        "control_name": CONTROL_NAME,
        "result": status,
        "scan_date": started.split(" ", 1)[0] if started else "",
        "host_label": "disposable-test-host",
        "lynis_version": report.get("lynis_version"),
        "hardening_index": report.get("hardening_index"),
        "checks": checks,
        "notes": notes,
    }


def _by_id(result: dict) -> dict[str, dict]:
    return {check["id"]: check for check in result["checks"]}


def _csv(value: str) -> str:
    text = str(value).replace('"', '""')
    if any(char in text for char in ",\"\n"):
        return f'"{text}"'
    return text


def _cli() -> int:
    parser = argparse.ArgumentParser(description="Score ITGC-ACC-02 from a Lynis report and local password files.")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--login-defs", type=Path)
    parser.add_argument("--pam", type=Path)
    parser.add_argument("--out-dir", type=Path)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        print("password policy self-test: ok")
        return 0
    if not args.report or not args.login_defs or not args.pam or not args.out_dir:
        parser.error("provide --report, --login-defs, --pam, and --out-dir, or pass --self-test")
    result = evaluate(
        load_report(args.report),
        args.login_defs.read_text(encoding="utf-8", errors="replace"),
        args.pam.read_text(encoding="utf-8", errors="replace"),
    )
    write_outputs(result, args.out_dir)
    print(f"{CONTROL_ID} {result['result']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
