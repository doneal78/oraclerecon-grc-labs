"""ITGC-PAT-01, security update compliance.

Lynis test PKGS-7392 is the evidence. On Debian and Ubuntu it looks for
pending updates from a repository whose name contains "-security", and it
uses apt-check when that tool is installed. A hit is a pending security-pocket
update. It is not a CVE score and it is not a CVSS rating.

Pass only when that test ran to a clean conclusion. A missing tool, a skipped
test, or a half-finished scan stays at "unable to conclude".
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from lynis_report import LynisReport, load_report, parse_report

CONTROL_ID = "ITGC-PAT-01"
CONTROL_NAME = "Security update compliance"
TEST_ID = "PKGS-7392"


def evaluate(report: LynisReport, log_text: str) -> dict:
    if not report.get("lynis_version"):
        return _result(
            "unable_to_conclude",
            [],
            ["The Lynis report was missing."],
            report,
            [],
            {"apt_check": "not mentioned", "incomplete": False},
        )

    executed = TEST_ID in report.tests_executed()
    packages = report.items("vulnerable_package")
    warnings = [item for item in report.items("warning") if item.startswith(TEST_ID + "|")]
    found_flag = report.get("vulnerable_packages_found")
    clean_phrase = "Result: no vulnerable packages found" in log_text
    incomplete_phrase = "test not fully executed" in log_text
    apt_check = _apt_check_status(log_text)
    context = {"apt_check": apt_check, "incomplete": incomplete_phrase}

    checks = [
        _check(
            "pkgs_7392_ran",
            "PKGS-7392 executed",
            f"{TEST_ID} is listed in tests_executed",
            "present" if executed else "absent",
            "pass" if executed else "unable",
            "Lynis ran PKGS-7392." if executed else "Lynis did not run PKGS-7392, so there is no patch result to score.",
        )
    ]
    if not executed:
        return _result("unable_to_conclude", checks, _notes(apt_check, incomplete_phrase), report, packages, context)

    has_finding = bool(warnings) or bool(packages) or found_flag == "1"
    if has_finding:
        checks.extend(
            [
                _check(
                    "no_pkgs_7392_warning",
                    "No PKGS-7392 warning",
                    "The report has no warning for PKGS-7392",
                    warnings[0] if warnings else "no warning line",
                    "fail" if warnings else "pass",
                    "Lynis raised a PKGS-7392 warning." if warnings else "No PKGS-7392 warning was present.",
                ),
                _check(
                    "vulnerable_packages_found_flag",
                    "vulnerable_packages_found is 0",
                    "0",
                    found_flag or "missing",
                    "fail" if found_flag == "1" else "pass",
                    "Lynis set vulnerable_packages_found to 1." if found_flag == "1" else f"vulnerable_packages_found is {found_flag or 'missing'}.",
                ),
                _check(
                    "no_vulnerable_packages",
                    "No packages listed from the security pocket",
                    "An empty vulnerable_package list",
                    str(len(packages)),
                    "fail" if packages else "pass",
                    f"Lynis listed {len(packages)} package(s) from the security pocket.",
                ),
            ]
        )
        return _result("fail", checks, _notes(apt_check, incomplete_phrase), report, packages, context)

    if clean_phrase and found_flag == "0" and not incomplete_phrase:
        checks.append(
            _check(
                "clean_conclusion",
                "Lynis reached a clean conclusion",
                "Log says no vulnerable packages were found, the flag is 0, and the test finished",
                "clean",
                "pass",
                "The log says no vulnerable packages were found and the report flag is 0.",
            )
        )
        return _result("pass", checks, _notes(apt_check, incomplete_phrase), report, packages, context)

    checks.append(
        _check(
            "clean_conclusion",
            "Lynis reached a clean conclusion",
            "A finished scan with an explicit clean result",
            "incomplete" if incomplete_phrase else "no clean result line",
            "unable",
            "PKGS-7392 did not finish with a clear clean result. apt-check is often missing on a minimal image, and Lynis then says the test was not fully executed. That is not a pass.",
        )
    )
    return _result("unable_to_conclude", checks, _notes(apt_check, incomplete_phrase), report, packages, context)


def write_outputs(result: dict, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "patch-compliance-result.json").write_text(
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
    lines.append("")
    lines.append("package")
    for package in result["packages"]:
        lines.append(_csv(package))
    (out_dir / "patch-compliance-result.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")


def self_test() -> None:
    clean_report = parse_report(
        "\n".join(
            [
                "lynis_version=3.0.9",
                "report_datetime_start=2026-12-02 16:25:23",
                "vulnerable_packages_found=0",
                "tests_executed=PKGS-7392|AUTH-9286|",
            ]
        )
    )
    clean = evaluate(clean_report, "Result: apt-check found\nResult: no vulnerable packages found\n")
    if clean["result"] != "pass":
        raise SystemExit(f"patch self-test expected pass, got {clean['result']}")

    dirty = evaluate(
        parse_report(
            "\n".join(
                [
                    "lynis_version=3.0.9",
                    "report_datetime_start=2026-12-02 16:25:23",
                    "vulnerable_packages_found=1",
                    "warning[]=PKGS-7392|Found one or more vulnerable packages.|-|-|",
                    "vulnerable_package[]=libc6",
                    "vulnerable_package[]=git",
                    "tests_executed=PKGS-7392|",
                ]
            )
        ),
        "Result: apt-check (update-notifier-common) not found\nResult: found vulnerable package(s) via apt-get (-security channel)\n",
    )
    if dirty["result"] != "fail" or dirty["package_count"] != 2:
        raise SystemExit(f"patch self-test expected fail with 2 packages, got {dirty['result']} {dirty['package_count']}")
    if dirty["apt_check"] != "not installed":
        raise SystemExit("patch self-test missed a missing apt-check")

    half = evaluate(
        clean_report,
        "Result: apt-check (update-notifier-common) not found\nResult: test not fully executed (missing apt-check output)\n",
    )
    if half["result"] != "unable_to_conclude":
        raise SystemExit("patch self-test expected an unfinished scan to be unable to conclude")

    skipped = evaluate(parse_report("lynis_version=3.0.9\nvulnerable_packages_found=0\n"), "")
    if skipped["result"] != "unable_to_conclude":
        raise SystemExit("patch self-test expected a skipped test to be unable to conclude")


def _apt_check_status(log_text: str) -> str:
    if "apt-check (update-notifier-common) not found" in log_text:
        return "not installed"
    if "found /usr/lib/update-notifier/apt-check" in log_text or "Result: found " in log_text and "apt-check" in log_text:
        return "installed"
    return "not mentioned"


def _notes(apt_check: str, incomplete: bool) -> list[str]:
    notes = [
        "PKGS-7392 reports a package when apt-get's dry run shows an upgrade from a repository line containing -security, or when apt-check reports a security update count above zero. The word vulnerable in the Lynis warning means that pending update. It does not mean a CVE was scored."
    ]
    if apt_check == "not installed":
        notes.append(
            "apt-check from update-notifier-common was not installed. Lynis fell back to apt-get. On a host with no pending security-pocket updates, that fallback can end as 'test not fully executed' instead of a clean pass."
        )
    elif apt_check == "installed":
        notes.append("apt-check was available, so Lynis could use its security-update count.")
    if incomplete:
        notes.append("The log says the vulnerable-package test was not fully executed.")
    return notes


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


def _result(status, checks, notes, report: LynisReport, packages: list[str], context: dict) -> dict:
    started = report.get("report_datetime_start")
    return {
        "control_id": CONTROL_ID,
        "control_name": CONTROL_NAME,
        "result": status,
        "scan_date": started.split(" ", 1)[0] if started else "",
        "host_label": "disposable-test-host",
        "lynis_version": report.get("lynis_version"),
        "package_count": len(packages),
        "packages": packages,
        "apt_check": context["apt_check"],
        "checks": checks,
        "notes": notes,
    }


def _csv(value: str) -> str:
    text = str(value).replace('"', '""')
    if any(char in text for char in ",\"\n"):
        return f'"{text}"'
    return text


def _cli() -> int:
    parser = argparse.ArgumentParser(description="Score ITGC-PAT-01 from a Lynis report and log.")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--log", type=Path)
    parser.add_argument("--out-dir", type=Path)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        print("patch compliance self-test: ok")
        return 0
    if not args.report or not args.log or not args.out_dir:
        parser.error("provide --report, --log, and --out-dir, or pass --self-test")
    report = load_report(args.report)
    log_text = args.log.read_text(encoding="utf-8", errors="replace")
    result = evaluate(report, log_text)
    result["apt_check"] = _apt_check_status(log_text)
    write_outputs(result, args.out_dir)
    print(f"{CONTROL_ID} {result['result']} packages={result['package_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
