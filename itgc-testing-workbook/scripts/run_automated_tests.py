"""Run the two automated ITGC tests on this machine.

A failed control is still a successful run. The process exits non-zero only
when Lynis does not produce a report or a script cannot score it.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import redact
import test_password_policy
import test_patch_compliance
from lynis_report import parse_report
from run_lynis import run_scan, write_evidence_readme

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan this Linux host and score ITGC-ACC-02 and ITGC-PAT-01.")
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        default=ROOT / "evidence" / "ci-run",
        help="Where to write the redacted report and the pass/fail files.",
    )
    parser.add_argument("--self-test-only", action="store_true")
    args = parser.parse_args()

    redact.self_test()
    test_password_policy.self_test()
    test_patch_compliance.self_test()
    print("self-tests: ok")
    if args.self_test_only:
        return 0

    scanned = run_scan(args.evidence_dir)
    report = parse_report(scanned["report_text"])
    password = test_password_policy.evaluate(report, scanned["login_defs_text"], scanned["pam_text"])
    patch = test_patch_compliance.evaluate(report, scanned["log_text"])
    test_password_policy.write_outputs(password, args.evidence_dir)
    test_patch_compliance.write_outputs(patch, args.evidence_dir)
    write_evidence_readme(args.evidence_dir, password.get("scan_date", ""), password.get("lynis_version", ""))
    _print_summary(password, patch)
    _write_github_summary(password, patch)
    if password["result"] not in {"pass", "fail", "unable_to_conclude"}:
        return 1
    if patch["result"] not in {"pass", "fail", "unable_to_conclude"}:
        return 1
    return 0


def _print_summary(password: dict, patch: dict) -> None:
    print(f"{password['control_id']} {password['control_name']}: {password['result'].upper()}")
    for check in password["checks"]:
        print(f"  {check['id']}: {check['status']} (actual {check['actual']})")
    print(
        f"{patch['control_id']} {patch['control_name']}: {patch['result'].upper()} "
        f"packages={patch['package_count']}"
    )
    for check in patch["checks"]:
        print(f"  {check['id']}: {check['status']} (actual {check['actual']})")
    print("Both controls were scored. A fail here is a finding, and the command still exits 0.")


def _write_github_summary(password: dict, patch: dict) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    lines = [
        "# ITGC Lynis results",
        "",
        "This job scanned the ephemeral GitHub-hosted runner it was scheduled on.",
        "A failed control is a test result. The job fails only when the scan cannot be scored.",
        "",
        "| Control | Result |",
        "| --- | --- |",
        f"| {password['control_id']} {password['control_name']} | {password['result']} |",
        f"| {patch['control_id']} {patch['control_name']} | {patch['result']} ({patch['package_count']} packages) |",
        "",
    ]
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("\n".join(lines))


if __name__ == "__main__":
    raise SystemExit(main())
