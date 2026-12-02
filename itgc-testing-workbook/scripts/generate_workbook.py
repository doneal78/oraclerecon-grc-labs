"""Build the Excel workbook, the CSV exports, and the findings markdown.

The two automated results are read from the scan JSON when those files exist.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

sys.path.insert(0, str(Path(__file__).resolve().parent))

from catalog import (
    COMPANY,
    CONTROL_COLUMNS,
    CONTROLS,
    PERIOD,
    SAMPLING_INTRO,
    SAMPLING_ROWS,
)
from findings_text import exception_record, password_finding, patch_finding, render_markdown

ROOT = Path(__file__).resolve().parents[1]

HEADER_FILL = PatternFill("solid", fgColor="1F4E79")
HEADER_FONT = Font(name="Calibri", bold=True, color="FFFFFF", size=11)
TITLE_FONT = Font(name="Calibri", bold=True, color="1F4E79", size=18)
SECTION_FONT = Font(name="Calibri", bold=True, color="1F4E79", size=13)
BODY_FONT = Font(name="Calibri", size=11)
WRAP = Alignment(wrap_text=True, vertical="top")
THIN = Border(
    left=Side(style="thin", color="D9D9D9"),
    right=Side(style="thin", color="D9D9D9"),
    top=Side(style="thin", color="D9D9D9"),
    bottom=Side(style="thin", color="D9D9D9"),
)
FILLS = {
    "Fail": PatternFill("solid", fgColor="F8D0D0"),
    "Pass": PatternFill("solid", fgColor="C6EFCE"),
    "Unable to conclude": PatternFill("solid", fgColor="FDE9D9"),
    "Not tested in this lab": PatternFill("solid", fgColor="F2F2F2"),
    "Pending scan": PatternFill("solid", fgColor="FFF2CC"),
}

RESULT_LABELS = {
    "pass": "Pass",
    "fail": "Fail",
    "unable_to_conclude": "Unable to conclude",
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate the ITGC workbook from the control catalog and optional scan JSON.")
    parser.add_argument("--password-result", type=Path, default=None)
    parser.add_argument("--patch-result", type=Path, default=None)
    parser.add_argument("--xlsx", type=Path, default=ROOT / "workbook" / "itgc_testing_workbook.xlsx")
    parser.add_argument("--findings", type=Path, default=ROOT / "findings" / "FINDINGS.md")
    args = parser.parse_args()

    password_path = args.password_result or _default_result("password-policy-result.json")
    patch_path = args.patch_result or _default_result("patch-compliance-result.json")
    password = _load(password_path)
    patch = _load(patch_path)
    controls = _with_scan_results(password, patch, password_path, patch_path)

    args.xlsx.parent.mkdir(parents=True, exist_ok=True)
    args.findings.parent.mkdir(parents=True, exist_ok=True)
    workbook = _build(controls, password, patch)
    workbook.save(args.xlsx)
    _write_csvs(controls, password, patch, args.xlsx.parent)
    args.findings.write_text(render_markdown(password, patch), encoding="utf-8")
    print(f"wrote {args.xlsx}")
    print(f"wrote {args.findings}")
    return 0


def _default_result(name: str) -> Path | None:
    evidence = ROOT / "evidence"
    if not evidence.exists():
        return None
    matches = sorted(evidence.glob(f"*/{name}"))
    return matches[-1] if matches else None


def _load(path: Path | None) -> dict | None:
    if path is None or not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _with_scan_results(password, patch, password_path, patch_path) -> list[dict]:
    controls = [dict(row) for row in CONTROLS]
    _apply(controls, "ITGC-ACC-02", password, password_path)
    _apply(controls, "ITGC-PAT-01", patch, patch_path)
    return controls


def _apply(controls: list[dict], control_id: str, result: dict | None, path: Path | None) -> None:
    row = next(item for item in controls if item["id"] == control_id)
    if not result:
        return
    row["result"] = RESULT_LABELS.get(result["result"], result["result"])
    if path:
        try:
            row["workpaper"] = str(path.relative_to(ROOT))
        except ValueError:
            row["workpaper"] = str(path)


def _build(controls: list[dict], password: dict | None, patch: dict | None) -> Workbook:
    workbook = Workbook()
    cover = workbook.active
    cover.title = "Cover"
    _cover(cover, password, patch)
    _sampling(workbook.create_sheet("Sampling"))
    _controls(workbook.create_sheet("Control tests"), controls)
    _findings(workbook.create_sheet("Findings"), password, patch)
    _exception(workbook.create_sheet("Exception"), password)
    workbook.properties.title = "ITGC testing workbook"
    workbook.properties.creator = "ITGC testing workbook"
    workbook.properties.subject = (
        "Fictional Hartwell Assembly Co. examples, plus a real Lynis scan of one disposable test machine"
    )
    return workbook


def _cover(sheet: Worksheet, password: dict | None, patch: dict | None) -> None:
    sheet["A1"] = "ITGC testing workbook"
    sheet["A1"].font = TITLE_FONT
    sheet.merge_cells("A1:B1")
    lines = [
        ("What this is", "A test workbook for ten IT general controls, plus two Lynis checks that score a Linux host."),
        (
            "Job this lines up with",
            "Jabil, IT Compliance Specialist I. https://speedrun-talent-network.com/jobs/it-compliance-specialist-i-jabil-1920a477",
        ),
        ("Fictional company", f"{COMPANY}. The people named in the findings are fictional. The manual populations use the period {PERIOD}."),
        (
            "What was actually scanned",
            _scan_blurb(password, patch),
        ),
        (
            "How to read a result",
            "Pass and Fail come from the rule on the Control tests sheet. Unable to conclude means the evidence was missing or the check could not finish. Not tested in this lab means I wrote the test and did not run it. A failed control is a finding. It is not a broken spreadsheet.",
        ),
        (
            "Regenerate",
            "python3 itgc-testing-workbook/scripts/generate_workbook.py",
        ),
    ]
    row_number = 3
    for label, text in lines:
        sheet.cell(row_number, 1, label).font = SECTION_FONT
        cell = sheet.cell(row_number, 2, text)
        cell.font = BODY_FONT
        cell.alignment = WRAP
        sheet.row_dimensions[row_number].height = 48
        row_number += 1
    sheet.column_dimensions["A"].width = 28
    sheet.column_dimensions["B"].width = 110
    sheet.page_setup.fitToPage = True
    sheet.page_setup.fitToWidth = 1
    sheet.page_setup.fitToHeight = 1
    sheet.sheet_properties.tabColor = "1F4E79"


def _scan_blurb(password: dict | None, patch: dict | None) -> str:
    if not password or not patch:
        return "No scan JSON was found. Automated rows say Pending scan until the Lynis scripts have been run."
    return (
        f"Lynis {password.get('lynis_version', '')} on {password.get('scan_date', '')}, "
        f"host label {password.get('host_label', 'disposable-test-host')}. "
        f"ITGC-ACC-02 is {RESULT_LABELS.get(password['result'], password['result'])}. "
        f"ITGC-PAT-01 is {RESULT_LABELS.get(patch['result'], patch['result'])} "
        f"with {patch.get('package_count', 0)} package(s) listed. "
        "The raw report was redacted before it was saved. Network addresses, the hostname, and the host id are not in the files."
    )


def _sampling(sheet: Worksheet) -> None:
    sheet["A1"] = "Sampling guide"
    sheet["A1"].font = TITLE_FONT
    sheet.merge_cells("A1:C1")
    sheet["A2"] = SAMPLING_INTRO
    sheet["A2"].alignment = WRAP
    sheet["A2"].font = BODY_FONT
    sheet.merge_cells("A2:C2")
    sheet.row_dimensions[2].height = 48
    _header(sheet, 4, ["How often the control runs", "Sample size", "Why this size"])
    for offset, row in enumerate(SAMPLING_ROWS, start=5):
        for column, value in enumerate(row, start=1):
            cell = sheet.cell(offset, column, value)
            cell.font = BODY_FONT
            cell.alignment = WRAP
            cell.border = THIN
        sheet.row_dimensions[offset].height = 36
    sheet.column_dimensions["A"].width = 48
    sheet.column_dimensions["B"].width = 42
    sheet.column_dimensions["C"].width = 88
    sheet.auto_filter.ref = "A4:C12"
    sheet.freeze_panes = "A5"
    sheet.page_setup.orientation = "landscape"
    sheet.page_setup.fitToPage = True
    sheet.page_setup.fitToWidth = 1
    sheet.page_setup.fitToHeight = 1
    sheet.sheet_properties.tabColor = "5B9BD5"


def _controls(sheet: Worksheet, controls: list[dict]) -> None:
    headers = [label for _, label in CONTROL_COLUMNS]
    keys = [key for key, _ in CONTROL_COLUMNS]
    _header(sheet, 1, headers)
    for row_number, control in enumerate(controls, start=2):
        for column, key in enumerate(keys, start=1):
            cell = sheet.cell(row_number, column, control[key])
            cell.font = BODY_FONT
            cell.alignment = WRAP
            cell.border = THIN
            if key == "result":
                cell.fill = FILLS.get(control[key], PatternFill())
        sheet.row_dimensions[row_number].height = 96
    widths = [18, 32, 22, 36, 42, 36, 24, 46, 40, 40, 46, 48, 14, 28, 46]
    for index, width in enumerate(widths, start=1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    last_column = get_column_letter(len(headers))
    sheet.auto_filter.ref = f"A1:{last_column}{len(controls) + 1}"
    sheet.freeze_panes = "B2"
    sheet.page_setup.orientation = "landscape"
    sheet.page_setup.fitToPage = True
    sheet.page_setup.fitToWidth = 1
    sheet.page_setup.fitToHeight = 1
    sheet.sheet_properties.tabColor = "1F4E79"
    sheet.oddHeader.left.text = "ITGC testing workbook"
    sheet.print_title_rows = "1:1"


def _findings(sheet: Worksheet, password: dict | None, patch: dict | None) -> None:
    headers = [
        "Finding ID",
        "Control ID",
        "Status",
        "Condition",
        "Criteria",
        "Cause",
        "Effect",
        "Recommendation",
        "Owner",
        "Due date",
        "Exception ID",
    ]
    keys = [
        "finding_id",
        "control_id",
        "status",
        "condition",
        "criteria",
        "cause",
        "effect",
        "recommendation",
        "owner",
        "due_date",
        "exception_id",
    ]
    _header(sheet, 1, headers)
    rows = [password_finding(password), patch_finding(patch)]
    for row_number, finding in enumerate(rows, start=2):
        for column, key in enumerate(keys, start=1):
            cell = sheet.cell(row_number, column, finding[key])
            cell.font = BODY_FONT
            cell.alignment = WRAP
            cell.border = THIN
        sheet.row_dimensions[row_number].height = 120
    for index, width in enumerate([16, 16, 36, 46, 42, 46, 42, 42, 36, 36, 16], start=1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    sheet.auto_filter.ref = "A1:K3"
    sheet.freeze_panes = "A2"
    sheet.page_setup.orientation = "landscape"
    sheet.page_setup.fitToPage = True
    sheet.page_setup.fitToWidth = 1
    sheet.page_setup.fitToHeight = 1
    sheet.sheet_properties.tabColor = "C65911"


def _exception(sheet: Worksheet, password: dict | None) -> None:
    accepted = exception_record(password)
    headers = [
        "Exception ID",
        "Finding ID",
        "Control ID",
        "Scope",
        "Compensating controls",
        "Residual risk",
        "Approver",
        "Approval date",
        "Expiry",
    ]
    _header(sheet, 1, headers)
    if accepted:
        values = [
            accepted["exception_id"],
            accepted["finding_id"],
            accepted["control_id"],
            accepted["scope"],
            accepted["compensating_controls"],
            accepted["residual_risk"],
            accepted["approver"],
            accepted["approval_date"],
            accepted["expiry"],
        ]
        for column, value in enumerate(values, start=1):
            cell = sheet.cell(2, column, value)
            cell.font = BODY_FONT
            cell.alignment = WRAP
            cell.border = THIN
        sheet.row_dimensions[2].height = 96
    else:
        sheet["A2"] = "No exception. The password control did not fail on the loaded scan."
        sheet["A2"].font = BODY_FONT
    for index, width in enumerate([16, 16, 16, 42, 46, 46, 42, 22, 22], start=1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    sheet.freeze_panes = "A2"
    sheet.page_setup.orientation = "landscape"
    sheet.page_setup.fitToPage = True
    sheet.page_setup.fitToWidth = 1
    sheet.page_setup.fitToHeight = 1
    sheet.sheet_properties.tabColor = "BF8F00"


def _header(sheet: Worksheet, row_number: int, titles: list[str]) -> None:
    for column, title in enumerate(titles, start=1):
        cell = sheet.cell(row_number, column, title)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(wrap_text=True, vertical="center")
    sheet.row_dimensions[row_number].height = 30


def _write_csvs(controls: list[dict], password: dict | None, patch: dict | None, folder: Path) -> None:
    keys = [key for key, _ in CONTROL_COLUMNS]
    headers = [label for _, label in CONTROL_COLUMNS]
    with (folder / "itgc_controls.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(headers)
        for control in controls:
            writer.writerow([control[key] for key in keys])
    finding_rows = [password_finding(password), patch_finding(patch)]
    finding_keys = [
        "finding_id",
        "control_id",
        "status",
        "condition",
        "criteria",
        "cause",
        "effect",
        "recommendation",
        "owner",
        "due_date",
        "exception_id",
    ]
    with (folder / "itgc_findings.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=finding_keys)
        writer.writeheader()
        writer.writerows(finding_rows)
    accepted = exception_record(password)
    with (folder / "itgc_exception.csv").open("w", encoding="utf-8", newline="") as handle:
        fields = [
            "exception_id",
            "finding_id",
            "control_id",
            "scope",
            "compensating_controls",
            "residual_risk",
            "approver",
            "approval_date",
            "expiry",
        ]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        if accepted:
            writer.writerow(accepted)


if __name__ == "__main__":
    raise SystemExit(main())
