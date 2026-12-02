"""Run Lynis on this machine and write a redacted report.

The command has no remote target. It can only scan the host it is running on.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from redact import find_leaks, redact_text

EVIDENCE_README = """# Sample evidence

Date: {scan_date}
Source: disposable test machine used for this lab. It is not a company system, and it is not kept.
Tool: Lynis {lynis_version}

What was redacted before these files were saved: the hostname, the Lynis host id, MAC addresses, non-loopback IP addresses, the nameserver, the default gateway, listening ports, password-hash prefixes, and a few local tool paths. Loopback addresses were left in place.

Files:

- `lynis-report.dat` and `lynis.log` are the scan output after that redaction.
- `login.defs.excerpt` is the active settings from `/etc/login.defs` at scan time.
- `common-password` is `/etc/pam.d/common-password` at scan time. `/etc/shadow` was not copied.
- `password-policy-result.json` and `password-policy-result.csv` are ITGC-ACC-02.
- `patch-compliance-result.json` and `patch-compliance-result.csv` are ITGC-PAT-01.

The pass/fail files are produced by the scripts in `../../scripts`. A failed control is a test result. It does not mean the scan command crashed.
"""


def run_scan(dest_dir: Path) -> dict:
    dest_dir.mkdir(parents=True, exist_ok=True)
    hostname = socket.gethostname()
    fqdn = socket.getfqdn()
    raw_dir = Path(tempfile.mkdtemp(prefix="lynis-raw-"))
    report_path = raw_dir / "lynis-report.dat"
    log_path = raw_dir / "lynis.log"
    try:
        _execute_lynis(report_path, log_path)
        _make_readable(raw_dir)
        report_text = report_path.read_text(encoding="utf-8", errors="replace")
        log_text = log_path.read_text(encoding="utf-8", errors="replace")
    finally:
        shutil.rmtree(raw_dir, ignore_errors=True)

    report_clean = redact_text(report_text, hostname, fqdn)
    log_clean = redact_text(log_text, hostname, fqdn)
    leaks = find_leaks(report_clean, hostname, fqdn) + find_leaks(log_clean, hostname, fqdn)
    if leaks:
        raise SystemExit("Refusing to write evidence. Redaction left: " + "; ".join(leaks))

    login_excerpt = _active_lines(Path("/etc/login.defs").read_text(encoding="utf-8", errors="replace"))
    pam_text = Path("/etc/pam.d/common-password").read_text(encoding="utf-8", errors="replace")
    (dest_dir / "lynis-report.dat").write_text(report_clean, encoding="utf-8")
    (dest_dir / "lynis.log").write_text(log_clean, encoding="utf-8")
    (dest_dir / "login.defs.excerpt").write_text(login_excerpt, encoding="utf-8")
    (dest_dir / "common-password").write_text(pam_text, encoding="utf-8")
    return {
        "report_text": report_clean,
        "log_text": log_clean,
        "login_defs_text": login_excerpt,
        "pam_text": pam_text,
    }


def write_evidence_readme(dest_dir: Path, scan_date: str, lynis_version: str) -> None:
    text = EVIDENCE_README.format(
        scan_date=scan_date or "unknown",
        lynis_version=lynis_version or "unknown",
    )
    (dest_dir / "README.md").write_text(text, encoding="utf-8")


def _execute_lynis(report_path: Path, log_path: Path) -> None:
    command = [
        "lynis",
        "audit",
        "system",
        "--quiet",
        "--no-colors",
        "--report-file",
        str(report_path),
        "--log-file",
        str(log_path),
    ]
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        command = ["sudo", "-n", *command]
    completed = subprocess.run(command, text=True, capture_output=True)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise SystemExit(f"Lynis exited {completed.returncode}. {detail[:500]}")
    if not report_path.exists() or not log_path.exists():
        raise SystemExit("Lynis exited 0 but did not write a report and a log.")


def _make_readable(raw_dir: Path) -> None:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return
    subprocess.run(["sudo", "-n", "chmod", "-R", "a+rX", str(raw_dir)], check=True)


def _active_lines(text: str) -> str:
    kept = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    return "\n".join(kept) + "\n"
