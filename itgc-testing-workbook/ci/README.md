# Where the workflow lives

GitHub Actions only runs workflow files stored at `.github/workflows/` in the repo root. A copy inside this folder would sit there and never start.

The workflow that runs this lab is [`.github/workflows/itgc-testing-workbook.yml`](../../.github/workflows/itgc-testing-workbook.yml). It checks out the repo, installs Lynis on the ephemeral `ubuntu-latest` runner, and runs `scripts/run_automated_tests.py`. The script scans the runner it is executing on. It has no argument for a remote host.

A failed control is a test result. The job stays green when both controls are scored. It goes red when Lynis does not write a report, or when the redaction check refuses to save the output.
