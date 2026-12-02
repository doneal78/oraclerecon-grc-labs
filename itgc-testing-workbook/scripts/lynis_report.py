"""Parse a Lynis report.dat file.

Lynis writes one key=value pair per line. Keys that end in [] repeat.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class LynisReport:
    values: dict[str, str] = field(default_factory=dict)
    lists: dict[str, list[str]] = field(default_factory=dict)

    def get(self, key: str, default: str = "") -> str:
        return self.values.get(key, default)

    def items(self, key: str) -> list[str]:
        return list(self.lists.get(key, []))

    def record_ids(self, key: str) -> list[str]:
        """Return the test id in front of each warning[] or suggestion[] value."""
        found = []
        for item in self.items(key):
            found.append(item.split("|", 1)[0])
        return found

    def tests_executed(self) -> set[str]:
        raw = self.get("tests_executed")
        if not raw:
            return set()
        return {part for part in raw.split("|") if part}


def parse_report(text: str) -> LynisReport:
    report = LynisReport()
    for line in text.splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.endswith("[]"):
            report.lists.setdefault(key[:-2], []).append(value)
        else:
            report.values[key] = value
    return report


def load_report(path: Path) -> LynisReport:
    return parse_report(path.read_text(encoding="utf-8", errors="replace"))
