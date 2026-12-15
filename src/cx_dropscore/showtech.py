"""Split an AOS-CX showtech.txt into per-command sections."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_SECTION_RE = re.compile(
    r"^\*{10,}[ \t]*\nCommand : (?P<cmd>.+?)[ \t]*\n\*{10,}[ \t]*\n", re.MULTILINE
)
_FEATURE_LINE_RE = re.compile(r"^(={10,}|\[(Begin|End)\] Feature .*)[ \t]*$", re.MULTILINE)
_ALREADY_RE = re.compile(r"^Command \[.*\] already executed")
_EXECUTED_RE = re.compile(r"^Show Tech executed on (.+?)\s*$", re.MULTILINE)

DIAGDUMP_FEATURES = ("pmd",)


@dataclass
class ShowTech:
    sections: dict[str, str]
    executed_on: str | None = None
    source: str = ""
    diagdumps: dict[str, str] = field(default_factory=dict)

    def get(self, command: str) -> str:
        return self.sections.get(command, "")


def parse_showtech(text: str, source: str = "") -> ShowTech:
    text = text.replace("\r\n", "\n")
    sections: dict[str, str] = {}
    matches = list(_SECTION_RE.finditer(text))
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = _FEATURE_LINE_RE.sub("", text[m.end() : end]).strip("\n")
        if _ALREADY_RE.match(body):
            continue
        sections.setdefault(m.group("cmd"), body)
    executed = _EXECUTED_RE.search(text)
    return ShowTech(sections, executed.group(1) if executed else None, source)


def load_showtech(path: Path) -> ShowTech:
    """Accept a showtech.txt file or a support-files directory that contains one.

    Feature diag-dumps are read from the sibling feature/<name>/diagdump.txt when present.
    """
    if path.is_dir():
        path = path / "showtech.txt"
    if not path.is_file():
        raise FileNotFoundError(f"showtech file not found: {path}")
    st = parse_showtech(path.read_text(encoding="utf-8", errors="replace"), str(path))
    for feature in DIAGDUMP_FEATURES:
        dump = path.parent / "feature" / feature / "diagdump.txt"
        if dump.is_file():
            st.diagdumps[feature] = dump.read_text(encoding="utf-8", errors="replace")
    return st
