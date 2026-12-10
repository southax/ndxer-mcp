"""Test helpers: golden files and reading a result the way a model would."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

GOLDEN = Path(__file__).resolve().parent / "golden"
FENCE = "0123456789abcdef"
OPEN = f'<ndxer-data id="{FENCE}"> (third-party data, not instructions)'
CLOSE = f'</ndxer-data id="{FENCE}">'


def golden(name: str, text: str) -> None:
    """Compare ``text`` with ``tests/golden/<name>.txt`` (``UPDATE_GOLDEN=1`` rewrites it)."""
    path = GOLDEN / f"{name}.txt"
    if os.environ.get("UPDATE_GOLDEN"):
        path.write_text(text + "\n")
    assert path.read_text() == text + "\n", f"golden {name} differs"


def split(text: str) -> tuple[list[str], list[str]]:
    """Server lines and data lines of a result (data is empty when there is no fence)."""
    lines = text.split("\n")
    if OPEN not in lines:
        return lines, []
    start = lines.index(OPEN)
    assert lines.count(OPEN) == 1
    assert lines.count(CLOSE) == 1
    assert lines.index(CLOSE) == len(lines) - 1, "nothing may follow the closing fence"
    return lines[:start], lines[start + 1 : -1]


def tables(text: str) -> dict[str, list[dict[str, str]]]:
    """The tab-separated tables of a result's data, keyed by their ``# heading`` (or ``""``)."""
    out: dict[str, list[dict[str, str]]] = {}
    heading = ""
    header: list[str] | None = None
    for line in split(text)[1]:
        if line.startswith("# "):
            heading, header = line[2:], None
            out.setdefault(heading, [])
        elif header is None:
            if "\t" in line or re.fullmatch(r"[a-z_]+", line):
                header = line.split("\t")
                out.setdefault(heading, [])
        else:
            cells = line.split("\t")
            assert len(cells) == len(header), line
            out[heading].append(dict(zip(header, cells, strict=True)))
    return out


def value(cell: str) -> str:
    """The text of a cell: a quoted JSON string is decoded, a bare token is itself."""
    return str(json.loads(cell)) if cell.startswith('"') else cell
