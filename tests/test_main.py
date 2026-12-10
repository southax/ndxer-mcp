"""The minimal entry point."""

from __future__ import annotations

import pytest

from ndxer_mcp import __version__
from ndxer_mcp.__main__ import main


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == 0
    assert capsys.readouterr().out == f"ndxer-mcp {__version__}\n"
    assert __version__ == "0.1.0"


def test_usage(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--bogus"]) == 2
    assert "usage" in capsys.readouterr().err
