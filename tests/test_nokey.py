"""with no usable key every tool answers with one clear instruction; --check."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from pathlib import Path
from typing import Any

import httpx
import pytest

from conftest import CANARY, FakeApi, Rig, me_response
from ndxer_mcp.__main__ import main
from ndxer_mcp.errors import FIRST_RUN

OpenRig = Callable[..., AbstractAsyncContextManager[Rig]]

CALLS: dict[str, dict[str, Any]] = {
    "account_usage": {},
    "dns_records": {"names": ["example.com"]},
    "list_subdomains": {"domain": "example.com"},
    "related_domains": {"seed": "example.com"},
    "expand_signal": {"signal": "s1"},
    "same_name_domains": {"domain": "example.com"},
    "reverse_ip": {"address": "203.0.113.7"},
    "who_uses_host": {"host": "ns1.example.com", "rtype": "NS"},
    "search_txt": {"text": "abc"},
    "list_investigations": {},
    "get_investigation": {"id": "11111111-2222-3333-4444-555555555555"},
    "next_page": {"cursor": "c1"},
}


async def test_every_tool_answers_with_the_first_run_text(open_rig: OpenRig) -> None:
    async with open_rig(key=False) as rig:
        assert len((await rig.mcp.list_tools()).tools) == 12
        assert set(CALLS) == {t.name for t in (await rig.mcp.list_tools()).tools}
        for tool, args in CALLS.items():
            text = await rig.fail(tool, **args)
            assert "https://ndxer.com/app/api-keys/" in text
            assert "~/.ndxer.env" in text
            assert "NDXER_API_KEY=" in text
            assert "reconnect" in text
            assert "Never paste the key into the chat" in text
        assert rig.api.requests == []


async def test_a_refused_key_says_why_for_every_tool(open_rig: OpenRig, home: Path) -> None:
    env = home / ".ndxer.env"
    env.write_text("NDXER_API_KEY=not-a-key\n")
    env.chmod(0o600)
    async with open_rig(key=False) as rig:
        for tool, args in CALLS.items():
            text = await rig.fail(tool, **args)
            assert ".ndxer.env" in text
            assert "not-a-key" not in text
            assert "https://ndxer.com/app/api-keys/" in text
        assert rig.api.requests == []


# -- ndxer-mcp --check -----------------------------------------------------------------------------


def run_check(
    home: Path,
    capsys: pytest.CaptureFixture[str],
    environ: dict[str, str],
    api: FakeApi | None = None,
) -> tuple[int, str, str]:
    code = main(
        ["--check"], environ=environ, home=home, transport=httpx.MockTransport(api) if api else None
    )
    out = capsys.readouterr()
    return code, out.out, out.err


def test_check_with_a_good_key(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = FakeApi()
    api.reply("/v1/me/", me_response("team", 4321))
    code, out, err = run_check(home, capsys, {"NDXER_API_KEY": CANARY}, api)
    assert code == 0
    assert err == ""
    assert "key source: environment" in out
    assert "key prefix: ndx_live_TEST" in out
    assert "plan: team" in out
    assert "units left: 4321 of 100" in out
    assert "period ends: 2027-01-01" in out
    assert CANARY not in out


def test_check_with_the_key_in_the_file_and_a_notice(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = home / ".ndxer.env"
    env.write_text(f"NDXER_API_KEY={CANARY}\n")
    env.chmod(0o644)
    api = FakeApi()
    api.reply("/v1/me/", me_response())
    code, out, _ = run_check(home, capsys, {}, api)
    assert code == 0
    assert f"key source: {env}" in out
    assert "notice:" in out
    assert CANARY not in out


def test_check_with_no_key(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run_check(home, capsys, {})
    assert code == 1
    assert out == ""
    assert err.strip() == FIRST_RUN


def test_check_with_a_refused_key_file(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    env = home / ".ndxer.env"
    env.write_text(f"NDXER_API_KEY={CANARY}\n")
    env.chmod(0o666)  # writable by others: refused
    code, out, err = run_check(home, capsys, {})
    assert code == 1
    assert out == ""
    assert ".ndxer.env" in err
    assert CANARY not in err
    assert "request_id" not in err


def test_check_when_the_api_refuses_the_key(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = FakeApi()
    api.reply(
        "/v1/me/", (401, {"error": {"code": "unauthenticated", "message": "x", "request_id": "r1"}})
    )
    code, out, err = run_check(home, capsys, {"NDXER_API_KEY": CANARY}, api)
    assert code == 1
    assert out == ""
    assert "request_id=r1" in err
    assert CANARY not in err


def test_a_configuration_error_is_one_line_on_stderr(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for args in (["--check"], []):
        code = main(args, environ={"NDXER_API_URL": "https://evil.example.com"}, home=home)
        err = capsys.readouterr().err
        assert code == 2
        assert err.startswith("ndxer-mcp: configuration error:")
        assert err.count("\n") == 1
        assert "evil.example.com" not in err


def test_serve_builds_the_server_and_runs_stdio(
    home: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    from mcp.server.mcpserver import MCPServer

    ran: list[str] = []
    monkeypatch.setattr(MCPServer, "run", lambda self, transport="stdio": ran.append(transport))
    code = main([], environ={"NDXER_API_KEY": CANARY}, home=home)
    assert code == 0
    assert ran == ["stdio"]
    for name in ("httpx", "httpcore", "mcp"):
        assert logging.getLogger(name).level == logging.WARNING
    assert all(CANARY not in r.getMessage() for r in caplog.records)
