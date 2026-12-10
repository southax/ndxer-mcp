"""Error table and redaction."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from conftest import CANARY
from ndxer_mcp.errors import (
    API_ERROR_CODES,
    API_KEYS_URL,
    CLIENT_ERROR_CODES,
    CONTACT,
    FIRST_RUN,
    PRICING_URL,
    NdxerError,
    redact,
)

CONTRACT = Path(__file__).resolve().parent.parent / "contract" / "llms-full.txt"


def contract_codes() -> list[str]:
    rows = re.findall(r"^\| \d{3} \| `([a-z_]+)` \|", CONTRACT.read_text(), flags=re.M)
    return rows


def test_contract_lists_sixteen_codes() -> None:
    assert len(contract_codes()) == 16


@pytest.mark.parametrize("code", contract_codes())
def test_every_api_code_has_a_message(code: str) -> None:
    assert code in API_ERROR_CODES
    err = NdxerError(code, status=400, request_id="req_123", api_message="the API's words")
    text = err.model_text()
    assert str(err) == text
    assert text.endswith("request_id=req_123")
    assert re.search(r"\w\. \w", text), text  # what happened. what to do.
    assert len(text.split(". ")) >= 2


def test_table_has_no_extra_api_codes() -> None:
    assert sorted(API_ERROR_CODES) == sorted(contract_codes())


@pytest.mark.parametrize("code", CLIENT_ERROR_CODES)
def test_every_client_kind_has_a_message(code: str) -> None:
    text = NdxerError(code, detail="some detail", budget=45).model_text()
    assert "request_id=none" in text
    assert "{" not in text


def test_human_action_messages_carry_urls() -> None:
    assert API_KEYS_URL in NdxerError("unauthenticated").model_text()
    assert CONTACT in NdxerError("suspended").model_text()
    assert PRICING_URL in NdxerError("quota_exceeded", api_message="x").model_text()
    for code in ("forbidden", "email_unverified"):
        assert "https://ndxer.com/" in NdxerError(code).model_text()


def test_quota_exceeded_keeps_the_api_message() -> None:
    msg = "All 1000 units of this period are used; the period ends on 2027-01-01."
    text = NdxerError("quota_exceeded", status=403, api_message=msg, request_id="r1").model_text()
    assert msg.rstrip(".") in text
    assert PRICING_URL in text


def test_invalid_cursor_says_start_again() -> None:
    assert "original tool" in NdxerError("invalid_cursor").model_text()


def test_no_key_is_the_first_run_text() -> None:
    text = NdxerError("no_key").model_text()
    assert FIRST_RUN in text
    assert API_KEYS_URL in text
    assert "~/.ndxer.env" in text
    assert "NDXER_API_KEY=" in text
    assert "chat" in text


def test_retry_in_seconds() -> None:
    text = NdxerError("rate_limited", status=429, retry_after=60).model_text()
    assert "Retry in 60 s" in text
    assert "costs nothing" in text


def test_unknown_code_falls_back_to_http_error() -> None:
    text = NdxerError("something_new", status=418).model_text()
    assert "418" in text


def test_secrets_never_survive_in_details() -> None:
    err = NdxerError(
        "network_error",
        detail=f"Authorization: Bearer {CANARY} at https://user:pw@api.ndxer.com/",
        api_message=f"key {CANARY}",
        secrets=[CANARY],
    )
    for text in (err.model_text(), str(err), repr(err), err.detail or "", err.api_message or ""):
        assert CANARY not in text
        assert "pw@" not in text


def test_redact_helper() -> None:
    assert "abc123" not in redact("token abc123 here", "abc123")
    assert "ndx_live_abcdefgh" not in redact("k=ndx_live_abcdefgh")
    assert redact("Bearer sk-1234") == "Bearer [redacted]"
    assert redact("https://u:p@host/x") == "https://[redacted]@host/x"
    assert redact("plain text") == "plain text"
    assert redact("x", "") == "x"


def test_long_details_are_cut_and_single_line() -> None:
    err = NdxerError("invalid_input", api_message="a\nb " + "z" * 1000)
    assert "\n" not in err.model_text()
    assert len(err.api_message or "") <= 300


def test_not_found_covers_a_wrong_investigation_id() -> None:
    text = NdxerError("not_found", status=404, request_id="req_1").model_text()
    assert "list_investigations" in text
    assert "no investigation with this id for this account" in text
    assert "fault in ndxer-mcp" not in text
    assert "report the request_id" in text


def test_untrusted_error_text_is_escaped_like_data_cells() -> None:
    nasty = "a\x1b[31m b\u202ec\u200bd\U000e0041e\ufe0f"
    err = NdxerError("invalid_input", api_message=nasty, detail=nasty)
    for value in (err.api_message, err.detail, err.model_text()):
        assert value is not None
        assert all(ch.isprintable() for ch in value), value
    assert "\\u001b" in (err.api_message or "")
    assert "\\u202e" in (err.api_message or "")
    assert "\\u200b" in (err.api_message or "")
    assert "\\ud83d" not in (err.api_message or "")
    assert (err.api_message or "").count("\\udb40") == 1  # tag character, as a surrogate pair


def test_error_escaping_is_the_render_escaping() -> None:
    from ndxer_mcp import render, safetext

    assert render.scrub is safetext.scrub


@pytest.mark.parametrize("bad", ["req 1", "req\n1", "x" * 65, "", "r\u202e1", "a/b", "\x1b[0m"])
def test_odd_request_ids_are_omitted(bad: str) -> None:
    err = NdxerError("not_found", request_id=bad)
    assert err.request_id is None
    assert err.model_text().endswith("request_id=none")


@pytest.mark.parametrize("good", ["req_123", "a.b:c-d_E", "x" * 64])
def test_plain_request_ids_are_kept(good: str) -> None:
    assert NdxerError("not_found", request_id=good).model_text().endswith(f"request_id={good}")


def test_possibly_charged_errors_do_not_say_a_failure_costs_nothing() -> None:
    for code in ("bad_response", "network_error", "response_too_large"):
        text = NdxerError(code, status=200, detail="x", possibly_charged=True).model_text()
        assert "costs nothing" not in text
        assert "may have been charged" in text
        assert "within the hour is free" in text
    assert "costs nothing" in NdxerError("bad_response", status=502).model_text()
