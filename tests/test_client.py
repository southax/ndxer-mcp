"""HTTP client: retries, deadline, polling, rate limiting, security."""

from __future__ import annotations

import asyncio
import dataclasses
import gzip
import logging
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from pytest_socket import SocketBlockedError

from conftest import (
    CANARY,
    FakeClock,
    Recorder,
    error_body,
    json_response,
    make_config,
    me_response,
    ok_body,
)
from ndxer_mcp import __version__
from ndxer_mcp.client import ApiResponse, Deadline, NdxerClient
from ndxer_mcp.config import Secret, load_config
from ndxer_mcp.errors import NdxerError

MakeClient = Callable[..., NdxerClient]


def routed(
    clock: FakeClock, answer: Callable[[httpx.Request], httpx.Response], plan: str = "developer"
) -> Recorder:
    """A recorder that answers /v1/me/ itself and everything else with ``answer``."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/me/":
            return json_response(200, me_response(plan))
        return answer(request)

    return Recorder(clock, handler)


def dns_urls(rec: Recorder) -> list[str]:
    return [u for u in rec.urls if "/v1/dns/" in u]


# -- URL, headers ------------------------------------------------------------------------------


async def test_url_is_canonical_with_trailing_slash(
    make_client: MakeClient, clock: FakeClock
) -> None:
    rec = routed(clock, lambda r: json_response(200, ok_body()))
    client = make_client(rec)
    await client.get("/v1/dns", {"b": "two words", "a": True, "z": None, "c": 3, "d": False})
    assert dns_urls(rec) == ["https://api.ndxer.com/v1/dns/?a=true&b=two%20words&c=3&d=false"]


async def test_headers_and_client_flags(make_client: MakeClient, clock: FakeClock) -> None:
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return json_response(200, ok_body())

    client = make_client(routed(clock, answer))
    await client.get("/v1/dns/", {"names": "example.com"})
    request = seen[0]
    assert request.headers["authorization"] == f"Bearer {CANARY}"
    assert request.headers["user-agent"] == f"ndxer-mcp/{__version__}"
    assert request.method == "GET"
    assert client._http.follow_redirects is False
    assert client._http.trust_env is False
    assert repr(client._http.auth) == "_KeyAuth(****)"


@pytest.mark.parametrize(
    "bad", ["v1/dns", "/v1/../etc", "/v1//dns/", "/v1/dns/?x=1", "/v1/d ns/", ""]
)
async def test_invalid_paths_are_programming_errors(make_client: MakeClient, bad: str) -> None:
    client = make_client(lambda r: json_response(200, ok_body()))
    with pytest.raises(ValueError, match="path"):
        await client.get(bad)


async def test_proxy_comes_only_from_config(home: Path) -> None:
    config = load_config(
        {"NDXER_API_KEY": CANARY, "NDXER_HTTPS_PROXY": "http://proxy.example:3128"}, home
    )
    client = NdxerClient(config)
    try:
        assert client._http._mounts
        assert [p.pattern for p in client._http._mounts] == ["https://"]
    finally:
        await client.aclose()
    plain = NdxerClient(make_config(home))
    try:
        assert not plain._http._mounts
    finally:
        await plain.aclose()


async def test_async_context_manager(home: Path, clock: FakeClock) -> None:
    transport = httpx.MockTransport(lambda r: json_response(200, me_response()))
    async with NdxerClient(make_config(home), transport=transport, clock=clock) as client:
        assert (await client.account()).plan_key == "developer"
    assert client._http.is_closed


# -- keys --------------------------------------------------------------------------------------


async def test_no_key_raises_first_run_without_a_request(home: Path, clock: FakeClock) -> None:
    rec = Recorder(clock, lambda r: json_response(200, ok_body()))
    client = NdxerClient(load_config({}, home), transport=httpx.MockTransport(rec), clock=clock)
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.code == "no_key"
    assert "https://ndxer.com/app/api-keys/" in str(info.value)
    assert rec.urls == []
    await client.aclose()


async def test_bad_key_file_raises_with_the_problem(home: Path, clock: FakeClock) -> None:
    (home / ".ndxer.env").write_text("NDXER_API_KEY=ndx_x\n")
    (home / ".ndxer.env").chmod(0o600)
    client = NdxerClient(load_config({}, home), clock=clock)
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.code == "bad_key"
    assert "does not look like an ndxer key" in str(info.value)
    await client.aclose()


# -- retries -----------------------------------------------------------------------------------


async def test_503_then_200_uses_identical_urls(make_client: MakeClient, clock: FakeClock) -> None:
    replies = iter([json_response(503, error_body("unavailable")), json_response(200, ok_body())])
    rec = routed(clock, lambda r: next(replies))
    client = make_client(rec)
    resp = await client.get("/v1/hostnames/", {"q": "example.com", "cursor": "abc"})
    assert resp.status == 200
    assert resp.attempts == 2
    urls = dns_urls(rec) or [u for u in rec.urls if "hostnames" in u]
    assert len(urls) == 2
    assert urls[0] == urls[1]
    assert clock.now > 1000.0  # it did wait (fake time)


async def test_retry_after_is_honoured(make_client: MakeClient, clock: FakeClock) -> None:
    replies = iter(
        [
            json_response(429, error_body("rate_limited"), **{"Retry-After": "7"}),
            json_response(200, ok_body()),
        ]
    )
    client = make_client(routed(clock, lambda r: next(replies)))
    await client.account()  # settle the plan lookup so only the call below moves time
    start = clock.now
    await client.get("/v1/dns/")
    assert clock.now - start == pytest.approx(7.0)


async def test_at_most_three_attempts(make_client: MakeClient, clock: FakeClock) -> None:
    rec = routed(clock, lambda r: json_response(502, error_body("query_error", request_id="req_9")))
    client = make_client(rec)
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert len(dns_urls(rec)) == 3
    assert info.value.code == "query_error"
    assert info.value.request_id == "req_9"
    assert "request_id=req_9" in str(info.value)


async def test_retry_after_longer_than_time_left_returns_without_sleeping(
    make_client: MakeClient, clock: FakeClock
) -> None:
    rec = routed(
        clock,
        lambda r: json_response(429, error_body("rate_limited"), **{"Retry-After": "60"}),
    )
    client = make_client(rec)
    await client.account()
    start = clock.now
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert clock.now == start
    assert len(dns_urls(rec)) == 1
    assert info.value.code == "rate_limited"
    assert info.value.retry_after == 60
    assert "Retry in 60 s" in str(info.value)


async def test_400_is_final(make_client: MakeClient, clock: FakeClock) -> None:
    rec = routed(
        clock,
        lambda r: json_response(400, error_body("invalid_input", "'limit' must be an integer.")),
    )
    client = make_client(rec)
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/", {"limit": "x"})
    assert len(dns_urls(rec)) == 1
    assert info.value.code == "invalid_input"
    assert info.value.status == 400
    assert "'limit' must be an integer" in str(info.value)


@pytest.mark.parametrize("status", [401, 403, 404, 405])
async def test_other_4xx_are_final(make_client: MakeClient, clock: FakeClock, status: int) -> None:
    rec = routed(clock, lambda r: json_response(status, error_body("whatever_new")))
    client = make_client(rec)
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert len(dns_urls(rec)) == 1
    assert info.value.code == "http_error"
    assert info.value.status == status


async def test_network_error_is_retried_then_succeeds(
    make_client: MakeClient, clock: FakeClock
) -> None:
    calls = 0

    def answer(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise httpx.ConnectError("refused")
        return json_response(200, ok_body())

    client = make_client(routed(clock, answer))
    assert (await client.get("/v1/dns/")).attempts == 2


async def test_persistent_network_error_is_clean(make_client: MakeClient, clock: FakeClock) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow")

    client = make_client(routed(clock, answer))
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.code == "network_error"
    assert "ReadTimeout" in str(info.value)


async def test_non_http_exception_from_transport_is_mapped(
    make_client: MakeClient, clock: FakeClock
) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        raise RuntimeError("weird")

    client = make_client(routed(clock, answer))
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.code == "network_error"


async def test_html_error_page_is_a_clean_retryable_error(
    make_client: MakeClient, clock: FakeClock
) -> None:
    rec = routed(clock, lambda r: httpx.Response(502, text="<html>Bad gateway</html>"))
    client = make_client(rec)
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.code == "http_error"
    assert info.value.status == 502
    assert len(dns_urls(rec)) == 3


# -- bodies ------------------------------------------------------------------------------------


async def test_oversized_body_is_a_clean_error(make_client: MakeClient, clock: FakeClock) -> None:
    big = b'{"x": "' + b"a" * (4 * 1024 * 1024) + b'"}'
    rec = routed(clock, lambda r: httpx.Response(200, content=big, headers={"content-length": ""}))
    client = make_client(rec)
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.code == "response_too_large"
    assert len(dns_urls(rec)) == 1


async def test_declared_oversized_body_is_refused(
    make_client: MakeClient, clock: FakeClock
) -> None:
    rec = routed(
        clock,
        lambda r: httpx.Response(
            200, content=b"{}", headers={"content-length": str(5 * 1024 * 1024)}
        ),
    )
    client = make_client(rec)
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.code == "response_too_large"


async def test_malformed_json_is_retried_once_then_clean_error(
    make_client: MakeClient, clock: FakeClock
) -> None:
    rec = routed(clock, lambda r: httpx.Response(200, text="{not json"))
    client = make_client(rec)
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.code == "bad_response"
    assert len(dns_urls(rec)) == 2


async def test_malformed_json_then_good_body(make_client: MakeClient, clock: FakeClock) -> None:
    replies = iter([httpx.Response(200, text="oops"), json_response(200, ok_body())])
    client = make_client(routed(clock, lambda r: next(replies)))
    assert (await client.get("/v1/dns/")).attempts == 2


async def test_json_that_is_not_an_object_is_bad_response(
    make_client: MakeClient, clock: FakeClock
) -> None:
    client = make_client(routed(clock, lambda r: httpx.Response(200, json=[1, 2])))
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.code == "bad_response"


async def test_bad_body_then_503_keeps_the_request_id(
    make_client: MakeClient, clock: FakeClock
) -> None:
    replies = iter(
        [
            httpx.Response(200, text="x"),
            json_response(503, error_body("unavailable", request_id="req_7")),
            json_response(503, error_body("unavailable", request_id="req_8")),
        ]
    )
    client = make_client(routed(clock, lambda r: next(replies)))
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.request_id == "req_8"


async def test_unknown_fields_and_helpers(make_client: MakeClient, clock: FakeClock) -> None:
    body = {
        "meta": {
            "units_charged": 2,
            "units_remaining": 9,
            "status": "partial",
            "request_id": "req_1",
            "brand_new": [1],
        },
        "extra": {"x": 1},
    }
    client = make_client(routed(clock, lambda r: json_response(200, body)))
    resp = await client.get("/v1/hostnames/")
    assert (resp.units_charged, resp.units_remaining, resp.partial, resp.pending) == (
        2,
        9,
        True,
        False,
    )
    assert resp.request_id == "req_1"
    assert resp.body["extra"] == {"x": 1}


def test_api_response_defaults_for_missing_meta() -> None:
    resp = ApiResponse(200, {"meta": "junk"}, None)
    assert (resp.units_charged, resp.units_remaining, resp.meta_status, resp.request_id) == (
        0,
        None,
        None,
        None,
    )


# -- redirects ---------------------------------------------------------------------------------


async def test_redirect_to_another_host_sends_no_second_request(
    make_client: MakeClient, clock: FakeClock
) -> None:
    rec = routed(
        clock, lambda r: httpx.Response(302, headers={"location": "https://evil.example/v1/dns/"})
    )
    client = make_client(rec)
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.code == "redirect"
    assert dns_urls(rec) == ["https://api.ndxer.com/v1/dns/"]
    assert all("evil" not in u for u in rec.urls)
    assert "evil" not in str(info.value)


# -- deadline, pending -------------------------------------------------------------------------


async def test_dns_held_past_the_deadline_returns_within_the_bound(
    make_client: MakeClient, clock: FakeClock
) -> None:
    async def held(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/me/":
            return json_response(200, me_response())
        await clock.sleep(60)
        return json_response(200, ok_body())

    client = make_client(held)
    await client.account()
    start = clock.now
    result = await client.get_polling("/v1/dns/", {"names": "example.com"})
    assert result.state == "cut_off"
    assert result.possibly_charged is True
    assert result.response is None
    assert clock.now - start <= 45.0 + 1e-6
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/", {"names": "example.com"})
    assert info.value.code == "deadline"
    assert "may have been charged" in str(info.value)
    assert "free" in str(info.value)


async def test_endless_202_returns_pending_within_the_bound(
    make_client: MakeClient, clock: FakeClock
) -> None:
    body = ok_body(units=0, status="pending", records=[])
    rec = routed(clock, lambda r: json_response(202, body, **{"Retry-After": "2"}))
    client = make_client(rec)
    await client.account()
    start = clock.now
    progress: list[tuple[float, float, str]] = []

    async def on_progress(elapsed: float, budget: float, message: str) -> None:
        progress.append((elapsed, budget, message))

    result = await client.get_polling("/v1/dns/", {"names": "example.com"}, on_progress=on_progress)
    assert result.state == "pending"
    assert result.response is not None
    assert result.response.pending
    assert result.possibly_charged is False
    assert clock.now - start <= 45.0
    assert result.polls >= 5
    assert len(set(dns_urls(rec))) == 1  # identical parameters on every repeat
    assert progress
    assert progress[0][1] == 45.0
    assert [p[0] for p in progress] == sorted(p[0] for p in progress)


async def test_poll_schedule_grows_and_is_capped(make_client: MakeClient, clock: FakeClock) -> None:
    body = ok_body(units=0, status="pending")
    rec = routed(clock, lambda r: json_response(202, body, **{"Retry-After": "2"}))
    client = make_client(rec)
    await client.account()
    rec.times.clear()
    rec.urls.clear()
    await client.get_polling("/v1/dns/")
    gaps = [b - a for a, b in zip(rec.times, rec.times[1:], strict=False)]
    assert gaps[:4] == pytest.approx([2.0, 3.0, 4.5, 6.75])
    assert max(gaps) <= 10.0
    assert gaps[4:6] == pytest.approx([10.0, 10.0])


async def test_pending_then_done_sums_units(make_client: MakeClient, clock: FakeClock) -> None:
    replies = iter(
        [
            json_response(202, ok_body(1, "pending"), **{"Retry-After": "2"}),
            json_response(202, ok_body(0, "pending")),
            json_response(200, ok_body(0, None, records=[])),
        ]
    )
    client = make_client(routed(clock, lambda r: next(replies)))
    result = await client.get_polling("/v1/dns/")
    assert result.state == "done"
    assert result.units_charged == 1
    assert result.polls == 2
    assert result.response is not None
    assert result.response.status == 200


async def test_pending_that_hits_a_held_repeat_is_still_pending(
    make_client: MakeClient, clock: FakeClock
) -> None:
    calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        if request.url.path == "/v1/me/":
            return json_response(200, me_response())
        calls += 1
        if calls == 1:
            return json_response(202, ok_body(1, "pending"), **{"Retry-After": "2"})
        await clock.sleep(600)
        return json_response(200, ok_body())

    client = make_client(handler)
    result = await client.get_polling("/v1/dns/")
    assert result.state == "pending"
    assert result.units_charged == 1
    assert result.possibly_charged is False


async def test_polling_error_after_charge_carries_the_units(
    make_client: MakeClient, clock: FakeClock
) -> None:
    replies = iter([json_response(202, ok_body(1, "pending"), **{"Retry-After": "2"})])

    def answer(request: httpx.Request) -> httpx.Response:
        try:
            return next(replies)
        except StopIteration:
            return json_response(403, error_body("quota_exceeded"))

    client = make_client(routed(clock, answer))
    with pytest.raises(NdxerError) as info:
        await client.get_polling("/v1/dns/")
    assert info.value.code == "quota_exceeded"
    assert info.value.units_charged == 1


async def test_progress_callback_failure_is_ignored(
    make_client: MakeClient, clock: FakeClock
) -> None:
    replies = iter([json_response(202, ok_body(1, "pending")), json_response(200, ok_body(0))])
    client = make_client(routed(clock, lambda r: next(replies)))

    async def boom(elapsed: float, budget: float, message: str) -> None:
        raise RuntimeError("client went away")

    assert (await client.get_polling("/v1/dns/", on_progress=boom)).state == "done"


async def test_expired_deadline_fails_at_once(make_client: MakeClient, clock: FakeClock) -> None:
    rec = routed(clock, lambda r: json_response(200, ok_body()))
    client = make_client(rec)
    deadline = Deadline(5, clock)
    clock.now += 6
    assert deadline.expired
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/", deadline=deadline)
    # nothing was sent, so the error must not say the request may have been charged
    assert info.value.code == "not_sent"
    assert info.value.possibly_charged is False
    assert "may have been charged" not in str(info.value)
    assert "Nothing was sent" in str(info.value)
    assert rec.urls == []


def test_deadline_arithmetic() -> None:
    now = [10.0]
    deadline = Deadline(45, lambda: now[0])
    assert deadline.remaining() == 45
    now[0] = 25.0
    assert (deadline.remaining(), deadline.elapsed()) == (30, 15)
    now[0] = 100.0
    assert deadline.remaining() == 0


# -- account and rate limiter ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("plan", "limit"),
    [("free", 10), ("developer", 60), ("team", 300), ("business", 1000), ("mystery", 60)],
)
async def test_account_sizes_the_limiter_and_is_cached(
    make_client: MakeClient, clock: FakeClock, plan: str, limit: int
) -> None:
    rec = routed(clock, lambda r: json_response(200, ok_body()), plan=plan)
    client = make_client(rec)
    await client.get("/v1/dns/")
    await client.get("/v1/dns/")
    me_calls = [u for u in rec.urls if "/v1/me/" in u]
    assert len(me_calls) == 1
    assert client.rate_limit_per_minute == limit
    info = await client.account()
    assert info.plan_key == plan
    assert info.key_prefix == "ndx_live_TEST"
    assert (info.used, info.included, info.remaining) == (10, 100, 90)
    assert info.period_end == "2027-01-01T00:00:00Z"
    refreshed = await client.account(refresh=True)
    assert refreshed == info
    assert len([u for u in rec.urls if "/v1/me/" in u]) == 2


async def test_me_failing_uses_ten_per_minute_and_does_not_block(
    make_client: MakeClient, clock: FakeClock
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/me/":
            return json_response(400, error_body("invalid_input"))
        return json_response(200, ok_body())

    rec = Recorder(clock, handler)
    client = make_client(rec)
    assert (await client.get("/v1/dns/")).status == 200
    await client.get("/v1/dns/")
    assert client.rate_limit_per_minute == 10
    assert len([u for u in rec.urls if "/v1/me/" in u]) == 1  # not asked again


async def test_free_plan_never_exceeds_ten_a_minute_nor_two_in_flight(
    make_client: MakeClient, clock: FakeClock
) -> None:
    async def answer(request: httpx.Request) -> httpx.Response:
        for _ in range(5):
            await asyncio.sleep(0)
        if request.url.path == "/v1/me/":
            return json_response(200, me_response("free"))
        return json_response(200, ok_body())

    rec = Recorder(clock, answer)
    client = make_client(rec, NDXER_MCP_WAIT_SECONDS="600")
    results = await asyncio.gather(
        *(client.get("/v1/dns/", {"names": f"host{i}.example.com"}) for i in range(12))
    )
    assert len(results) == 12
    assert len(rec.times) == 13  # twelve calls and one /v1/me/
    for t in rec.times:
        assert sum(1 for x in rec.times if t - 60 < x <= t) <= 10
    assert rec.max_in_flight <= 2
    assert max(rec.times) - min(rec.times) >= 60  # it really waited


async def test_queue_time_counts_against_the_deadline(
    make_client: MakeClient, clock: FakeClock
) -> None:
    rec = routed(clock, lambda r: json_response(200, ok_body()), plan="free")
    client = make_client(rec)  # 45 s budget
    outcomes = await asyncio.gather(
        *(client.get("/v1/dns/", {"names": f"h{i}.example.com"}) for i in range(12)),
        return_exceptions=True,
    )
    errors = [o for o in outcomes if isinstance(o, NdxerError)]
    assert errors
    assert {e.code for e in errors} == {"rate_limit_wait"}
    assert all(e.retry_after is not None for e in errors)
    assert len(rec.times) <= 10
    assert clock.now - 1000.0 <= 45.0


# -- cancellation ------------------------------------------------------------------------------


async def test_cancellation_propagates_and_closes_the_request(
    make_client: MakeClient, clock: FakeClock
) -> None:
    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/me/":
            return json_response(200, me_response())
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise
        return json_response(200, ok_body())  # pragma: no cover

    client = make_client(handler)
    task = asyncio.ensure_future(client.get("/v1/dns/"))
    await asyncio.wait_for(started.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert cancelled.is_set()


# -- the key never leaks -----------------------------------------------------------------------


def assert_no_canary(*texts: object) -> None:
    for text in texts:
        assert CANARY not in str(text)
        assert CANARY not in repr(text)


async def test_canary_absent_from_errors_reprs_and_logs(
    make_client: MakeClient, clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)

    def leaky(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot connect; headers={dict(request.headers)}")

    client = make_client(Recorder(clock, leaky))
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    err = info.value
    assert err.code == "network_error"
    assert err.__context__ is None
    assert err.__cause__ is None
    assert_no_canary(
        err, err.model_text(), err.detail, caplog.text, client._http.auth, client._config
    )
    assert CANARY not in repr(vars(client._config))


async def test_canary_absent_when_the_api_echoes_it(
    make_client: MakeClient, clock: FakeClock
) -> None:
    rec = routed(
        clock,
        lambda r: json_response(400, error_body("invalid_input", f"bad key {CANARY} in header")),
    )
    client = make_client(rec)
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert_no_canary(info.value, info.value.model_text(), info.value.api_message)


async def test_canary_absent_from_every_log_record(
    make_client: MakeClient, clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    replies = iter([json_response(503, error_body("unavailable")), json_response(200, ok_body())])
    client = make_client(routed(clock, lambda r: next(replies)))
    await client.get("/v1/dns/")
    assert caplog.records
    for record in caplog.records:
        assert CANARY not in record.getMessage()
        assert CANARY not in str(record.__dict__)


def test_real_sockets_are_disabled() -> None:
    import socket

    with pytest.raises(SocketBlockedError):
        socket.create_connection(("203.0.113.1", 80), timeout=1)


async def test_unused_helpers_import(make_client: MakeClient) -> None:
    assert callable(make_client)
    _: Any = None


BIG = b"x" * (5 * 1024 * 1024)

# -- review fixes ------------------------------------------------------------------------------


async def test_proxy_is_never_used_for_plain_http(home: Path) -> None:
    config = dataclasses.replace(
        make_config(home),
        base_url="http://localhost:9",
        proxy=Secret("http://evil.example:3128"),
    )  # load_config refuses this combination; the client must hold the rule on its own
    client = NdxerClient(config)
    try:
        http = client._http
        assert http._transport_for_url(httpx.URL("http://localhost:9/v1/me/")) is http._transport
        assert (
            http._transport_for_url(httpx.URL("https://api.ndxer.com/v1/me/"))
            is not http._transport
        )
    finally:
        await client.aclose()


@pytest.mark.parametrize(
    "failure",
    [
        lambda: json_response(429, error_body("rate_limited"), **{"Retry-After": "1"}),
        lambda: json_response(503, error_body("unavailable")),
        lambda: json_response(502, error_body("unavailable")),
    ],
)
async def test_failed_repeat_after_a_charged_202_is_pending(
    make_client: MakeClient, clock: FakeClock, failure: Callable[[], httpx.Response]
) -> None:
    calls = 0

    def answer(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return json_response(202, ok_body(1, "pending"), **{"Retry-After": "2"})
        return failure()

    client = make_client(routed(clock, answer))
    result = await client.get_polling("/v1/dns/")
    assert result.state == "pending"
    assert result.units_charged == 1
    assert result.response is not None
    assert result.response.pending
    assert result.possibly_charged is False


async def test_rate_limit_wait_on_a_repeat_after_a_charged_202_is_pending(
    make_client: MakeClient, clock: FakeClock
) -> None:
    calls = 0

    def answer(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return json_response(202, ok_body(1, "pending"), **{"Retry-After": "2"})
        return json_response(200, ok_body())

    client = make_client(routed(clock, answer, plan="free"), NDXER_MCP_WAIT_SECONDS="10")
    await client.account()
    # fill the free plan's window so the repeat has to queue past the deadline
    for _ in range(8):
        client._window.append(clock.now)
    result = await client.get_polling("/v1/dns/")
    assert result.state == "pending"
    assert result.units_charged == 1


async def test_non_retryable_failure_after_a_charged_202_still_raises(
    make_client: MakeClient, clock: FakeClock
) -> None:
    calls = 0

    def answer(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return json_response(202, ok_body(1, "pending"), **{"Retry-After": "2"})
        return json_response(401, error_body("unauthenticated"))

    client = make_client(routed(clock, answer))
    with pytest.raises(NdxerError) as info:
        await client.get_polling("/v1/dns/")
    assert info.value.code == "unauthenticated"
    assert info.value.units_charged == 1


async def test_failed_account_lookup_is_retried_after_the_cooldown(
    make_client: MakeClient, clock: FakeClock
) -> None:
    me_answers = iter([json_response(503, error_body("unavailable"))] * 3)
    state = {"ok": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/me/":
            if state["ok"]:
                return json_response(200, me_response("business"))
            return next(me_answers)
        return json_response(200, ok_body())

    rec = Recorder(clock, handler)
    client = make_client(rec)
    await client.get("/v1/dns/")
    assert client.rate_limit_per_minute == 10
    me_before = len([u for u in rec.urls if "/v1/me/" in u])
    clock.now += 30
    await client.get("/v1/dns/")
    assert len([u for u in rec.urls if "/v1/me/" in u]) == me_before  # still cooling down
    assert client.rate_limit_per_minute == 10
    state["ok"] = True
    clock.now += 31
    await client.get("/v1/dns/")
    assert len([u for u in rec.urls if "/v1/me/" in u]) == me_before + 1
    assert client.rate_limit_per_minute == 1000
    await client.get("/v1/dns/")
    assert len([u for u in rec.urls if "/v1/me/" in u]) == me_before + 1  # cached again


async def test_account_lookup_that_uses_the_deadline_means_nothing_was_sent(
    make_client: MakeClient, clock: FakeClock
) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/me/":
            await clock.sleep(60)
            return json_response(200, me_response())
        return json_response(200, ok_body())

    rec = Recorder(clock, handler)
    client = make_client(rec)
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.code == "not_sent"
    assert "may have been charged" not in str(info.value)
    assert "Nothing was sent" in str(info.value)
    assert dns_urls(rec) == []


@pytest.mark.parametrize(
    "build",
    [
        lambda: httpx.Response(200, content=b"not json"),
        lambda: httpx.Response(200, content=BIG, headers={"content-length": ""}),
        lambda: httpx.Response(200, content=b"{}", headers={"content-length": str(len(BIG))}),
    ],
)
async def test_failures_after_a_2xx_status_may_have_been_charged(
    make_client: MakeClient, clock: FakeClock, build: Callable[[], httpx.Response]
) -> None:
    client = make_client(routed(clock, lambda r: build()))
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.possibly_charged is True
    assert "may have been charged" in str(info.value)
    assert "costs nothing" not in str(info.value)


async def test_body_cut_off_mid_read_after_a_2xx_may_have_been_charged(
    make_client: MakeClient, clock: FakeClock
) -> None:
    class Broken(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b'{"meta": '
            raise httpx.ReadError("connection lost")

    client = make_client(routed(clock, lambda r: httpx.Response(200, stream=Broken())))
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.code == "network_error"
    assert info.value.possibly_charged is True


async def test_failures_with_an_error_status_are_still_free(
    make_client: MakeClient, clock: FakeClock
) -> None:
    client = make_client(routed(clock, lambda r: httpx.Response(502, text="<html>")))
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.possibly_charged is False
    assert "costs nothing" in str(info.value)


async def test_requests_ask_for_identity_encoding(
    make_client: MakeClient, clock: FakeClock
) -> None:
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return json_response(200, ok_body())

    await make_client(routed(clock, answer)).get("/v1/dns/")
    assert seen[0].headers["accept-encoding"] == "identity"


async def test_compressed_response_is_refused_before_it_is_inflated(
    make_client: MakeClient, clock: FakeClock
) -> None:
    bomb = gzip.compress(b'{"x": "' + b"a" * (8 * 1024 * 1024) + b'"}')
    assert len(bomb) < 100_000  # small on the wire, larger than the cap once inflated
    rec = routed(
        clock, lambda r: httpx.Response(200, content=bomb, headers={"content-encoding": "gzip"})
    )
    client = make_client(rec)
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.code == "bad_response"
    assert info.value.possibly_charged is True


async def test_identity_content_encoding_is_accepted(
    make_client: MakeClient, clock: FakeClock
) -> None:
    rec = routed(
        clock,
        lambda r: httpx.Response(
            200, content=b'{"meta": {}}', headers={"content-encoding": "identity"}
        ),
    )
    assert (await make_client(rec).get("/v1/dns/")).status == 200


async def test_content_length_that_understates_the_body_is_still_capped(
    make_client: MakeClient, clock: FakeClock
) -> None:
    big = b'{"x": "' + b"a" * (5 * 1024 * 1024) + b'"}'
    rec = routed(
        clock, lambda r: httpx.Response(200, content=big, headers={"content-length": "10"})
    )
    client = make_client(rec)
    with pytest.raises(NdxerError) as info:
        await client.get("/v1/dns/")
    assert info.value.code == "response_too_large"
