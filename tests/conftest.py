"""Shared fixtures: isolated environment, a canary key and a fake clock."""

from __future__ import annotations

import asyncio
import heapq
import inspect
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest

from ndxer_mcp.client import NdxerClient
from ndxer_mcp.config import Config, load_config

CANARY = "ndx_live_TESTTEST_" + "x" * 43
"""Shaped like a real key, obviously fake. It must never appear in any output."""


@pytest.fixture(autouse=True)
def _isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No NDXER_* variable, HOME in tmp_path. Sockets are disabled by pytest-socket (addopts)."""
    for name in list(os.environ):
        if name.startswith("NDXER_"):
            monkeypatch.delenv(name)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))


@pytest.fixture
def home(tmp_path: Path) -> Path:
    """The fake home directory."""
    return tmp_path / "home"


class FakeClock:
    """A monotonic clock whose ``sleep`` advances time without waiting.

    Sleepers are released in wake-time order, one at a time, after the other tasks have had a
    chance to run, so concurrent code sees a consistent timeline.
    """

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []
        self._heap: list[tuple[float, int, asyncio.Future[None]]] = []
        self._seq = 0

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._seq += 1
        heapq.heappush(self._heap, (self.now + max(0.0, seconds), self._seq, fut))
        try:
            while not fut.done():
                for _ in range(200):
                    await asyncio.sleep(0)
                if not fut.done():
                    self._release_one()
            await fut
        finally:
            if not fut.done():
                fut.cancel()

    def _release_one(self) -> None:
        while self._heap:
            wake, _, fut = heapq.heappop(self._heap)
            if fut.done():
                continue
            self.now = max(self.now, wake)
            fut.set_result(None)
            return


@pytest.fixture
def clock() -> FakeClock:
    """A fresh fake clock."""
    return FakeClock()


Handler = (
    Callable[[httpx.Request], httpx.Response]
    | Callable[[httpx.Request], Coroutine[None, None, httpx.Response]]
)
AnyHandler = Callable[[httpx.Request], httpx.Response | Awaitable[httpx.Response]]


def make_config(home: Path, **env: str) -> Config:
    """Config with the canary key unless NDXER_API_KEY is given."""
    environ = {"NDXER_API_KEY": CANARY, **env}
    return load_config(environ, home)


@pytest.fixture
async def make_client(home: Path, clock: FakeClock) -> AsyncIterator[Callable[..., NdxerClient]]:
    """Factory: ``client = make_client(handler, **env)``; every client is closed afterwards."""
    created: list[NdxerClient] = []

    def factory(handler: Handler, **env: str) -> NdxerClient:
        client = NdxerClient(
            make_config(home, **env),
            transport=httpx.MockTransport(handler),
            clock=clock,
            sleep=clock.sleep,
            rng=lambda: 0.5,
        )
        created.append(client)
        return client

    yield factory
    for client in created:
        await client.aclose()


def me_response(plan: str = "developer", remaining: int = 90) -> dict[str, Any]:
    """A ``/v1/me/`` body with documentation values."""
    return {
        "account_id": "acct_example",
        "email": "user@example.com",
        "plan_key": plan,
        "account_status": "active",
        "key_prefix": "ndx_live_TEST",
        "usage": {
            "period_start": "2026-12-01T00:00:00Z",
            "period_end": "2027-01-01T00:00:00Z",
            "used": 100 - remaining,
            "included": 100,
            "remaining": remaining,
        },
    }


def ok_body(units: int = 1, status: str | None = None, **extra: Any) -> dict[str, Any]:
    """A successful body with a ``meta`` object."""
    meta: dict[str, Any] = {"units_charged": units, "request_id": "req_ok", "status": status}
    return {"meta": meta, **extra}


def error_body(code: str, message: str = "msg", request_id: str = "req_err") -> dict[str, Any]:
    """The API's error envelope."""
    return {"error": {"code": code, "message": message, "request_id": request_id}}


class Recorder:
    """Wraps a handler and records every request it sees (url, time)."""

    def __init__(self, clock: FakeClock, handler: AnyHandler) -> None:
        self.clock = clock
        self.handler = handler
        self.urls: list[str] = []
        self.times: list[float] = []
        self.in_flight = 0
        self.max_in_flight = 0

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.urls.append(str(request.url))
        self.times.append(self.clock.now)
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            result = self.handler(request)
            if isinstance(result, httpx.Response):
                return result
            return await result
        finally:
            self.in_flight -= 1


def json_response(status: int, body: Mapping[str, Any], **headers: str) -> httpx.Response:
    """Build a JSON response."""
    return httpx.Response(status, json=dict(body), headers=headers)


# -- the MCP rig: a real server, an in-memory MCP client and the fake HTTP API ---------------

FENCE = "0123456789abcdef"


class FakeApi:
    """Routes ``/v1/`` paths to canned JSON and records every request."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self._routes: dict[str, list[Any]] = {}

    def reply(self, path: str, *replies: Any) -> None:
        """Queue replies for a path; the last one repeats. A reply is a dict (200), a
        ``(status, dict[, headers])`` tuple, an ``httpx.Response`` or a callable (sync or async)
        taking the request."""
        self._routes[path] = list(replies)

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        queue = self._routes.get(request.url.path)
        if not queue:
            return json_response(404, error_body("not_found"))
        item = queue.pop(0) if len(queue) > 1 else queue[0]
        if callable(item):
            item = item(request)
            if inspect.isawaitable(item):
                item = await item
        if isinstance(item, httpx.Response):
            return item
        if isinstance(item, tuple):
            status, body, *rest = item
            return json_response(status, body, **(rest[0] if rest else {}))
        return json_response(200, item)

    def calls(self, path: str) -> list[httpx.Request]:
        """Requests made to ``path``."""
        return [r for r in self.requests if r.url.path == path]

    @staticmethod
    def params(request: httpx.Request) -> dict[str, str]:
        """The decoded query string of a request."""
        return dict(request.url.params.items())

    @property
    def paid_paths(self) -> list[str]:
        """Paths requested, ``/v1/me/`` excluded."""
        return [r.url.path for r in self.requests if r.url.path != "/v1/me/"]


class Rig:
    """One server driven through the SDK's in-memory client."""

    def __init__(
        self, api: FakeApi, mcp: Any, config: Config, clock: FakeClock, server: Any
    ) -> None:
        self.api = api
        self.mcp = mcp
        self.config = config
        self.clock = clock
        self.server = server

    async def raw(self, tool: str, **args: Any) -> Any:
        """The SDK's ``CallToolResult``."""
        return await self.mcp.call_tool(tool, args)

    async def call(self, tool: str, **args: Any) -> str:
        """Call a tool that must succeed; return its text."""
        result = await self.raw(tool, **args)
        text = "".join(c.text for c in result.content)
        assert not result.is_error, text
        return text

    async def fail(self, tool: str, **args: Any) -> str:
        """Call a tool that must fail; return the error text the model would see."""
        result = await self.raw(tool, **args)
        text = "".join(c.text for c in result.content)
        assert result.is_error, text
        return text


@pytest.fixture
def open_rig(home: Path, clock: FakeClock) -> Callable[..., AbstractAsyncContextManager[Rig]]:
    """``async with open_rig(key=True, me=None, **env) as rig:`` (the client must be entered and
    left in the test's own task, so this is a context manager, not a fixture generator)."""

    @asynccontextmanager
    async def opener(
        *, key: bool = True, me: dict[str, Any] | None = None, **env: str
    ) -> AsyncIterator[Rig]:
        from mcp.client import Client

        from ndxer_mcp.server import build_server

        environ = dict(env)
        if key:
            environ.setdefault("NDXER_API_KEY", CANARY)
        config = load_config(environ, home)
        api = FakeApi()
        api.reply("/v1/me/", me if me is not None else me_response("developer", 90))
        client = NdxerClient(
            config,
            transport=httpx.MockTransport(api),
            clock=clock,
            sleep=clock.sleep,
            rng=lambda: 0.5,
        )
        server = build_server(config, client, fence_id=lambda: FENCE)
        try:
            async with Client(server) as mcp:
                yield Rig(api, mcp, config, clock, server)
        finally:
            await client.aclose()

    return opener
