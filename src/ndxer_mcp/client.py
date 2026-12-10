"""Async HTTP client for the ndxer ``/v1/`` API.

The client knows nothing about MCP. One *logical* call is one GET that may be retried
(:meth:`NdxerClient.get`) or repeated while the API answers 202 (:meth:`NdxerClient.get_polling`).
Every call takes a :class:`Deadline`; time spent queued for the rate limiter counts against it.
Every failure is raised as :class:`ndxer_mcp.errors.NdxerError`; no ``httpx`` exception escapes.

Time and sleeping are injected (``clock``, ``sleep``, ``rng``) so tests never really wait.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import random
import re
import time
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Generator, Mapping
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Final, Literal, TypeVar
from urllib.parse import quote, urlencode

import httpx

from ndxer_mcp import __version__
from ndxer_mcp.config import Config, Secret
from ndxer_mcp.errors import API_MESSAGES, NdxerError, redact

__all__ = [
    "AccountInfo",
    "ApiResponse",
    "Clock",
    "Deadline",
    "NdxerClient",
    "PollResult",
    "ProgressCallback",
    "Sleep",
    "redact",
]

logger = logging.getLogger(__name__)

Clock = Callable[[], float]
Sleep = Callable[[float], Awaitable[None]]
ProgressCallback = Callable[[float, float, str], Awaitable[None]]
"""``await callback(elapsed_seconds, budget_seconds, message)``; maps to ``report_progress``."""
Param = str | int | bool | None
_T = TypeVar("_T")

MAX_BODY_BYTES: Final = 4 * 1024 * 1024
MAX_ATTEMPTS: Final = 3
MAX_IN_FLIGHT: Final = 2
WINDOW_SECONDS: Final = 60.0
PLAN_LIMITS: Final = {"free": 10, "developer": 60, "team": 300, "business": 1000}
UNKNOWN_PLAN_LIMIT: Final = 60
ME_FAILED_LIMIT: Final = 10
ME_RETRY_SECONDS: Final = 60.0
_RETRY_STATUSES: Final = frozenset({429, 502, 503, 504})
_POLL_CAP_SECONDS: Final = 10.0
_PATH = re.compile(r"/[A-Za-z0-9._~%/-]+")
_CODE = re.compile(r"[a-z_]{1,40}")


class Deadline:
    """The total time budget of one tool call, on an injectable monotonic clock."""

    def __init__(self, seconds: float, clock: Clock = time.monotonic) -> None:
        self.budget = seconds
        self._clock = clock
        self._start = clock()
        self._end = self._start + seconds

    def remaining(self) -> float:
        """Seconds left (never negative)."""
        return max(0.0, self._end - self._clock())

    def elapsed(self) -> float:
        """Seconds used so far."""
        return self._clock() - self._start

    @property
    def expired(self) -> bool:
        """True when no time is left."""
        return self.remaining() <= 0.0


@dataclass(frozen=True)
class ApiResponse:
    """A decoded 2xx answer."""

    status: int
    body: dict[str, Any]
    retry_after: float | None
    attempts: int = 1

    @property
    def meta(self) -> Mapping[str, Any]:
        """The ``meta`` object (empty when absent or malformed)."""
        meta = self.body.get("meta")
        return meta if isinstance(meta, dict) else {}

    @property
    def request_id(self) -> str | None:
        """``meta.request_id`` when present."""
        value = self.meta.get("request_id")
        return value if isinstance(value, str) else None

    @property
    def units_charged(self) -> int:
        """``meta.units_charged`` (0 when absent)."""
        return _as_int(self.meta.get("units_charged")) or 0

    @property
    def units_remaining(self) -> int | None:
        """``meta.units_remaining`` (only some endpoints give it)."""
        return _as_int(self.meta.get("units_remaining"))

    @property
    def meta_status(self) -> str | None:
        """``meta.status``: ``"pending"``, ``"partial"`` or ``None``."""
        value = self.meta.get("status")
        return value if isinstance(value, str) else None

    @property
    def pending(self) -> bool:
        """True for a 202 or ``meta.status == "pending"``: the lookup is not finished."""
        return self.status == 202 or self.meta_status == "pending"

    @property
    def partial(self) -> bool:
        """True for a 200 whose ``meta.status`` is ``"partial"`` (more is still being added)."""
        return self.meta_status == "partial"


@dataclass(frozen=True)
class PollResult:
    """Outcome of :meth:`NdxerClient.get_polling`."""

    state: Literal["done", "pending", "cut_off"]
    """``done``: a non-pending answer. ``pending``: still in progress at the deadline (repeat is
    free, the unit was already charged). ``cut_off``: no answer at all before the deadline."""
    response: ApiResponse | None
    """The last response (the 200 when done; the last 202 when pending; ``None`` when cut off)."""
    units_charged: int
    """Sum of ``meta.units_charged`` over every response seen."""
    possibly_charged: bool
    """True when ``cut_off``: the request may have been charged although no answer arrived."""
    polls: int
    """Number of 202 answers followed."""


@dataclass(frozen=True)
class AccountInfo:
    """The parts of ``/v1/me/`` the server uses (no email, no account id)."""

    plan_key: str
    key_prefix: str | None
    account_status: str | None
    period_start: str | None
    period_end: str | None
    used: int | None
    included: int | None
    remaining: int | None


class _KeyAuth(httpx.Auth):
    """Adds the bearer token; ``repr`` is masked."""

    def __init__(self, key: Secret | None) -> None:
        self._key = key

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        if self._key is not None:
            request.headers["Authorization"] = f"Bearer {self._key.reveal()}"
        yield request

    def __repr__(self) -> str:
        return "_KeyAuth(****)"


class _DeadlineHit(Exception):  # noqa: N818
    """Internal: the deadline ran out while waiting."""


class NdxerClient:
    """Client for one account. Create one per process; close it with :meth:`aclose`."""

    def __init__(
        self,
        config: Config,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
        rng: Callable[[], float] | None = None,
    ) -> None:
        self._config = config
        self._clock = clock
        self._sleep = sleep
        self._rng = rng or random.random
        self._secrets = tuple(
            s.reveal() for s in (config.key, config.proxy) if s is not None and s.reveal()
        )
        # The proxy is mounted for https:// only (``proxy=`` would map it to all://, sending a
        # plain-HTTP request and its Authorization header to the proxy host).
        mounts: dict[str, httpx.AsyncBaseTransport] | None = None
        if config.proxy and transport is None:
            mounts = {"https://": httpx.AsyncHTTPTransport(proxy=config.proxy.reveal())}
        self._http = httpx.AsyncClient(
            transport=transport,
            mounts=mounts,
            auth=_KeyAuth(config.key),
            headers={
                "User-Agent": f"ndxer-mcp/{__version__}",
                "Accept": "application/json",
                "Accept-Encoding": "identity",
            },
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(config.wait_seconds + 1),
        )
        self._in_flight = asyncio.Semaphore(MAX_IN_FLIGHT)
        self._window: deque[float] = deque()
        self._account: AccountInfo | None = None
        self._limit = ME_FAILED_LIMIT  # until /v1/me/ answers
        self._plan_settled_at: float | None = None
        self._plan_failed_at: float | None = None
        self._account_lock = asyncio.Lock()

    # -- lifecycle -----------------------------------------------------------------------

    async def __aenter__(self) -> NdxerClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the connection pool."""
        await self._http.aclose()

    def new_deadline(self) -> Deadline:
        """A fresh deadline of ``config.wait_seconds`` on this client's clock."""
        return Deadline(self._config.wait_seconds, self._clock)

    @property
    def rate_limit_per_minute(self) -> int:
        """The current requests-per-minute limit used by the limiter."""
        return self._limit

    # -- public calls ----------------------------------------------------------------------

    async def get(
        self,
        path: str,
        params: Mapping[str, Param] | None = None,
        *,
        deadline: Deadline | None = None,
    ) -> ApiResponse:
        """One logical GET with the retry rules.

        At most 3 attempts on 429, 502, 503, 504 and network errors; a malformed body is retried
        once. A wait longer than the time left raises at once with ``retry_after`` set.
        The URL is byte-identical across attempts (sorted parameters, trailing slash).
        A 202 is returned as a response (``pending``); use :meth:`get_polling` to follow it.
        """
        deadline = deadline or self.new_deadline()
        self._require_key()
        url = self._build_url(path, params)
        if path.rstrip("/") != "/v1/me":
            had_time = not deadline.expired
            looked_up = await self._ensure_plan(deadline)
            if had_time and looked_up and deadline.expired:  # the lookup used all the time
                raise self._err("not_sent", retry_after=1.0)
        return await self._with_retries(path, url, deadline)

    async def get_polling(
        self,
        path: str,
        params: Mapping[str, Param] | None = None,
        *,
        deadline: Deadline | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> PollResult:
        """Like :meth:`get`, but repeat the identical request while the answer is 202 pending.

        Delay between repeats: ``max(Retry-After, 2 s * 1.5**n)`` capped at 10 s. Stops at a
        non-pending answer or when the next delay would pass the deadline; neither case of
        running out of time is an error (see :class:`PollResult`).
        """
        deadline = deadline or self.new_deadline()
        units = 0
        polls = 0
        last: ApiResponse | None = None
        while True:
            try:
                resp = await self.get(path, params, deadline=deadline)
            except NdxerError as err:
                if last is not None and _wait_it_out(err):
                    # A 202 was charged; the repeat is free and the lookup is still running.
                    return PollResult("pending", last, units, False, polls)
                if err.code == "deadline":
                    return PollResult("cut_off", None, units, True, polls)
                err.units_charged = units
                raise
            units += resp.units_charged
            last = resp
            if not resp.pending:
                return PollResult("done", resp, units, False, polls)
            delay = min(_POLL_CAP_SECONDS, max(resp.retry_after or 0.0, 2.0 * 1.5**polls))
            polls += 1
            if delay >= deadline.remaining():
                return PollResult("pending", resp, units, False, polls)
            if on_progress is not None:
                await self._progress(on_progress, deadline)
            await self._sleep(delay)

    async def account(
        self, *, deadline: Deadline | None = None, refresh: bool = False
    ) -> AccountInfo:
        """The free ``/v1/me/`` reading, cached after the first success.

        Sets the rate limit from ``plan_key``. ``refresh=True`` asks again. Raises
        :class:`NdxerError` on failure.
        """
        if self._account is not None and not refresh:
            return self._account
        resp = await self.get("/v1/me/", deadline=deadline)
        usage = resp.body.get("usage")
        usage = usage if isinstance(usage, dict) else {}
        plan = resp.body.get("plan_key")
        info = AccountInfo(
            plan_key=plan if isinstance(plan, str) else "unknown",
            key_prefix=_as_str(resp.body.get("key_prefix")),
            account_status=_as_str(resp.body.get("account_status")),
            period_start=_as_str(usage.get("period_start")),
            period_end=_as_str(usage.get("period_end")),
            used=_as_int(usage.get("used")),
            included=_as_int(usage.get("included")),
            remaining=_as_int(usage.get("remaining")),
        )
        self._account = info
        self._limit = PLAN_LIMITS.get(info.plan_key, UNKNOWN_PLAN_LIMIT)
        self._plan_failed_at = None
        return info

    # -- internals -------------------------------------------------------------------------

    def _err(self, code: str, **kw: Any) -> NdxerError:
        return NdxerError(code, secrets=self._secrets, **kw)

    def _require_key(self) -> None:
        if self._config.key is None:
            if self._config.key_status == "missing":
                raise self._err("no_key")
            raise self._err("bad_key", detail=self._config.key_problem)

    def _build_url(self, path: str, params: Mapping[str, Param] | None) -> str:
        if not _PATH.fullmatch(path) or ".." in path.split("/") or "//" in path:
            raise ValueError("invalid request path")
        if not path.endswith("/"):
            path += "/"
        pairs: list[tuple[str, str]] = []
        for name, value in sorted((params or {}).items()):
            if value is None:
                continue
            text = ("true" if value else "false") if isinstance(value, bool) else str(value)
            pairs.append((name, text))
        query = urlencode(pairs, quote_via=quote, safe="") if pairs else ""
        return f"{self._config.base_url}{path}" + (f"?{query}" if query else "")

    def _plan_known(self) -> bool:
        if self._account is not None:
            return True
        failed = self._plan_failed_at
        return failed is not None and self._clock() - failed < ME_RETRY_SECONDS

    async def _ensure_plan(self, deadline: Deadline) -> bool:
        """Read ``/v1/me/`` if the plan is unknown; True when a lookup was made."""
        if self._plan_known():
            return False
        async with self._account_lock:
            if self._plan_known():
                return False
            try:
                await self.account(deadline=deadline)
            except NdxerError:
                self._plan_failed_at = self._clock()
                self._limit = ME_FAILED_LIMIT
            return True

    async def _with_retries(self, path: str, url: str, deadline: Deadline) -> ApiResponse:
        attempt = 0
        bad_body_retried = False
        while True:
            attempt += 1
            try:
                if deadline.expired:
                    if attempt == 1:  # nothing was sent: say so, it was not charged
                        raise self._err("not_sent", retry_after=1.0)
                    raise _DeadlineHit
                async with self._slot(deadline):
                    resp = await self._attempt(path, url, deadline)
                return ApiResponse(resp.status, resp.body, resp.retry_after, attempt)
            except _DeadlineHit:
                raise self._err("deadline", budget=deadline.budget) from None
            except NdxerError as err:
                if err.code == "bad_response":
                    retryable = not bad_body_retried
                    bad_body_retried = True
                else:
                    retryable = err.code == "network_error" or err.status in _RETRY_STATUSES
                if not retryable or attempt >= MAX_ATTEMPTS:
                    raise
                backoff = 2.0 ** (attempt - 1) * (0.5 + self._rng())
                wait = err.retry_after if err.retry_after is not None else backoff
                wait = max(wait, 0.0)
                if wait >= deadline.remaining():
                    err.retry_after = wait
                    raise
                logger.debug("retrying %s after %.1fs (attempt %d)", path, wait, attempt)
                await self._sleep(wait)

    @contextlib.asynccontextmanager
    async def _slot(self, deadline: Deadline) -> AsyncIterator[None]:
        """Take one in-flight slot and one place in the rolling 60 s window."""
        try:
            await self._race(self._in_flight.acquire(), deadline, undo=self._in_flight.release)
        except _DeadlineHit:
            raise self._err("rate_limit_wait", retry_after=1.0) from None
        try:
            while True:
                now = self._clock()
                while self._window and self._window[0] <= now - WINDOW_SECONDS:
                    self._window.popleft()
                if len(self._window) < self._limit:
                    self._window.append(now)
                    break
                wait = self._window[0] + WINDOW_SECONDS - now
                if wait >= deadline.remaining():
                    raise self._err("rate_limit_wait", retry_after=wait)
                await self._sleep(wait)
            yield
        finally:
            self._in_flight.release()

    async def _race(
        self,
        work: Coroutine[Any, Any, _T],
        deadline: Deadline,
        undo: Callable[[], None] | None = None,
    ) -> _T:
        """Run ``work`` but stop waiting at the deadline (the work is cancelled, closing I/O).

        ``undo`` is called if the caller is cancelled after ``work`` had already finished, so
        that a resource it acquired (a semaphore slot) is not leaked.
        """
        remaining = deadline.remaining()
        if remaining <= 0:
            work.close()
            raise _DeadlineHit
        task = asyncio.ensure_future(work)
        timer = asyncio.ensure_future(self._sleep(remaining))
        try:
            await asyncio.wait({task, timer}, return_when=asyncio.FIRST_COMPLETED)
        except BaseException:
            task.cancel()
            timer.cancel()
            await asyncio.gather(task, timer, return_exceptions=True)
            if undo is not None and not task.cancelled() and task.exception() is None:
                undo()
            raise
        if task.done():
            timer.cancel()
            await asyncio.gather(timer, return_exceptions=True)
            return task.result()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        raise _DeadlineHit

    async def _attempt(self, path: str, url: str, deadline: Deadline) -> ApiResponse:
        status, retry_after, body = await self._race(
            self._fetch(url, deadline.remaining()), deadline
        )
        logger.debug("GET %s -> %s", path, status)
        if 300 <= status < 400:
            raise self._err("redirect", status=status)
        parsed = self._decode(body)
        if 200 <= status < 300:
            if parsed is None:
                raise self._err("bad_response", status=status, possibly_charged=True)
            return ApiResponse(status, parsed, retry_after)
        raise self._api_error(status, parsed, retry_after)

    async def _fetch(self, url: str, remaining: float) -> tuple[int, float | None, bytes]:
        """Send the request and read at most 4 MiB. Maps transport failures to NdxerError."""
        failure: str
        status = 0
        try:
            async with self._http.stream(
                "GET", url, timeout=httpx.Timeout(remaining + 1.0)
            ) as resp:
                status = resp.status_code
                retry_after = _parse_retry_after(resp.headers.get("retry-after"))
                if 300 <= status < 400:
                    return status, retry_after, b""
                charged = 200 <= status < 300  # a failure from here on may have been charged
                encoding = resp.headers.get("content-encoding", "").strip().lower()
                if encoding not in ("", "identity"):
                    # aiter_bytes() would inflate a chunk whole before the size check.
                    raise self._err("bad_response", status=status, possibly_charged=charged)
                declared = resp.headers.get("content-length", "")
                if declared.isdigit() and int(declared) > MAX_BODY_BYTES:
                    raise self._err("response_too_large", status=status, possibly_charged=charged)
                chunks: list[bytes] = []
                size = 0
                async for chunk in resp.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_BODY_BYTES:
                        raise self._err(
                            "response_too_large", status=status, possibly_charged=charged
                        )
                    chunks.append(chunk)
                return status, retry_after, b"".join(chunks)
        except NdxerError:
            raise
        except Exception as exc:  # no transport exception may escape; its text is never used
            failure = type(exc).__name__
        # Raised outside the except block so the original exception (whose text may hold
        # request headers) is not attached as __context__.
        logger.debug("request failed: %s", failure)
        raise self._err("network_error", detail=failure, possibly_charged=200 <= status < 300)

    def _decode(self, body: bytes) -> dict[str, Any] | None:
        try:
            value = json.loads(body)
        except ValueError:
            return None
        return value if isinstance(value, dict) else None

    def _api_error(
        self,
        status: int,
        parsed: dict[str, Any] | None,
        retry_after: float | None,
    ) -> NdxerError:
        error = parsed.get("error") if parsed else None
        error = error if isinstance(error, dict) else {}
        raw_code = error.get("code")
        message = error.get("message")
        code = raw_code if isinstance(raw_code, str) and _CODE.fullmatch(raw_code) else None
        if code not in API_MESSAGES:
            code = "rate_limited" if status == 429 else "http_error"
        return self._err(
            code,
            status=status,
            request_id=_request_id(parsed),
            retry_after=retry_after,
            api_message=message if isinstance(message, str) else None,
        )

    async def _progress(self, callback: ProgressCallback, deadline: Deadline) -> None:
        try:
            await callback(
                deadline.elapsed(), deadline.budget, "ndxer is still working on this lookup"
            )
        except Exception as exc:  # a progress failure must never fail the call
            logger.debug("progress callback failed: %s", type(exc).__name__)


def _wait_it_out(err: NdxerError) -> bool:
    """A failure of a repeat that leaves the lookup running (retry later; the repeat is free)."""
    return (
        err.code in ("deadline", "not_sent", "rate_limit_wait", "network_error", "bad_response")
        or err.status in _RETRY_STATUSES
    )


def _as_int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _as_str(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _request_id(body: dict[str, Any] | None) -> str | None:
    if not body:
        return None
    for key in ("error", "meta"):
        section = body.get(key)
        if isinstance(section, dict) and isinstance(section.get("request_id"), str):
            return str(section["request_id"])
    return None


def _parse_retry_after(value: str | None) -> float | None:
    if value is None or not re.fullmatch(r"\d{1,6}(\.\d+)?", value.strip()):
        return None
    return min(float(value), 3600.0)
