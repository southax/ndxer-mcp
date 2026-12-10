"""Error type and model-facing messages.

Every failure that leaves the core is an :class:`NdxerError`. Its text has the shape
``what happened. what to do. request_id=...`` and never contains exception text, a header,
a URL with credentials or the API key.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from ndxer_mcp.safetext import scrub

API_KEYS_URL = "https://ndxer.com/app/api-keys/"
PRICING_URL = "https://ndxer.com/pricing/"
APP_URL = "https://ndxer.com/app/"
CONTACT = "contact@ndxer.com"

_KEY_LIKE = re.compile(r"ndx_[A-Za-z0-9_-]{6,}")
_BEARER = re.compile(r"(?i)bearer\s+\S+")
_USERINFO = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^/\s@]*@")
_MAX_DETAIL = 300
_REQUEST_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def redact(text: str, *secrets: str) -> str:
    """Return ``text`` with every secret, key-shaped token, bearer value and URL userinfo masked.

    Applied to every string that leaves the core inside an error. ``secrets`` are exact values
    (for example the API key or a proxy URL); empty values are ignored.
    """
    for secret in sorted((s for s in secrets if s), key=len, reverse=True):
        text = text.replace(secret, "[redacted]")
    text = _BEARER.sub("Bearer [redacted]", text)
    text = _KEY_LIKE.sub("[redacted]", text)
    return _USERINFO.sub(r"\1[redacted]@", text)


_MAYBE_CHARGED = (
    "This request may have been charged; repeating the same call within the hour is free."
)

FIRST_RUN = (
    "No ndxer API key is configured. Create a free account and a key at "
    f"{API_KEYS_URL} (the key is shown once), verify the email address, save the line "
    "NDXER_API_KEY=<your key> in ~/.ndxer.env, then reconnect this server. "
    "Never paste the key into the chat."
)

# code -> (what happened, what to do). Placeholders: {api}, {detail}, {retry}, {status}, {budget}.
_FAILED_FREE = "A failed request costs nothing."
_RETRY_LATER = (
    "Retry later; if it persists, report the request_id to " + CONTACT + ". " + _FAILED_FREE
)

API_MESSAGES: dict[str, tuple[str, str]] = {
    "invalid_input": (
        "ndxer rejected the request: a parameter is missing or malformed ({api})",
        "Fix the arguments and call again; do not repeat the same call. " + _FAILED_FREE,
    ),
    "invalid_query": (
        "ndxer rejected the request: the value is not valid for this kind of lookup",
        "Check the value and call again. " + _FAILED_FREE,
    ),
    "invalid_cursor": (
        "The page marker is no longer valid: it has expired, or the data behind it changed",
        "Start again with the original tool, without the old handle. "
        "A page already paid for is free again for an hour.",
    ),
    "unauthenticated": (
        "ndxer refused the API key (unknown or revoked)",
        f"Create a new key at {API_KEYS_URL} (shown once), save NDXER_API_KEY=<your key> in "
        "~/.ndxer.env (or the file NDXER_ENV_FILE names), then reconnect this server. "
        "Never paste the key into the chat.",
    ),
    "forbidden": (
        "The account's billing state blocks requests, for example an unpaid subscription",
        f"Stop. The account owner must fix billing in the ndxer web app ({APP_URL}); "
        f"questions: {CONTACT}.",
    ),
    "suspended": (
        "The ndxer account is not active",
        f"Stop. Write to {CONTACT}.",
    ),
    "email_unverified": (
        "The email address of the ndxer account has not been verified",
        f"Stop. The account owner must verify the email address in the web app ({APP_URL}).",
    ),
    "quota_exceeded": (
        "{api}",
        f"Stop until the period ends, or upgrade the plan at {PRICING_URL}.",
    ),
    "not_found": (
        "ndxer has no such resource: for an investigation, there is no investigation with this "
        "id for this account; for any other tool, the endpoint is not one this server knows",
        "Do not retry unchanged. For an investigation id, check it with list_investigations. "
        f"Otherwise report the request_id to {CONTACT}.",
    ),
    "unsupported": (
        "ndxer does not support this lookup type",
        "Do not retry this lookup.",
    ),
    "rate_limited": (
        "Too many requests in the last minute for this plan",
        "{retry}" + _FAILED_FREE,
    ),
    "contract": ("ndxer could not read the answer to this lookup", _RETRY_LATER),
    "query_error": ("ndxer could not complete the lookup", _RETRY_LATER),
    "unavailable": ("The lookup is temporarily unavailable", "{retry}" + _RETRY_LATER),
    "not_available": ("This lookup is not available right now", "{retry}" + _RETRY_LATER),
    "timeout": (
        "The lookup did not complete in time",
        "{retry}Retry later, or narrow the query. " + _FAILED_FREE,
    ),
}

CLIENT_MESSAGES: dict[str, tuple[str, str]] = {
    "no_key": ("No ndxer API key is configured", ""),  # text is FIRST_RUN
    "bad_key": (
        "{detail}",
        f"Fix the key in ~/.ndxer.env (or the file NDXER_ENV_FILE names) or get a new one at "
        f"{API_KEYS_URL}, then reconnect this server. Never paste the key into the chat.",
    ),
    "network_error": (
        "Could not reach ndxer ({detail})",
        "{retry}Check the network and try again. " + _FAILED_FREE,
    ),
    "deadline": (
        "ndxer did not answer within {budget} s",
        "This may have been charged; repeating the same call is free. Repeat it.",
    ),
    "not_sent": (
        "The time for this call ran out before the request was sent",
        "{retry}Nothing was sent, so nothing was charged. Call again.",
    ),
    "redirect": (
        "ndxer answered with a redirect, which this server never follows",
        f"Do not retry. Check NDXER_API_URL; report the request_id to {CONTACT} if it is unset.",
    ),
    "response_too_large": (
        "ndxer's answer was larger than the 4 MiB limit",
        f"Narrow the query and call again. If it persists, report the request_id to {CONTACT}.",
    ),
    "bad_response": (
        "ndxer's answer could not be used (it was not valid JSON, or it was compressed)",
        f"Retry later; if it persists, report the request_id to {CONTACT}. " + _FAILED_FREE,
    ),
    "rate_limit_wait": (
        "This server's own request limit for the plan is reached",
        "{retry}Nothing was sent, so nothing was charged.",
    ),
    "units_cap": (
        "{detail}",
        "Nothing was sent. The cap is set by NDXER_MCP_MAX_UNITS; only the person running "
        "the server can change it.",
    ),
    "http_error": (
        "ndxer answered with an unexpected HTTP status {status}",
        f"Retry later; if it persists, report the request_id to {CONTACT}. " + _FAILED_FREE,
    ),
}

API_ERROR_CODES: tuple[str, ...] = tuple(API_MESSAGES)
CLIENT_ERROR_CODES: tuple[str, ...] = tuple(CLIENT_MESSAGES)


class NdxerError(Exception):
    """A failure of an ndxer call, with a safe message for the model.

    ``code`` is an API error code (see ``API_ERROR_CODES``) or a client-side kind (see
    ``CLIENT_ERROR_CODES``). ``str(error)`` equals :meth:`model_text`, so even an unhandled
    error is safe to show. Raise ``ToolError(error.model_text())`` in the tool layer.
    """

    def __init__(
        self,
        code: str,
        *,
        status: int | None = None,
        request_id: str | None = None,
        retry_after: float | None = None,
        api_message: str | None = None,
        detail: str | None = None,
        budget: float | None = None,
        possibly_charged: bool = False,
        secrets: Iterable[str] = (),
    ) -> None:
        self.code = code
        self.status = status
        self.retry_after = retry_after
        secret_list = tuple(secrets)
        self.possibly_charged = possibly_charged
        """True when the failure came after a 2xx status line: the API may have charged it."""
        self.request_id = _request_id(request_id, secret_list)
        self.api_message = _clean(api_message, secret_list)
        self.detail = _clean(detail, secret_list)
        self.budget = budget
        self.units_charged = 0  # set by NdxerClient.get_polling when earlier answers were charged
        super().__init__(code)

    def model_text(self) -> str:
        """Return "what happened. what to do. request_id=..." for the model."""
        if self.code == "no_key":
            return f"{FIRST_RUN} request_id=none"
        table = API_MESSAGES if self.code in API_MESSAGES else CLIENT_MESSAGES
        what, todo = table.get(self.code, CLIENT_MESSAGES["http_error"])
        retry = f"Retry in {_seconds(self.retry_after)} s. " if self.retry_after is not None else ""
        values = {
            "api": self.api_message or "no detail given",
            "detail": self.detail or "no detail",
            "retry": retry,
            "status": str(self.status) if self.status is not None else "unknown",
            "budget": _seconds(self.budget) if self.budget is not None else "the allowed",
        }
        what_text = what.format(**values).rstrip(".")
        todo_text = todo.format(**values).strip()
        if self.possibly_charged:
            todo_text = f"{todo_text.replace(_FAILED_FREE, '').strip()} {_MAYBE_CHARGED}".strip()
        rid = self.request_id or "none"
        return f"{what_text}. {todo_text} request_id={rid}"

    def __str__(self) -> str:
        return self.model_text()

    def __repr__(self) -> str:
        return f"NdxerError(code={self.code!r}, status={self.status!r})"


def _seconds(value: float | None) -> str:
    if value is None:
        return "?"
    return str(max(1, int(value + 0.999)))


def _clean(text: str | None, secrets: tuple[str, ...]) -> str | None:
    if text is None:
        return None
    one_line = " ".join(redact(text, *secrets).split())
    return scrub(one_line[:_MAX_DETAIL])


def _request_id(text: str | None, secrets: tuple[str, ...]) -> str | None:
    if text is None:
        return None
    clean = redact(text, *secrets)
    return clean if _REQUEST_ID.fullmatch(clean) else None
