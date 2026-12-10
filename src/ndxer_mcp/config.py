"""Configuration: the API key, the base URL and the numeric settings.

:func:`load_config` is pure: it reads no process state except the uid (injectable) and the
env file it is told about. Nothing is written to ``os.environ``.
"""

from __future__ import annotations

import io
import math
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal, NoReturn
from urllib.parse import urlsplit

from dotenv import dotenv_values

DEFAULT_BASE_URL: Final = "https://api.ndxer.com"
DEFAULT_WAIT_SECONDS: Final = 45.0
MAX_WAIT_SECONDS: Final = 600.0
MAX_ENV_FILE_BYTES: Final = 64 * 1024
KEY_VARIABLE: Final = "NDXER_API_KEY"

_KEY_SHAPE = re.compile(r"ndx_[A-Za-z0-9_-]{16,196}")  # 4 + 16..196 = 20..200 characters
_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_LOCAL_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


class ConfigError(Exception):
    """A setting is malformed. The message never contains the offending value."""


class Secret:
    """Holds a secret string; ``repr`` and ``str`` are masked. Use :meth:`reveal` to read it."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        """Return the secret value. Call only where it is sent on the wire."""
        return self._value

    def __repr__(self) -> str:
        return "Secret('****')"

    def __str__(self) -> str:
        return "****"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and other._value == self._value

    def __hash__(self) -> int:
        return hash(("Secret", self._value))

    def __bool__(self) -> bool:
        return bool(self._value)

    def __reduce__(self) -> NoReturn:
        raise TypeError("Secret cannot be pickled or copied")

    def __copy__(self) -> NoReturn:
        raise TypeError("Secret cannot be pickled or copied")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("Secret cannot be pickled or copied")


KeyStatus = Literal["ok", "missing", "refused"]


@dataclass(frozen=True)
class Config:
    """Resolved settings. Safe to log: the key and proxy are masked in ``repr``."""

    key: Secret | None
    """The API key, or ``None`` when there is no usable key (see ``key_problem``)."""
    key_source: str | None
    """``"environment"`` or the env-file path the key came from (or was looked for)."""
    key_status: KeyStatus
    """``"ok"``, ``"missing"`` (first run: show the setup text) or ``"refused"``."""
    key_problem: str | None
    """A human sentence naming the source and the reason; never contains the key."""
    base_url: str
    """Normalized base URL without a trailing slash."""
    wait_seconds: float
    """Total time one tool call may take."""
    max_units: int | None
    """Optional cap on units spent by this process (``None`` = off)."""
    proxy: Secret | None
    """Proxy URL from ``NDXER_HTTPS_PROXY`` (may hold credentials, hence masked)."""
    notices: tuple[str, ...] = field(default=())
    """One-line warnings for stderr and ``account_usage`` (for example ``chmod 600``)."""

    @property
    def host(self) -> str:
        """The effective API host (and port), for the start-up log line."""
        return urlsplit(self.base_url).netloc


def load_config(
    environ: Mapping[str, str],
    home: Path,
    *,
    uid: int | None = None,
) -> Config:
    """Build a :class:`Config` from ``environ`` and the env file under ``home``.

    ``uid`` is the user id that must own the env file (default: the current user; root is
    always accepted). Raises :class:`ConfigError` for a malformed ``NDXER_API_URL``,
    ``NDXER_MCP_WAIT_SECONDS``, ``NDXER_MCP_MAX_UNITS`` or ``NDXER_HTTPS_PROXY``. A missing or
    refused key is not an error: it is reported in ``key_status`` and ``key_problem``.
    """
    base_url = _parse_base_url(_get(environ, "NDXER_API_URL") or DEFAULT_BASE_URL)
    wait = _parse_wait(_get(environ, "NDXER_MCP_WAIT_SECONDS"))
    max_units = _parse_max_units(_get(environ, "NDXER_MCP_MAX_UNITS"))
    proxy = _parse_proxy(_get(environ, "NDXER_HTTPS_PROXY"))
    if proxy is not None and urlsplit(base_url).scheme != "https":
        raise ConfigError(
            "NDXER_HTTPS_PROXY cannot be used with an http:// NDXER_API_URL: the proxy is only "
            "for https, and the key must not travel over plain HTTP through a proxy"
        )
    key, source, status, problem, notices = _resolve_key(
        environ, home, os.getuid() if uid is None else uid
    )
    return Config(
        key=Secret(key) if key is not None else None,
        key_source=source,
        key_status=status,
        key_problem=problem,
        base_url=base_url,
        wait_seconds=wait,
        max_units=max_units,
        proxy=Secret(proxy) if proxy is not None else None,
        notices=tuple(notices),
    )


def _get(environ: Mapping[str, str], name: str) -> str | None:
    value = environ.get(name)
    if value is None or not value.strip():
        return None
    return value.strip()


def _parse_base_url(url: str) -> str:
    def refuse(reason: str) -> NoReturn:
        raise ConfigError(f"NDXER_API_URL is not allowed: {reason}")

    if not url.isascii() or not url.isprintable() or "\\" in url or " " in url:
        refuse("it contains characters that are not allowed")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        refuse("it is not a valid URL")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        refuse("it must not contain credentials")
    if parts.query or parts.fragment or "?" in url or "#" in url:
        refuse("it must not contain a query or a fragment")
    if parts.path not in ("", "/"):
        refuse("it must not contain a path")
    host = (parts.hostname or "").lower()
    if not host:
        refuse("it has no host")
    if host in _LOCAL_HOSTS:
        if parts.scheme not in ("http", "https"):
            refuse("the scheme must be http or https")
    else:
        if parts.scheme != "https":
            refuse("the scheme must be https")
        if port not in (None, 443):
            refuse("the port must be the default one")
        if not _is_ndxer_host(host):
            refuse("the host must be api.ndxer.com, a name under ndxer.com, or a local address")
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    return f"{parts.scheme}://{netloc}"


def _is_ndxer_host(host: str) -> bool:
    if not host.endswith(".ndxer.com"):
        return False
    labels = host[: -len(".ndxer.com")].split(".")
    return all(_LABEL.fullmatch(label) for label in labels)


def _parse_wait(raw: str | None) -> float:
    if raw is None:
        return DEFAULT_WAIT_SECONDS
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError("NDXER_MCP_WAIT_SECONDS must be a number of seconds") from None
    if not math.isfinite(value) or not 1 <= value <= MAX_WAIT_SECONDS:
        raise ConfigError(f"NDXER_MCP_WAIT_SECONDS must be between 1 and {int(MAX_WAIT_SECONDS)}")
    return value


def _parse_max_units(raw: str | None) -> int | None:
    if raw is None:
        return None
    if not re.fullmatch(r"[0-9]{1,9}", raw) or int(raw) < 1:
        raise ConfigError("NDXER_MCP_MAX_UNITS must be a whole number of units, at least 1")
    return int(raw)


def _parse_proxy(raw: str | None) -> str | None:
    if raw is None:
        return None
    try:
        parts = urlsplit(raw)
        _ = parts.port
    except ValueError:
        raise ConfigError("NDXER_HTTPS_PROXY is not a valid URL") from None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError("NDXER_HTTPS_PROXY must be an http:// or https:// URL")
    return raw


def _resolve_key(
    environ: Mapping[str, str], home: Path, uid: int
) -> tuple[str | None, str | None, KeyStatus, str | None, list[str]]:
    from_env = _get(environ, KEY_VARIABLE)
    if from_env is not None:
        return _check_shape(from_env, "the environment variable NDXER_API_KEY", "environment")

    explicit = _get(environ, "NDXER_ENV_FILE")
    if explicit is not None:
        path = Path(explicit)
        if not path.is_absolute():
            return (
                None,
                explicit,
                "refused",
                "NDXER_ENV_FILE must be an absolute path.",
                [],
            )
    else:
        path = home / ".ndxer.env"
    return _read_env_file(path, uid, explicit is not None)


def _check_shape(
    key: str, where: str, source: str, notices: list[str] | None = None
) -> tuple[str | None, str | None, KeyStatus, str | None, list[str]]:
    if _KEY_SHAPE.fullmatch(key):
        return key, source, "ok", None, notices or []
    problem = (
        f"The API key in {where} does not look like an ndxer key (it must start with ndx_, use "
        "only letters, digits, - and _, and be 20 to 200 characters long)."
    )
    return None, source, "refused", problem, notices or []


def _read_env_file(
    path: Path, uid: int, explicit: bool
) -> tuple[str | None, str | None, KeyStatus, str | None, list[str]]:
    source = str(path)
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | getattr(os, "O_CLOEXEC", 0)

    def refused(reason: str) -> tuple[None, str, KeyStatus, str, list[str]]:
        return None, source, "refused", f"The env file {path} was not used: {reason}.", []

    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        if explicit:
            return refused("it does not exist")
        return None, source, "missing", f"No API key found: {path} does not exist.", []
    except OSError as exc:
        return refused(exc.strerror or "it cannot be opened")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return refused("it is not a regular file")
        if info.st_size > MAX_ENV_FILE_BYTES:
            return refused("it is larger than 64 KiB")
        if info.st_uid not in (uid, 0):
            return refused("it is owned by another user")
        if info.st_mode & 0o022:
            return refused("it is writable by its group or by others; run chmod 600 on it")
        data = os.read(fd, MAX_ENV_FILE_BYTES + 1)
    except OSError as exc:
        return refused(exc.strerror or "it cannot be read")
    finally:
        os.close(fd)
    if len(data) > MAX_ENV_FILE_BYTES:
        return refused("it is larger than 64 KiB")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return refused("it is not UTF-8 text")

    notices: list[str] = []
    if info.st_mode & 0o044:
        notices.append(f"{path} is readable by other users; run: chmod 600 {path}")
    value = dotenv_values(stream=io.StringIO(text), interpolate=False).get(KEY_VARIABLE)
    if value is None or not value.strip():
        return (
            None,
            source,
            "missing",
            f"No NDXER_API_KEY line found in {path}.",
            notices,
        )
    return _check_shape(value.strip(), f"the file {path}", source, notices)
