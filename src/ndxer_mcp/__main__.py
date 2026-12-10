"""Command line: run the stdio server (default), ``--check`` or ``--version``."""

from __future__ import annotations

import asyncio
import logging
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import httpx

from ndxer_mcp import __version__
from ndxer_mcp.client import NdxerClient
from ndxer_mcp.config import Config, ConfigError, load_config
from ndxer_mcp.errors import FIRST_RUN, NdxerError

logger = logging.getLogger("ndxer_mcp")

USAGE = "usage: ndxer-mcp [--check | --version]\n"


def _setup_logging() -> None:
    """Logs go to stderr only; the HTTP and MCP libraries stay quiet."""
    logging.basicConfig(
        stream=sys.stderr, level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s"
    )
    logger.setLevel(logging.INFO)
    for name in ("httpx", "httpcore", "mcp"):
        logging.getLogger(name).setLevel(logging.WARNING)


def _key_text(config: Config) -> str:
    """The first-run text, or the sentence naming why the key was refused."""
    if config.key_status == "missing":
        return FIRST_RUN
    return (
        NdxerError("bad_key", detail=config.key_problem)
        .model_text()
        .removesuffix(" request_id=none")
    )


async def _check(config: Config, transport: httpx.AsyncBaseTransport | None) -> int:
    if config.key is None:
        sys.stderr.write(_key_text(config) + "\n")
        return 1
    async with NdxerClient(config, transport=transport) as client:
        try:
            info = await client.account()
        except NdxerError as err:
            sys.stderr.write(err.model_text() + "\n")
            return 1
    left = "unknown" if info.remaining is None else str(info.remaining)
    included = "no cap" if info.included is None else str(info.included)
    lines = [
        f"key source: {config.key_source}",
        f"key prefix: {info.key_prefix or 'unknown'}",
        f"plan: {info.plan_key}",
        f"units left: {left} of {included}",
        f"period ends: {(info.period_end or 'unknown')[:10]}",
    ]
    sys.stdout.write("\n".join(lines) + "\n")
    for notice in config.notices:
        sys.stdout.write(f"notice: {notice}\n")
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    home: Path | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> int:
    """Run the command line; return the process exit status."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--version"]:
        sys.stdout.write(f"ndxer-mcp {__version__}\n")
        return 0
    if args not in ([], ["--check"]):
        sys.stderr.write(USAGE)
        return 2
    try:
        config = load_config(os.environ if environ is None else environ, home or Path.home())
    except ConfigError as err:
        sys.stderr.write(f"ndxer-mcp: configuration error: {err}\n")
        return 2
    if args == ["--check"]:
        return asyncio.run(_check(config, transport))
    return _serve(config)


def _serve(config: Config) -> int:
    from ndxer_mcp.server import build_server  # noqa: PLC0415 (keeps --version fast)

    _setup_logging()
    for notice in config.notices:
        logger.warning("%s", notice)
    logger.info(
        "ndxer-mcp %s starting; API host %s; key %s", __version__, config.host, config.key_status
    )
    build_server(config).run("stdio")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
