"""Live smoke check for ndxer-mcp. Run it yourself, with a real key, on documentation names.

    uv run --project . python scripts/smoke.py --live [--domain example.com] [--address 203.0.113.7]

It refuses to run without ``--live``. It spends at most 3 units: one name in ``dns_records``
(1), one page of ``list_subdomains`` (1) and one ``reverse_ip`` page (1); ``account_usage`` and
``list_investigations`` are free. It prints what it spent. It is not part of the test suite and
not part of coverage.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path
from typing import Any

from mcp.client import Client

from ndxer_mcp.config import ConfigError, load_config
from ndxer_mcp.ledger import Ledger
from ndxer_mcp.server import build_server

MAX_UNITS = 3


async def run(domain: str, address: str) -> int:
    """Call five tools through a real MCP client against the live API."""
    try:
        config = load_config(os.environ, Path.home())
    except ConfigError as err:
        sys.stderr.write(f"smoke: configuration error: {err}\n")
        return 2
    ledger = Ledger(MAX_UNITS)
    failed = 0
    calls: list[tuple[str, dict[str, Any]]] = [
        ("account_usage", {}),
        ("dns_records", {"names": [domain]}),
        ("list_subdomains", {"domain": domain, "rows": 5}),
        ("reverse_ip", {"address": address, "rows": 5}),
        ("list_investigations", {"rows": 5}),
    ]
    server = build_server(config, ledger=ledger)
    # The MCP library turns on request logging when the server is built; keep the output to
    # one line per tool, as the server itself does.
    for name in ("httpx", "httpcore", "mcp"):
        logging.getLogger(name).setLevel(logging.WARNING)
    async with Client(server) as client:
        for tool, args in calls:
            result = await client.call_tool(tool, args)
            text = "".join(getattr(c, "text", "") for c in result.content)
            status = "ERROR" if result.is_error else "ok"
            first = text.splitlines()[0] if text else ""
            sys.stdout.write(f"{tool}: {status}: {first}\n")
            failed += bool(result.is_error)
    sys.stdout.write(f"smoke: spent {ledger.spent} units (maximum {MAX_UNITS}); {failed} failed\n")
    return 1 if failed else 0


def main() -> int:
    """Parse the command line and run the check."""
    parser = argparse.ArgumentParser(description="Live smoke check for ndxer-mcp.")
    parser.add_argument("--live", action="store_true", help="really call the live API")
    parser.add_argument("--domain", default="example.com")
    parser.add_argument("--address", default="203.0.113.7")
    args = parser.parse_args()
    if not args.live:
        sys.stderr.write(
            f"smoke: refusing to run without --live. It would spend up to {MAX_UNITS} units "
            "of the account's allowance.\n"
        )
        return 2
    sys.stdout.write(
        f"smoke: this will spend at most {MAX_UNITS} units (dns_records 1, list_subdomains 1, "
        "reverse_ip 1; the other calls are free).\n"
    )
    return asyncio.run(run(args.domain, args.address))


if __name__ == "__main__":
    sys.exit(main())
