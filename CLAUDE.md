# CLAUDE.md

ndxer-mcp is a read-only MCP server (stdio) that lets an AI agent ask ndxer's public `/v1/` API.
API ground truth is `contract/` (`openapi.json` and `llms-full.txt`).

- Every check runs in Docker through `just`; no host Python is needed. `just ci-local` is the
  gate (ruff, ruff format, mypy strict, pytest with coverage >= 92%, runtime image build and a
  `--version` smoke). `just lock` regenerates `uv.lock` in a container. `just contract-live` is
  the only recipe that uses the network and is not part of `ci-local`.
- Tests never call the network and never need a real key: sockets are disabled, the transport
  is `httpx.MockTransport`, the clock is fake, and the key is the canary in `tests/conftest.py`.
- Fixtures use documentation names only: `example.com`, `example.net`, `203.0.113.0/24`,
  `2001:db8::/32`. No real domains, no real keys.
- Text sent to a model never describes how ndxer gathers data.
- Layout: `config.py` (key and URL rules), `client.py` (HTTP, retries, deadline, limiter),
  `ledger.py` (units, cap), `errors.py` (`NdxerError` and message table), `session.py` (list and
  signal handles, pages in memory), `render.py` (pure: escaping, tables, fence, cost line),
  `server.py` (twelve tools, instructions, prompts; `build_server`), `__main__.py` (stdio,
  `--check`, `--version`). `scripts/smoke.py` is a live check run by hand (`--live`); it is not
  collected by pytest or coverage.
- Tool results: server lines first, then one random-id `ndxer-data` fence; every third-party value
  is a bare token or a JSON string with hidden characters escaped. Never print API text outside
  the fence. The server sends no `limit`; `rows` only slices what is shown.
- Tests drive the real server through the SDK's in-memory `Client` (`open_rig` in
  `tests/conftest.py`, an `async with` because the client must live in the test's task).
  Golden results are in `tests/golden/`; `UPDATE_GOLDEN=1` rewrites them (review the diff).
- Pinned SDK: `mcp==2.3.0` (`from mcp.server.mcpserver import MCPServer, Context`; errors are
  raised as `mcp.server.mcpserver.exceptions.ToolError`).
