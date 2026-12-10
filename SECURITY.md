# Security

Report a vulnerability privately to **contact@ndxer.com**. Please do not open a public issue for it. Include the
version (`ndxer-mcp --version`), what you did and what happened. Never include a real API key; revoke any key that
was exposed at https://ndxer.com/app/api-keys/.

## What this is

ndxer-mcp is a local, read-only client. It runs on your machine over stdio, holds one ndxer API key, and sends
requests only to the ndxer `/v1/` API. It writes nothing to ndxer.

## In scope

- Leaking the API key: into a result, an error message, a log line, a process listing or a request to any host other
  than the ndxer API.
- Following an instruction found inside data returned by the API (the data is wrapped in a fence and must stay data).
- Reading or executing anything from the env file other than the `NDXER_API_KEY` line, or accepting an env file with
  unsafe ownership or permissions.
- Sending requests to a host that is not an allowed ndxer address, or following redirects.
- Spending more units than `NDXER_MCP_MAX_UNITS` allows.

## Out of scope

- Problems in the ndxer web app or API themselves: report those to the same address.
- Problems that need an attacker who already controls your machine or your MCP client.
- Content of the data ndxer returns about third-party domains.
