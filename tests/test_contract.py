"""Every path and parameter has a tool argument or a named exclusion; words never used."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Any

import fixtures as fx
from conftest import Rig
from ndxer_mcp import server as srv

OpenRig = Callable[..., AbstractAsyncContextManager[Rig]]

EXCLUDED_PATHS = {"/v1/openapi.json": "the contract itself; free and keyless, not a tool"}
EXCLUDED_PARAMS = {
    "limit": "never sent: the API then returns the plan's full page for one unit; `rows` "
    "only slices what is shown",
    "cursor": "driven by the server behind a list handle (`next_page`)",
    "source": "find-domains continuation: kept behind the list handle with its cursor",
}
# path -> (tool, {API parameter: tool argument})
MAPPING: dict[str, tuple[str, dict[str, str]]] = {
    "/v1/me/": ("account_usage", {}),
    "/v1/dns/": ("dns_records", {"name": "names"}),
    "/v1/hostnames/": ("list_subdomains", {"q": "domain"}),
    "/v1/related/": ("related_domains", {"q": "seed"}),
    "/v1/related/expand/": ("expand_signal", {"kind": "kind", "key": "key"}),
    "/v1/find-domains/": ("same_name_domains", {"q": "domain"}),
    "/v1/reverse-ip/": ("reverse_ip", {"ip": "address"}),
    "/v1/cidr/": ("reverse_ip", {"q": "address"}),
    "/v1/value-search/": ("who_uses_host", {"q": "host", "rtype": "rtype"}),
    "/v1/txt-search/": ("search_txt", {"q": "text", "regex": "regex"}),
    "/v1/investigations/": ("list_investigations", {"archived": "archived"}),
    "/v1/investigations/{investigation_id}/": (
        "get_investigation",
        {"investigation_id": "id", "class": "classes", "type": "types"},
    ),
}


async def test_every_path_and_parameter_is_mapped(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        tools = {t.name: t for t in (await rig.mcp.list_tools()).tools}
    paths: dict[str, Any] = fx.OPENAPI["paths"]
    unknown_paths = set(paths) - set(MAPPING) - set(EXCLUDED_PATHS)
    assert not unknown_paths, f"the snapshot has paths the mapping does not know: {unknown_paths}"
    assert set(MAPPING) <= set(paths), "the mapping names a path the snapshot no longer has"
    for path, (tool, args) in MAPPING.items():
        declared = {p["name"] for p in paths[path]["get"].get("parameters", [])}
        unknown = declared - set(args) - set(EXCLUDED_PARAMS)
        assert not unknown, f"{path} has parameters nobody maps: {unknown}"
        assert set(args) <= declared, f"{path}: mapping names parameters the snapshot lacks"
        schema = tools[tool].input_schema["properties"]
        for argument in args.values():
            assert argument in schema, f"{tool} has no argument {argument}"
    assert all(EXCLUDED_PARAMS.values())
    assert all(EXCLUDED_PATHS.values())


async def test_excluded_parameters_are_not_tool_arguments(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        for tool in (await rig.mcp.list_tools()).tools:
            assert "limit" not in tool.input_schema["properties"]
            assert "source" not in tool.input_schema["properties"]


def test_the_prompt_texts_and_descriptions_say_evidence_not_proof() -> None:
    assert "Evidence, not proof of ownership" in srv.DESCRIPTIONS["related_domains"]
    assert "evidence, not proof of ownership" in srv.INSTRUCTIONS
    assert "not observed by ndxer" in srv.INSTRUCTIONS
