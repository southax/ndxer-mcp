"""next_page on every kind of list: page 2 comes from the API and renders real rows,
the cost of the next page is stated and true, free lists reserve nothing and two
calls never fetch the same page."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest

import fixtures as fx
from conftest import Rig
from helpers import split, tables, value

OpenRig = Callable[..., AbstractAsyncContextManager[Rig]]
INV = "11111111-2222-3333-4444-555555555555"
KEY = "k=rsa; p=a+b/c d=é"
SAME = "same-name domains (leads to review, not proof of ownership)"


def _with_cursor(body: dict[str, Any], cursor: str = "C1") -> dict[str, Any]:
    body["meta"]["next_cursor"] = cursor
    body["meta"]["truncated"] = True
    return body


@dataclass
class Case:
    """One list kind: how to make a first page that ends in memory, and what page 2 holds."""

    name: str
    tool: str
    args: dict[str, Any]
    path: str
    page1: Any
    page2: Any
    expect: str
    free: bool = False
    which: int = 0
    """Which handle of the first result continues (same_name_domains has two)."""
    setup: list[tuple[str, dict[str, Any], str, Any]] = field(default_factory=list)
    cursor: str = "C1"
    """The cursor the first page hands out."""
    extra: tuple[str, ...] = ()
    """Request parameters the continuation adds besides ``cursor``."""


def _cases() -> list[Case]:
    named = [
        fx.name_match(f"{c}.example.com", f"203.0.113.{i}", type="A") for i, c in enumerate("ab")
    ]
    more = [fx.name_match("c.example.com", "203.0.113.3", type="A")]
    own = [fx.hostname_row(f"h{i}.example.com") for i in range(3)]
    same = [fx.candidate(f"{host}.example.org") for host in ("one", "two", "three")]
    both = fx.find_domains_body(own, same, own_cursor="OWN2", same_cursor="SAME2")
    sig = fx.signal("dkim_key", KEY, 3, "used", "subject")
    related_page1 = fx.related_body(
        [
            fx.related_match(
                "example.net", "subject", "high", ["ns_host"], "Shares a name server."
            ),
            fx.related_match("example.org", "review", "low", ["name_label"], "Same first label."),
        ],
        [sig],
        next_cursor="C1",
    )
    related_page2 = fx.related_body(
        [
            fx.related_match(
                "more.example.net", "review", "low", ["name_label"], "Same first label."
            )
        ],
        [],
        units=1,
    )
    inv_page1 = _with_cursor(fx.investigations_body([fx.investigation(INV, "First")]))
    inv_page2 = fx.investigations_body(
        [fx.investigation("66666666-2222-3333-4444-555555555555", "Second")]
    )
    return [
        Case(
            "hostnames",
            "list_subdomains",
            {"domain": "example.com", "rows": 3},
            "/v1/hostnames/",
            fx.hostnames_body(
                3, total=6, next_cursor="C1", units_to_complete=1, units_remaining=80
            ),
            fx.hostnames_body(3, start=3, total=6, units_to_complete=0, units_remaining=79),
            "h3.example.com",
        ),
        Case(
            "related",
            "related_domains",
            {"seed": "example.com", "rows": 2},
            "/v1/related/",
            related_page1,
            related_page2,
            "more.example.net",
        ),
        Case(
            "expand",
            "expand_signal",
            {"signal": "s1", "rows": 2},
            "/v1/related/expand/",
            fx.expansion_body("dkim_key", KEY, ["example.net", "example.org"], next_cursor="C1"),
            fx.expansion_body("dkim_key", KEY, ["more.example.net"]),
            "more.example.net",
            setup=[
                (
                    "related_domains",
                    {"seed": "example.com"},
                    "/v1/related/",
                    fx.related_body([], [sig]),
                )
            ],
        ),
        Case(
            "reverse-ip",
            "reverse_ip",
            {"address": "203.0.113.7", "rows": 2},
            "/v1/reverse-ip/",
            fx.reverse_body(["a.example.com", "b.example.com"], next_cursor="C1"),
            fx.reverse_body(["c.example.com"]),
            "c.example.com",
        ),
        Case(
            "cidr",
            "reverse_ip",
            {"address": "203.0.113.0/24", "rows": 2},
            "/v1/cidr/",
            fx.search_body(named, next_cursor="C1", total_or_estimated_count=3),
            fx.search_body(more, total_or_estimated_count=3),
            "c.example.com",
        ),
        Case(
            "value-search",
            "who_uses_host",
            {"host": "ns1.example.com", "rtype": "NS", "rows": 2},
            "/v1/value-search/",
            fx.search_body(named, next_cursor="C1", total_or_estimated_count=3),
            fx.search_body(more, total_or_estimated_count=3),
            "c.example.com",
        ),
        Case(
            "txt-search",
            "search_txt",
            {"text": "^v=spf1", "regex": True, "rows": 2},
            "/v1/txt-search/",
            fx.search_body(named, next_cursor="C1", total_or_estimated_count=3),
            fx.search_body(more, total_or_estimated_count=3),
            "c.example.com",
        ),
        Case(
            "same-name own names",
            "same_name_domains",
            {"domain": "example.com", "rows": 3},
            "/v1/find-domains/",
            both,
            fx.find_domains_body([fx.hostname_row("h9.example.com")], []),
            "h9.example.com",
            which=0,
            cursor="OWN2",
            extra=("source=own",),
        ),
        Case(
            "same-name domains",
            "same_name_domains",
            {"domain": "example.com", "rows": 3},
            "/v1/find-domains/",
            both,
            fx.find_domains_body([], [fx.candidate("more.example.net")]),
            "more.example.net",
            which=1,
            cursor="SAME2",
            extra=("source=same_name",),
        ),
        Case(
            "investigations",
            "list_investigations",
            {"rows": 1},
            "/v1/investigations/",
            inv_page1,
            inv_page2,
            "Second",
            free=True,
        ),
        Case(
            "investigation items",
            "get_investigation",
            {"id": INV, "classes": ["subject"], "types": ["domain"], "rows": 1},
            f"/v1/investigations/{INV}/",
            fx.investigation_body(INV, [fx.item("example.net")], next_cursor="C1"),
            fx.investigation_body(INV, [fx.item("more.example.net")]),
            "more.example.net",
            free=True,
        ),
    ]


CASES = _cases()
IDS = [c.name for c in CASES]


def handle_of(first: str, which: int = 0) -> str:
    found = re.findall(r'next_page\("(c\d+)"\)', first)
    return str(found[which])


def pairs(request: httpx.Request) -> set[str]:
    """The query as it went over the wire: encoded ``name=value`` pairs, byte for byte."""
    return set(request.url.query.decode().split("&")) - {""}


async def run_first(rig: Rig, case: Case) -> str:
    for tool, args, path, reply in case.setup:
        rig.api.reply(path, reply)
        await rig.call(tool, **args)
    rig.api.reply(case.path, case.page1, case.page2)
    text: str = await rig.call(case.tool, **case.args)
    return text


@pytest.mark.parametrize("case", CASES, ids=IDS)
async def test_page_two_from_the_api_renders_real_rows(case: Case, open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        first = await run_first(rig, case)
        handle = handle_of(first, case.which)
        before = len(rig.api.calls(case.path))
        second = await rig.call("next_page", cursor=handle, rows=40)
        assert len(rig.api.calls(case.path)) == before + 1
        rows = [row for table in tables(second).values() for row in table]
        assert rows, second
        for row in rows:  # no blank rows, no dropped columns
            assert any(cell != "-" for cell in row.values()), row
        assert any(case.expect in value(cell) for row in rows for cell in row.values()), second
        # the continuation carries the original parameters byte for byte, plus the cursor
        original = pairs(rig.api.calls(case.path)[before - 1])
        carried = pairs(rig.api.calls(case.path)[before])
        assert original <= carried
        assert carried - original == {f"cursor={case.cursor}", *case.extra}
        assert not any(p.startswith("limit=") for p in carried)


@pytest.mark.parametrize("case", CASES, ids=IDS)
async def test_the_stated_cost_of_the_next_page_is_the_charge(
    case: Case, open_rig: OpenRig
) -> None:
    """the more: line says what the next page costs, and that is what is charged."""
    async with open_rig() as rig:
        first = await run_first(rig, case)
        handle = handle_of(first, case.which)
        line = next(ln for ln in split(first)[0] if ln.startswith(f'more: next_page("{handle}")'))
        assert "fetches the next page" in line
        if case.free:
            assert line.endswith(": free (0 units).")
            charge = "cost: 0 units charged."
        else:
            assert line.endswith(", 1 unit.")
            charge = "cost: 1 unit charged."
        second = await rig.call("next_page", cursor=handle)
        assert charge in second


async def test_free_lists_reserve_nothing_under_the_cap(open_rig: OpenRig) -> None:
    async with open_rig(NDXER_MCP_MAX_UNITS="2") as rig:
        free = next(c for c in CASES if c.name == "investigations")
        paid = next(c for c in CASES if c.name == "hostnames")
        free_text = await run_first(rig, free)
        paid_text = await run_first(rig, paid)  # 1 unit
        rig.api.reply("/v1/reverse-ip/", fx.reverse_body(["a.example.com"]))
        await rig.call("reverse_ip", address="203.0.113.7")  # 1 unit: the cap is used up
        refused = await rig.fail("next_page", cursor=handle_of(paid_text))
        assert "NDXER_MCP_MAX_UNITS" in refused
        again = await rig.call("next_page", cursor=handle_of(free_text))
        assert "Second" in again
        assert "cost: 0 units charged." in again


async def test_two_concurrent_next_pages_fetch_one_page(open_rig: OpenRig) -> None:
    async with open_rig() as rig:

        async def slow(_: httpx.Request) -> httpx.Response:
            await rig.clock.sleep(1)
            return httpx.Response(
                200, json=fx.hostnames_body(25, start=3, total=28, units_to_complete=0)
            )

        rig.api.reply(
            "/v1/hostnames/",
            fx.hostnames_body(3, total=28, next_cursor="C1", units_to_complete=1),
            slow,
        )
        first = await rig.call("list_subdomains", domain="example.com", rows=3)
        handle = handle_of(first)
        results = await asyncio.gather(
            rig.call("next_page", cursor=handle, rows=10),
            rig.call("next_page", cursor=handle, rows=10),
        )
        assert len(rig.api.calls("/v1/hostnames/")) == 2  # the first page and exactly one more
        ranges = sorted(
            tuple(map(int, m)) for r in results for m in re.findall(r"Showing (\d+)-(\d+)\.", r)
        )
        assert ranges == [(4, 13), (14, 23)]
        names = [value(row["name"]) for r in results for row in tables(r)[""]]
        assert len(names) == len(set(names)) == 20
        charged = sorted(re.findall(r"cost: (\d) unit", r)[0] for r in results)
        assert charged == ["0", "1"]


async def test_finish_line_agrees_with_the_cost_line_on_later_free_slices(
    open_rig: OpenRig,
) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/hostnames/",
            fx.hostnames_body(
                25, total=100, next_cursor="C1", units_to_complete=3, units_remaining=50
            ),
        )
        first = await rig.call("list_subdomains", domain="example.com", rows=10)
        assert "Paging the rest of this list costs 3 units more; 50 left this period." in first
        rig.api.reply("/v1/reverse-ip/", fx.reverse_body(["a.example.com"]))
        await rig.call("reverse_ip", address="203.0.113.7")
        later = await rig.call("next_page", cursor=handle_of(first), rows=10)
        lines = split(later)[0]
        assert any("~49 left this period." in ln for ln in lines if ln.startswith("cost:"))
        finish = next(ln for ln in lines if ln.startswith("Paging the rest"))
        assert finish == "Paging the rest of this list costs 3 units more; 49 left this period."


async def test_same_name_continuation_is_titled_by_its_list(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        for case, title in (
            (next(c for c in CASES if c.name == "same-name own names"), "names under example.com"),
            (
                next(c for c in CASES if c.name == "same-name domains"),
                "same-name domains for example.com",
            ),
        ):
            first = await run_first(rig, case)
            assert title in first
            handle = handle_of(first, case.which)
            text = await rig.call("next_page", cursor=handle)
            assert split(text)[0][0].startswith(f'next_page("{handle}") of {title}: ')
            assert "same_name_domains example.com" not in text
