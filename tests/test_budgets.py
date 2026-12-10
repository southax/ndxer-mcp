"""size budgets of every default result."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Any

import fixtures as fx
from conftest import Rig
from helpers import GOLDEN, tables

OpenRig = Callable[..., AbstractAsyncContextManager[Rig]]
LIMIT = 8000
INV = "11111111-2222-3333-4444-555555555555"


def test_every_golden_result_is_within_the_budget() -> None:
    files = sorted(GOLDEN.glob("*.txt"))
    assert len(files) >= 20
    for path in files:
        assert len(path.read_text()) <= LIMIT, path.name


async def test_a_thousand_row_page(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/hostnames/", fx.hostnames_body(1000, total=1000))
        default = await rig.call("list_subdomains", domain="example.com")
        biggest = await rig.call("list_subdomains", domain="example.com", rows=200)
        assert len(default) <= LIMIT
        assert len(biggest) <= LIMIT
        assert 'more: next_page("c1")' in default
        # the rows left out are counted, and reachable for free
        shown = len(tables(default)[""])
        assert f"Showing 1-{shown}." in default
        assert len(rig.api.calls("/v1/hostnames/")) == 2  # one per call above; paging never started


async def test_forty_long_txt_values(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rows = [fx.name_match(f"n{i}.example.com", f"token{i}=" + "x" * 1000) for i in range(40)]
        rig.api.reply("/v1/txt-search/", fx.search_body(rows, total_or_estimated_count=40))
        text = await rig.call("search_txt", text="token")
        assert len(text) <= LIMIT
        shown = len(tables(text)[""])
        assert 0 < shown < 40
        assert f"Showing 1-{shown}." in text
        assert "[cut at 200 of 1007 chars]" in text
        rig.api.reply(
            "/v1/dns/",
            fx.dns_body(
                "example.com",
                [fx.dns_record("TXT", "example.com", f"t{i}=" + "y" * 1000) for i in range(40)],
            ),
        )
        dns = await rig.call("dns_records", names=["example.com"])
        assert len(dns) <= LIMIT
        assert "[cut at 500 of 1003 chars]" in dns


async def test_long_related_investigation_and_item_text(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        long = "word " * 200
        matches = [
            fx.related_match(f"d{i}.example.net", "review", "low", ["ns_host"], long)
            for i in range(40)
        ]
        sigs = [fx.signal("ns_host", "k" * 400 + str(i), 3, "used", "subject") for i in range(40)]
        rig.api.reply("/v1/related/", fx.related_body(matches, sigs))
        related = await rig.call("related_domains", seed="example.com")
        assert len(related) <= LIMIT
        rig.api.reply(
            "/v1/investigations/",
            fx.investigations_body(
                [
                    fx.investigation(f"{i:08d}-2222-3333-4444-555555555555", long, description=long)
                    for i in range(40)
                ]
            ),
        )
        assert len(await rig.call("list_investigations")) <= LIMIT
        items: list[dict[str, Any]] = [
            fx.item(f"d{i}.example.net", reasons=[long]) for i in range(40)
        ]
        rig.api.reply(f"/v1/investigations/{INV}/", fx.investigation_body(INV, items))
        assert len(await rig.call("get_investigation", id=INV)) <= LIMIT
        rig.api.reply(
            "/v1/find-domains/",
            fx.find_domains_body(
                [fx.hostname_row(f"h{i}.example.com") for i in range(25)],
                [fx.candidate(f"example{i}.net") for i in range(25)],
            ),
        )
        assert len(await rig.call("same_name_domains", domain="example.com")) <= LIMIT
