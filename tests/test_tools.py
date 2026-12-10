"""Every tool end to end: real MCP server, in-memory MCP client, fake HTTP API."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Any

import httpx
import pytest

import fixtures as fx
from conftest import CANARY, Rig
from helpers import OPEN, golden, split, tables
from ndxer_mcp import server as srv
from ndxer_mcp.errors import NdxerError

OpenRig = Callable[..., AbstractAsyncContextManager[Rig]]
INV = "11111111-2222-3333-4444-555555555555"


def pending_body(**over: Any) -> dict[str, Any]:
    return fx.dns_body("example.org", [], posture=False, status="pending", **over)


# -- the tool list ------------------------------------------------------------------------------


async def test_tool_list_order_annotations_and_size(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        listing = await rig.mcp.list_tools()
        names = [t.name for t in listing.tools]
        assert names == [
            "account_usage",
            "dns_records",
            "list_subdomains",
            "related_domains",
            "expand_signal",
            "same_name_domains",
            "reverse_ip",
            "who_uses_host",
            "search_txt",
            "list_investigations",
            "get_investigation",
            "next_page",
        ]
        for tool in listing.tools:
            assert tool.title
            assert tool.output_schema is None
            assert tool.annotations is not None
            assert tool.annotations.read_only_hint is True
            assert tool.annotations.open_world_hint is True
            assert tool.description == srv.DESCRIPTIONS[tool.name]
        wire = json.dumps(
            [t.model_dump(by_alias=True, exclude_none=True) for t in listing.tools],
            separators=(",", ":"),
        )
        assert len(wire) <= 10_000
        assert rig.server.instructions == srv.INSTRUCTIONS
        assert len(srv.INSTRUCTIONS) <= 1200


async def test_descriptions_keep_the_designed_wording() -> None:
    d = srv.DESCRIPTIONS
    assert d["related_domains"].endswith(
        "Evidence, not proof of ownership. First call costs 1 to 8 units."
    )
    assert d["same_name_domains"].startswith("Domains with the same name under other suffixes")
    assert "(no wider than a /16 for IPv4 or a /32 for IPv6)" in d["reverse_ip"]
    assert d["expand_signal"].endswith("handles work until the server restarts. 1 unit.")
    assert d["next_page"].endswith("or cost 1 unit.")


# -- account_usage ------------------------------------------------------------------------------


async def test_account_usage(open_rig: OpenRig) -> None:
    async with open_rig(NDXER_MCP_MAX_UNITS="50") as rig:
        text = await rig.call("account_usage")
        golden("account_usage", text)
        assert "@example.com" not in text
        assert "acct_example" not in text
        assert CANARY not in text


async def test_account_usage_shows_config_notices(open_rig: OpenRig, home: Any) -> None:
    env = home / ".ndxer.env"
    env.write_text(f"NDXER_API_KEY={CANARY}\n")
    env.chmod(0o640)
    async with open_rig(key=False) as rig:
        # No NDXER_API_KEY in the process environment: the key comes from the file.
        text = await rig.call("account_usage")
        assert "notice:" in text
        assert "chmod 600" in text
        assert ".ndxer.env" in text


# -- dns_records --------------------------------------------------------------------------------


async def test_dns_records_one_name(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/dns/", fx.standard_dns())
        text = await rig.call("dns_records", names=["example.com"])
        golden("dns_records", text)
        assert rig.api.params(rig.api.calls("/v1/dns/")[0]) == {"name": "example.com"}


async def test_dns_records_mixed_outcomes(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        polls = {"n": 0}

        def by_name(request: httpx.Request) -> Any:
            name = request.url.params["name"]
            if name == "example.com":
                return fx.standard_dns()
            if name == "example.net":
                return fx.dns_body("example.net", [], posture=False)
            if name == "example.org":
                polls["n"] += 1
                body = pending_body(units_charged=1 if polls["n"] == 1 else 0)
                return (202, body, {"Retry-After": "2"})
            return (503, {"error": {"code": "unavailable", "message": "x", "request_id": "r9"}})

        rig.api.reply("/v1/dns/", by_name)
        text = await rig.call(
            "dns_records",
            names=["example.com", "example.net", "example.org", "www.example.com", "example.com"],
        )
        golden("dns_records_mixed", text)
        # The duplicate name is asked once; the pending name is repeated while the deadline lasts.
        asked = [r.url.params["name"] for r in rig.api.calls("/v1/dns/")]
        assert asked.count("example.com") == 1
        assert asked.count("example.org") > 1


async def test_dns_records_all_failing_for_an_account_reason_is_an_error(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/dns/",
            (
                403,
                fx.meta()
                | {
                    "error": {
                        "code": "quota_exceeded",
                        "message": "Used up until 2027-01-01.",
                        "request_id": "r1",
                    }
                },
            ),
        )
        text = await rig.fail("dns_records", names=["example.com", "example.net"])
        assert "Used up until 2027-01-01." in text
        assert "https://ndxer.com/pricing/" in text
        assert "request_id=r1" in text


async def test_dns_records_one_unit_per_name_is_reserved(open_rig: OpenRig) -> None:
    async with open_rig(NDXER_MCP_MAX_UNITS="2") as rig:
        text = await rig.fail("dns_records", names=["example.com", "example.net", "example.org"])
        assert "cap" in text
        assert "NDXER_MCP_MAX_UNITS" in text
        assert rig.api.requests == []
        rig.api.reply("/v1/dns/", fx.standard_dns())
        await rig.call("dns_records", names=["example.com", "example.net"])
        assert len(rig.api.calls("/v1/dns/")) == 2


async def test_dns_records_long_txt_goes_behind_a_free_handle(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        records = [
            fx.dns_record("TXT", "example.com", f"token-{i}=" + "v" * 700) for i in range(40)
        ]
        rig.api.reply("/v1/dns/", fx.dns_body("example.com", records))
        first = await rig.call("dns_records", names=["example.com"])
        assert len(first) <= 8000
        assert 'more: next_page("c1") shows the next records of example.com: free' in first
        assert "[cut at 500 of 708 chars]" in first
        before = len(rig.api.requests)
        second = await rig.call("next_page", cursor="c1")
        assert len(rig.api.requests) == before
        assert "cost: 0 units charged" in second
        assert len(second) <= 8000


async def test_dns_records_validates_names(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        assert "name must not be empty" in await rig.fail("dns_records", names=["  "])
        too_many = await rig.fail("dns_records", names=[f"n{i}.example.com" for i in range(11)])
        assert "too_long" in too_many
        assert rig.api.requests == []


async def test_dns_records_budget_across_many_names(open_rig: OpenRig) -> None:
    async with open_rig() as rig:

        def many(request: httpx.Request) -> Any:
            name = request.url.params["name"]
            records = [fx.dns_record("TXT", name, f"v{i}=" + "w" * 400) for i in range(12)]
            return fx.dns_body(name, records)

        rig.api.reply("/v1/dns/", many)
        names = [f"d{i}.example.com" for i in range(10)]
        text = await rig.call("dns_records", names=names)
        assert len(text) <= 8000
        assert text.count("more: next_page(") >= 1
        for line in split(text)[0]:
            assert len(line) < 1000


# -- list_subdomains ----------------------------------------------------------------------------

RELATED_HINT = {
    "subject_count": 3,
    "review_count": 12,
    "web_url": "https://ndxer.com/app/investigations/",
    "api_path": "/v1/related/",
}


async def test_list_subdomains_first_page_cannot_be_finished(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/hostnames/",
            fx.hostnames_body(
                25,
                total=6134,
                next_cursor="CUR1",
                units_to_complete=245,
                units_remaining=241,
                related=RELATED_HINT,
            ),
        )
        text = await rig.call("list_subdomains", domain="example.com")
        golden("list_subdomains", text)
        assert "the list cannot be finished this period" in text
        # ceil((6134 - 25) / 25): the API's own formula (contract/llms-full.txt)
        assert "costs 245 units more" in text
        assert "limit" not in rig.api.calls("/v1/hostnames/")[0].url.params


async def test_list_subdomains_can_be_finished(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/hostnames/",
            fx.hostnames_body(
                25, total=60, next_cursor="CUR1", units_to_complete=2, units_remaining=200
            ),
        )
        text = await rig.call("list_subdomains", domain="example.com", rows=10)
        assert "Paging the rest of this list costs 2 units more; 200 left this period." in text
        assert "Showing 1-10." in text
        assert 'more: next_page("c1") shows the next hostnames from this page: free' in text


async def test_next_page_serves_memory_for_free_then_fetches_once(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/hostnames/",
            fx.hostnames_body(
                25, total=40, next_cursor="CUR1", units_to_complete=1, units_remaining=80
            ),
            fx.hostnames_body(15, start=25, total=40, units_to_complete=0, units_remaining=79),
        )
        await rig.call("list_subdomains", domain="example.com", rows=20)
        used = len(rig.api.requests)
        free = await rig.call("next_page", cursor="c1", rows=20)
        assert len(rig.api.requests) == used  # 0 requests: served from memory
        assert "Showing 21-25." in free
        assert 'more: next_page("c1") fetches the next page, 1 unit.' in free
        assert "cost: 0 units charged" in free
        paid = await rig.call("next_page", cursor="c1", rows=40)
        assert len(rig.api.requests) == used + 1  # exactly one request for the next API page
        assert rig.api.params(rig.api.requests[-1]) == {"q": "example.com", "cursor": "CUR1"}
        assert "Showing 26-40." in paid
        assert "cost: 1 unit charged" in paid
        assert "That is the end of the list." in paid
        assert "more:" not in paid
        done = await rig.call("next_page", cursor="c1")
        assert "end of the list" in done
        assert len(rig.api.requests) == used + 1


async def test_unknown_handle(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        text = await rig.fail("next_page", cursor="c9")
        assert 'Unknown handle "c9".' in text
        assert "Start again with the original tool" in text
        assert "free again for an hour" in text
        assert rig.api.requests == []


async def test_next_page_accepts_a_handle_as_printed(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/hostnames/", fx.hostnames_body(5, total=9, next_cursor="C"))
        await rig.call("list_subdomains", domain="example.com", rows=2)
        assert "Showing 3-4." in await rig.call("next_page", cursor='next_page("c1")', rows=2)


async def test_invalid_cursor_tells_the_model_to_start_again(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/hostnames/",
            fx.hostnames_body(2, total=9, next_cursor="OLD"),
            (400, {"error": {"code": "invalid_cursor", "message": "m", "request_id": "r5"}}),
        )
        await rig.call("list_subdomains", domain="example.com", rows=2)
        text = await rig.fail("next_page", cursor="c1")
        assert "Start again with the original tool" in text
        assert "request_id=r5" in text


async def test_partial_first_page(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/hostnames/",
            fx.hostnames_body(
                30, total=30, next_cursor="CUR", status="partial", units_to_complete=5
            ),
        )
        text = await rig.call("list_subdomains", domain="example.com", rows=10)
        golden("list_subdomains_partial", text)
        assert text.startswith("PARTIAL: ndxer is still adding names for this domain.")
        # The rows in memory can be read; no handle fetches a further API page.
        assert "fetches the next page" not in text
        await rig.call("next_page", cursor="c1", rows=10)
        last = await rig.call("next_page", cursor="c1", rows=10)
        assert "Showing 21-30." in last
        assert "more:" not in last
        done = await rig.call("next_page", cursor="c1")
        assert "first page was partial" in done
        assert len(rig.api.calls("/v1/hostnames/")) == 1


async def test_pending_then_done(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        pending = fx.hostnames_body(0, total=0, status="pending")
        repeat = fx.hostnames_body(0, total=0, status="pending", units_charged=0)
        rig.api.reply(
            "/v1/hostnames/",
            (202, pending, {"Retry-After": "2"}),
            (202, repeat, {"Retry-After": "2"}),
        )
        text = await rig.call("list_subdomains", domain="example.org")
        golden("list_subdomains_pending", text)
        assert text.startswith("PENDING: list_subdomains example.org.")
        assert "the repeat is free" in text
        assert "1 unit charged" in text


async def test_empty_answer_says_none_observed(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/hostnames/", fx.hostnames_body(0, total=0))
        text = await rig.call("list_subdomains", domain="example.org")
        golden("list_subdomains_empty", text)
        assert text.startswith("NONE OBSERVED:")
        assert "does not exist" not in text
        assert OPEN not in text


async def test_unknown_fields_are_ignored(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        body = fx.hostnames_body(2, total=2)
        body["brand_new"] = {"x": 1}
        body["meta"]["brand_new"] = [1]
        body["matches"][0]["brand_new"] = "x"
        body["matches"][0]["seen_as"].append("future_position")
        rig.api.reply("/v1/hostnames/", body)
        text = await rig.call("list_subdomains", domain="example.com")
        assert "h0.example.com\towner,future_position" in text


# -- related_domains and expand_signal ------------------------------------------------------------


def related_fixture(**over: Any) -> dict[str, Any]:
    matches = [
        fx.related_match(
            "example.net",
            "subject",
            "high",
            ["verify_token", "ns_host"],
            "Shares a verification token with example.com.",
        ),
        fx.related_match("example.org", "review", "low", ["name_label"], "Same first label."),
    ]
    signals = [
        fx.signal("ns_host", "ns1.example.com", 12, "used", "subject"),
        fx.signal("mx_host", "mx.example.net", 4000, "common", "infrastructure"),
        fx.signal(
            "spf_include",
            "_spf.example.net",
            900,
            "shared",
            "infrastructure",
            provider_name="Example Mail",
            provider="example-mail",
        ),
        fx.signal("dkim_key", "k=rsa; p=AAAA", 1, "unique", "review"),
        fx.signal("verify_token", "token-1", 2, "used", "subject"),
    ]
    return fx.related_body(over.pop("matches", matches), over.pop("signals", signals), **over)


async def test_related_domains(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/related/", related_fixture())
        text = await rig.call("related_domains", seed="example.com")
        golden("related_domains", text)
        assert rig.api.params(rig.api.calls("/v1/related/")[0]) == {"q": "example.com"}
        assert "# seed signals" in text


async def test_related_domains_prints_every_class_and_a_mailbox_seed(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/related/", related_fixture())
        text = await rig.call("related_domains", seed="hostmaster@example.com")
        assert rig.api.params(rig.api.calls("/v1/related/")[0]) == {"q": "hostmaster@example.com"}
        rows = tables(text)["matches"]
        assert {r["class"] for r in rows} == {"subject", "review"}
        assert rows[0]["kinds"] == "verify_token,ns_host"


async def test_related_domains_on_shared_infrastructure(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/related/", related_fixture(matches=[], shared_provider="Example Cloud"))
        text = await rig.call("related_domains", seed="203.0.113.7")
        golden("related_domains_shared", text)
        assert text.startswith(
            "SHARED INFRASTRUCTURE: 203.0.113.7 is in a shared provider range; related_domains "
            "lists no matches for such an address by design. Do not retry or expand its signals."
        )
        assert "NONE OBSERVED" not in text
        assert "expand_signal" not in text
        assert "Example Cloud" not in "\n".join(split(text)[0])  # the provider name is in the fence
        assert "Example Cloud" in "\n".join(split(text)[1])


async def test_related_domains_pending_and_cut_off(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/related/", (202, fx.related_body([], [], status="pending"), {"Retry-After": "2"})
        )
        text = await rig.call("related_domains", seed="example.org")
        assert text.startswith("PENDING: related_domains example.org.")
        # a pending answer was charged: the ledger shows it
        assert "units charged" in text

    # the worst case of a first related call is 8 units. A cut-off settles it as "up to 8",
    # and the first line and the cost line say the same thing.
    async with open_rig() as rig:

        async def held(_: httpx.Request) -> httpx.Response:
            await rig.clock.sleep(60)
            return httpx.Response(200, json=related_fixture())

        rig.api.reply("/v1/related/", held)
        started = rig.clock.now
        cut = await rig.call("related_domains", seed="example.org")
        assert rig.clock.now - started <= 46
        first, cost = (
            split(cut)[0][0],
            next(line for line in split(cut)[0] if line.startswith("cost:")),
        )
        assert first.startswith("NO ANSWER: related_domains example.org:")
        sentence = "may have been charged up to 8 units; if it was, the same call within an hour"
        assert sentence in first
        assert sentence in cost
        assert "Session up to 8 units." in cost
        assert "may have been charged 1 unit" not in cut
        # The next call reads /v1/me/ again (free): units left is exact, not 8 phantom units short.
        me_before = len(rig.api.calls("/v1/me/"))
        rig.api.reply("/v1/reverse-ip/", fx.reverse_body(["a.example.com"]))
        after = await rig.call("reverse_ip", address="203.0.113.7")
        assert len(rig.api.calls("/v1/me/")) == me_before + 1
        assert "cost: 1 unit charged. Session up to 9 units. ~89 left this period." in after
        # no further refresh once the reading is fresh
        await rig.call("reverse_ip", address="203.0.113.8")
        assert len(rig.api.calls("/v1/me/")) == me_before + 1


async def test_related_domains_signals_are_bounded(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        many = [fx.signal("ns_host", f"ns{i}.example.net", 3, "used", "review") for i in range(40)]
        rig.api.reply("/v1/related/", related_fixture(signals=many))
        text = await rig.call("related_domains", seed="example.com")
        shown = len(tables(text)["seed signals"])
        assert 0 < shown <= 30
        assert f"{40 - shown} more seed signals were not listed" in text
        assert len(text) <= 8000


async def test_expand_signal_sends_the_exact_key_bytes(open_rig: OpenRig) -> None:
    key = "k=rsa; p=a+b/c d=é"
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/related/",
            related_fixture(signals=[fx.signal("dkim_key", key, 7, "used", "subject")]),
        )
        rig.api.reply(
            "/v1/related/expand/",
            fx.expansion_body("dkim_key", key, ["example.net", "example.org"]),
        )
        await rig.call("related_domains", seed="example.com")
        text = await rig.call("expand_signal", signal="s1")
        request = rig.api.calls("/v1/related/expand/")[0]
        assert rig.api.params(request) == {"kind": "dkim_key", "key": key}
        raw = str(request.url)
        assert "key=k%3Drsa%3B%20p%3Da%2Bb%2Fc%20d%3D%C3%A9" in raw
        assert text.startswith("expand_signal signal s1 (dkim_key, 18 chars)")
        golden("expand_signal", text)


async def test_expand_signal_refuses_known_unexpandable_signals(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/related/", related_fixture())
        rig.api.reply("/v1/related/expand/", fx.expansion_body("ns_host", "x", []))
        await rig.call("related_domains", seed="example.com")
        before = len(rig.api.requests)
        for handle, status in (("s3", "common"), ("s4", "shared"), ("s5", "unique")):
            text = await rig.call("expand_signal", signal=handle)
            assert text.startswith("NOT EXPANDED:")
            assert f"has status {status}" in text
            assert "No request was sent." in text
        by_value = await rig.call("expand_signal", kind="mx_host", key="mx.example.net")
        assert by_value.startswith("NOT EXPANDED:")
        assert len(rig.api.requests) == before


async def test_expand_signal_by_kind_and_key_and_empty_statuses(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        for status in ("common", "shared", "unique", "unknown", "odd"):
            rig.api.reply(
                "/v1/related/expand/", fx.expansion_body("ns_host", "ns9.example.net", [], status)
            )
            text = await rig.call("expand_signal", kind="ns_host", key="ns9.example.net")
            shown = status if status != "odd" else "not recognized"
            assert f"status {shown}, no domains listed" in text
            assert "whatever the status" not in text
            assert "cost: 1 unit charged" in text
        assert rig.api.params(rig.api.calls("/v1/related/expand/")[0]) == {
            "kind": "ns_host",
            "key": "ns9.example.net",
        }


async def test_expand_signal_argument_errors(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        assert "Unknown signal" in await rig.fail("expand_signal", signal="s5")
        assert "not both" in await rig.fail("expand_signal", signal="s1", kind="ns_host")
        assert "both kind and key" in await rig.fail("expand_signal")
        assert "both kind and key" in await rig.fail("expand_signal", kind="ns_host")
        assert rig.api.requests == []


# -- same_name_domains ----------------------------------------------------------------------------


def find_fixture(**over: Any) -> dict[str, Any]:
    own = [fx.hostname_row(f"h{i}.example.com") for i in range(3)]
    same = [fx.candidate(f"example.{tld}") for tld in ("net", "org", "io")]
    return fx.find_domains_body(
        over.pop("own", own), over.pop("same", same), own_cursor="OWN2", same_cursor="SAME2", **over
    )


async def test_same_name_domains_has_two_handles(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/find-domains/",
            find_fixture(),
            find_fixture(same=[fx.candidate("more.example.net")]),
        )
        text = await rig.call("same_name_domains", domain="example.com", rows=2)
        golden("same_name_domains", text)
        assert 'next_page("c1")' in text
        assert 'next_page("c2")' in text
        assert set(tables(text)) == {
            "own names",
            "same-name domains (leads to review, not proof of ownership)",
        }
        # Continue the second list: the API's own source and cursor live behind the handle.
        await rig.call("next_page", cursor="c2", rows=10)
        again = await rig.call("next_page", cursor="c2", rows=10)
        assert "more.example.net" in again
        request = rig.api.calls("/v1/find-domains/")[1]
        assert rig.api.params(request) == {
            "q": "example.com",
            "source": "same_name",
            "cursor": "SAME2",
        }


async def test_same_name_domains_survives_one_list_being_unavailable(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/find-domains/",
            fx.find_domains_body(
                [], [fx.candidate("example.net")], own_status="unavailable", own_error="timeout"
            ),
        )
        text = await rig.call("same_name_domains", domain="example.com")
        golden("same_name_domains_unavailable", text)
        assert "UNAVAILABLE (timeout)" in text
        assert "example.net" in text


async def test_same_name_domains_other_statuses(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/find-domains/",
            fx.find_domains_body([], [], own_status="available", same_status="not_indexed"),
            fx.find_domains_body([], [], same_status="limited"),
        )
        first = await rig.call("same_name_domains", domain="example.com")
        assert "no same-name data observed by ndxer for this domain" in first
        assert "NONE OBSERVED" in first
        second = await rig.call("same_name_domains", domain="example.com")
        assert "too many domains to list" in second


# -- reverse_ip, who_uses_host, search_txt ---------------------------------------------------------


async def test_reverse_ip(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/reverse-ip/", fx.reverse_body(["a.example.com", "b.example.net"]))
        text = await rig.call("reverse_ip", address="203.0.113.7")
        golden("reverse_ip", text)
        assert rig.api.params(rig.api.calls("/v1/reverse-ip/")[0]) == {"ip": "203.0.113.7"}


async def test_reverse_ip_routes_a_range_to_cidr(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rows = [fx.name_match("a.example.com", "203.0.113.7", type="A")]
        rig.api.reply("/v1/cidr/", fx.search_body(rows, total_or_estimated_count=1))
        text = await rig.call("reverse_ip", address="203.0.113.0/24")
        golden("reverse_ip_cidr", text)
        assert rig.api.paid_paths == ["/v1/cidr/"]
        assert rig.api.params(rig.api.calls("/v1/cidr/")[0]) == {"q": "203.0.113.0/24"}


async def test_reverse_ip_on_shared_infrastructure(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        context = {
            "shared": True,
            "provider": "example-cdn",
            "provider_name": "Example CDN",
            "note": "n",
        }
        rig.api.reply(
            "/v1/reverse-ip/", fx.reverse_body(["a.example.com"], provider_context=context)
        )
        text = await rig.call("reverse_ip", address="203.0.113.7")
        golden("reverse_ip_shared", text)
        assert text.startswith("SHARED INFRASTRUCTURE: 203.0.113.7")


async def test_who_uses_host(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rows = [fx.name_match("a.example.com", "ns1.example.com", type="NS")]
        rig.api.reply("/v1/value-search/", fx.search_body(rows, total_or_estimated_count=1))
        text = await rig.call("who_uses_host", host="ns1.example.com", rtype="NS")
        golden("who_uses_host", text)
        assert rig.api.params(rig.api.calls("/v1/value-search/")[0]) == {
            "rtype": "NS",
            "q": "ns1.example.com",
        }


async def test_search_txt(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rows = [
            fx.name_match("a.example.com", "example-site-verification=abc123"),
            fx.name_match("b.example.com", "example-site-verification=" + "z" * 300),
        ]
        rig.api.reply(
            "/v1/txt-search/",
            fx.search_body(rows, total_or_estimated_count=2, count_is_estimate=True),
        )
        text = await rig.call("search_txt", text="example-site-verification=")
        golden("search_txt", text)
        assert "~2 matches in total." in text
        assert rig.api.params(rig.api.calls("/v1/txt-search/")[0]) == {
            "q": "example-site-verification="
        }
        await rig.call("search_txt", text="^v=spf1", regex=True)
        assert rig.api.params(rig.api.calls("/v1/txt-search/")[1]) == {
            "q": "^v=spf1",
            "regex": "true",
        }


async def test_search_txt_argument_checks(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        assert "at least 3 characters" in await rig.fail("search_txt", text="ab")
        assert "at most 200 characters" in await rig.fail("search_txt", text="a" * 201, regex=True)
        assert rig.api.requests == []


# -- investigations --------------------------------------------------------------------------------


async def test_list_investigations(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/investigations/", fx.investigations_body([fx.investigation(INV, "Example")])
        )
        text = await rig.call("list_investigations")
        golden("list_investigations", text)
        assert rig.api.params(rig.api.calls("/v1/investigations/")[0]) == {}
        await rig.call("list_investigations", archived=True)
        assert rig.api.params(rig.api.calls("/v1/investigations/")[1]) == {"archived": "true"}


async def test_get_investigation_passes_class_and_type(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            f"/v1/investigations/{INV}/",
            fx.investigation_body(
                INV,
                [
                    fx.item("example.net"),
                    fx.item("ns1.example.com", "review", "value", value_kind="ns_host"),
                ],
            ),
        )
        text = await rig.call(
            "get_investigation", id=INV, classes=["subject", "review"], types=["domain", "value"]
        )
        golden("get_investigation", text)
        assert rig.api.params(rig.api.calls(f"/v1/investigations/{INV}/")[0]) == {
            "class": "subject,review",
            "type": "domain,value",
        }


async def test_get_investigation_rejects_a_bad_id_and_bad_classes(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        assert "investigation id" in await rig.fail("get_investigation", id="../me")
        assert "dismissed" in await rig.fail("get_investigation", id=INV, classes=["nope"])
        assert rig.api.requests == []


# -- cost, ledger, rate of requests ----------------------------------------------------------------


async def test_no_limit_parameter_is_ever_sent(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        api = rig.api
        api.reply("/v1/hostnames/", fx.hostnames_body(3, total=3))
        api.reply("/v1/related/", related_fixture())
        api.reply(
            "/v1/related/expand/", fx.expansion_body("ns_host", "ns1.example.com", ["example.net"])
        )
        api.reply("/v1/find-domains/", find_fixture())
        api.reply("/v1/reverse-ip/", fx.reverse_body(["a.example.com"]))
        api.reply("/v1/cidr/", fx.search_body([]))
        api.reply("/v1/value-search/", fx.search_body([]))
        api.reply("/v1/txt-search/", fx.search_body([]))
        api.reply("/v1/investigations/", fx.investigations_body([]))
        api.reply(f"/v1/investigations/{INV}/", fx.investigation_body(INV, []))
        api.reply("/v1/dns/", fx.standard_dns())
        await rig.call("list_subdomains", domain="example.com", rows=200)
        await rig.call("related_domains", seed="example.com", rows=1)
        await rig.call("expand_signal", signal="s1", rows=7)
        await rig.call("same_name_domains", domain="example.com", rows=3)
        await rig.call("reverse_ip", address="203.0.113.7", rows=5)
        await rig.call("reverse_ip", address="203.0.113.0/24", rows=5)
        await rig.call("who_uses_host", host="example.com", rtype="MX", rows=9)
        await rig.call("search_txt", text="abc", rows=2)
        await rig.call("list_investigations", rows=4)
        await rig.call("get_investigation", id=INV, rows=4)
        await rig.call("dns_records", names=["example.com"])
        for request in api.requests:
            assert "limit" not in request.url.params


async def test_every_result_has_a_cost_line_and_session_total(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/reverse-ip/", fx.reverse_body(["a.example.com"]))
        first = await rig.call("reverse_ip", address="203.0.113.7")
        second = await rig.call("reverse_ip", address="203.0.113.8")
        assert "cost: 1 unit charged. Session 1 unit. ~89 left this period." in first
        assert "cost: 1 unit charged. Session 2 units. ~88 left this period." in second
        assert len(rig.api.calls("/v1/me/")) == 1


async def test_allowance_note_appears_once(open_rig: OpenRig) -> None:
    async with open_rig(me=fx_me(remaining=45, included=50)) as rig:
        rig.api.reply("/v1/related/", related_fixture(units=6))
        first = await rig.call("related_domains", seed="example.com")
        assert "Note: this session has used 6 units, 10% or more of the 50 units" in first
        rig.api.reply("/v1/reverse-ip/", fx.reverse_body([]))
        second = await rig.call("reverse_ip", address="203.0.113.7")
        assert "Note:" not in second


def fx_me(remaining: int, included: int) -> dict[str, Any]:
    from conftest import me_response

    body = me_response("developer", remaining)
    body["usage"]["included"] = included
    body["usage"]["used"] = included - remaining
    return body


async def test_units_cap_refuses_before_any_request(open_rig: OpenRig) -> None:
    async with open_rig(NDXER_MCP_MAX_UNITS="5") as rig:
        rig.api.reply("/v1/related/", related_fixture(units=4))
        text = await rig.fail("related_domains", seed="example.com")
        assert "could cost up to 8 units" in text
        assert "used 0 of 5" in text
        assert rig.api.requests == []
        rig.api.reply("/v1/reverse-ip/", fx.reverse_body([]))
        await rig.call("reverse_ip", address="203.0.113.7")


async def test_the_cap_is_not_an_argument(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        listing = await rig.mcp.list_tools()
        for tool in listing.tools:
            assert "max_units" not in json.dumps(tool.input_schema)


# -- never hangs ------------------------------------------------------------------------------


async def test_a_held_lookup_returns_within_the_bound(open_rig: OpenRig) -> None:
    async with open_rig() as rig:

        async def held(_: httpx.Request) -> httpx.Response:
            await rig.clock.sleep(60)
            return httpx.Response(200, json=fx.standard_dns())

        rig.api.reply("/v1/hostnames/", held)
        started = rig.clock.now
        text = await rig.call("list_subdomains", domain="example.org")
        golden("list_subdomains_cut_off", text)
        assert rig.clock.now - started <= 46
        assert text.startswith("NO ANSWER:")
        assert "if it was, the same call within an hour is free" in text
        assert "may have been charged up to 1 unit" in text


async def test_an_endless_202_returns_pending(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/dns/", (202, pending_body(), {"Retry-After": "2"}))
        started = rig.clock.now
        text = await rig.call("dns_records", names=["example.org"])
        assert rig.clock.now - started <= 46
        assert text.startswith("PENDING: dns_records example.org.")


async def test_a_long_retry_after_returns_at_once(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/reverse-ip/",
            (
                429,
                {"error": {"code": "rate_limited", "message": "m", "request_id": "r7"}},
                {"Retry-After": "60"},
            ),
        )
        text = await rig.fail("reverse_ip", address="203.0.113.7")
        assert "Retry in 60 s." in text
        assert "A failed request costs nothing." in text


async def test_progress_messages_reach_a_client_that_asked(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/dns/",
            (202, pending_body(), {"Retry-After": "2"}),
            (202, pending_body(units_charged=0), {"Retry-After": "2"}),
            fx.standard_dns("example.org"),
        )
        seen: list[tuple[float, float | None, str | None]] = []

        async def on_progress(progress: float, total: float | None, message: str | None) -> None:
            seen.append((progress, total, message))

        result = await rig.mcp.call_tool(
            "dns_records", {"names": ["example.org"]}, progress_callback=on_progress
        )
        assert not result.is_error
        assert seen
        assert all(CANARY not in str(item) for item in seen)
        assert seen[0][2] == "ndxer is still working on this lookup"


# -- failure handling ------------------------------------------------------------------------------


async def test_unexpected_exceptions_never_leak_text(
    open_rig: OpenRig, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async def boom(*_: Any, **__: Any) -> str:
        raise RuntimeError(f"secret {CANARY}")

    async with open_rig() as rig:
        monkeypatch.setattr(srv, "_reverse_ip", boom)
        text = await rig.fail("reverse_ip", address="203.0.113.7")
        assert text == "Error executing tool reverse_ip: " + srv.INTERNAL_ERROR
        assert CANARY not in text
        assert all(CANARY not in r.getMessage() for r in caplog.records)
        assert any("RuntimeError" in r.getMessage() for r in caplog.records)


async def test_ndxer_errors_become_model_text(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/txt-search/",
            (
                400,
                {
                    "error": {
                        "code": "invalid_input",
                        "message": "q is too short",
                        "request_id": "r3",
                    }
                },
            ),
        )
        text = await rig.fail("search_txt", text="abc")
        assert "q is too short" in text
        assert "request_id=r3" in text


async def test_cancellation_propagates_and_settles(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        runtime = _runtime_of(rig)

        async def cancelled() -> str:
            raise asyncio.CancelledError

        with pytest.raises(asyncio.CancelledError):
            await runtime.guard(cancelled)

        async def hang(_: httpx.Request) -> httpx.Response:
            raise asyncio.CancelledError

        rig.api.reply("/v1/reverse-ip/", hang)
        with pytest.raises(asyncio.CancelledError):
            await runtime.fetch("/v1/reverse-ip/", {"ip": "203.0.113.7"}, worst=1, ctx=None)
        # the unit that may have been charged stays in the session total
        assert runtime.ledger.spent == 1


def _runtime_of(rig: Rig) -> srv._Runtime:
    """Build a runtime on the rig's own client by reading the closure of a registered tool."""
    tool = rig.server._tool_manager.get_tool("account_usage")
    assert tool is not None
    cells = {c.cell_contents.__class__.__name__: c.cell_contents for c in tool.fn.__closure__ or ()}
    runtime = cells["_Runtime"]
    assert isinstance(runtime, srv._Runtime)
    return runtime


async def test_ndxer_error_text_is_the_error_table(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/reverse-ip/",
            (403, {"error": {"code": "suspended", "message": "x", "request_id": "r4"}}),
        )
        text = await rig.fail("reverse_ip", address="203.0.113.7")
        assert NdxerError("suspended", request_id="r4").model_text() in text


# -- prompts ---------------------------------------------------------------------------------------


async def test_prompts(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        listing = await rig.mcp.list_prompts()
        assert [p.name for p in listing.prompts] == ["map_scope", "what_else", "mail_check"]
        expected = {
            "map_scope": (
                {"domain": "example.com"},
                ["related_domains", "list_subdomains", "dns_records"],
            ),
            "what_else": (
                {"indicator": "203.0.113.7"},
                ["reverse_ip", "related_domains", "expand_signal"],
            ),
            "mail_check": ({"domains": "example.com, example.net"}, ["dns_records"]),
        }
        for name, (args, tools) in expected.items():
            result = await rig.mcp.get_prompt(name, args)
            text = result.messages[0].content.text
            assert len(text.splitlines()) <= 10
            assert all(t in text for t in tools)
            assert next(iter(args.values())).split(",")[0] in text
        assert (
            "shared infrastructure"
            in (await rig.mcp.get_prompt("map_scope", {"domain": "example.com"}))
            .messages[0]
            .content.text
        )
