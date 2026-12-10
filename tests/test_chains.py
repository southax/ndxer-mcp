"""for each use case, every argument of the next call is copied from the previous result."""

from __future__ import annotations

import re
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Any

import fixtures as fx
from conftest import Rig
from helpers import tables, value

OpenRig = Callable[..., AbstractAsyncContextManager[Rig]]
INV = "11111111-2222-3333-4444-555555555555"


def handles(text: str) -> list[str]:
    return re.findall(r'next_page\("(c\d+)"\)', text)


def related(seed_signals: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    matches = [
        fx.related_match("example.net", "subject", "high", ["verify_token"], "Shares a token."),
        fx.related_match("example.org", "review", "low", ["name_label"], "Same first label."),
    ]
    signals = seed_signals or [fx.signal("ns_host", "ns1.example.com", 12, "used", "subject")]
    return fx.related_body(matches, signals)


async def test_use_case_1_map_an_organization_scope(open_rig: OpenRig) -> None:
    for seed in ("example.com", "hostmaster@example.com"):
        async with open_rig() as rig:
            api = rig.api
            api.reply("/v1/related/", related())
            first = await rig.call("related_domains", seed=seed)
            subjects = [r["apex"] for r in tables(first)["matches"] if r["class"] == "subject"]
            assert subjects == ["example.net"]
            assert subjects[0] in first
            api.reply("/v1/hostnames/", fx.hostnames_body(30, total=30))
            listing = await rig.call("list_subdomains", domain=subjects[0])
            assert api.params(api.calls("/v1/hostnames/")[0]) == {"q": subjects[0]}
            names = [value(r["name"]) for r in tables(listing)[""]][:3]
            assert all(n in listing for n in names)
            api.reply("/v1/dns/", fx.standard_dns())
            await rig.call("dns_records", names=names)
            assert [r.url.params["name"] for r in api.calls("/v1/dns/")] == names


async def test_use_case_2_what_else_is_around_an_indicator(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        api = rig.api
        api.reply("/v1/reverse-ip/", fx.reverse_body(["www.example.com"]))
        found = await rig.call("reverse_ip", address="203.0.113.7")
        assert "SHARED" not in found
        apex = tables(found)[""][0]["apex"]
        api.reply("/v1/related/", related())
        rel = await rig.call("related_domains", seed=apex)
        signal = next(r for r in tables(rel)["seed signals"] if r["status"] == "used")
        assert f'expand_signal(signal="{signal["signal"]}")' in rel
        api.reply(
            "/v1/related/expand/", fx.expansion_body("ns_host", signal["key"], ["example.net"])
        )
        expanded = await rig.call("expand_signal", signal=signal["signal"])
        assert api.params(api.calls("/v1/related/expand/")[0]) == {
            "kind": signal["kind"],
            "key": signal["key"],
        }
        assert tables(expanded)["domains"][0]["domain"] == "example.net"
        api.reply(
            "/v1/value-search/",
            fx.search_body([fx.name_match("a.example.net", signal["key"], type="NS")]),
        )
        users = await rig.call("who_uses_host", host=signal["key"], rtype="NS")
        assert signal["key"] in rel
        assert "a.example.net" in users


async def test_use_case_3_investigation_hand_off(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        api = rig.api
        api.reply("/v1/investigations/", fx.investigations_body([fx.investigation(INV, "Example")]))
        listing = await rig.call("list_investigations")
        inv_id = tables(listing)[""][0]["id"]
        assert inv_id in listing
        api.reply(
            f"/v1/investigations/{inv_id}/",
            fx.investigation_body(
                INV, [fx.item("example.net"), fx.item("www.example.net", itype="subdomain")]
            ),
        )
        detail = await rig.call(
            "get_investigation", id=inv_id, classes=["subject"], types=["domain", "subdomain"]
        )
        assert api.params(api.calls(f"/v1/investigations/{INV}/")[0]) == {
            "class": "subject",
            "type": "domain,subdomain",
        }
        items = [r["item"] for r in tables(detail)["items"]]
        assert items == ["example.net", "www.example.net"]
        api.reply("/v1/dns/", fx.standard_dns())
        await rig.call("dns_records", names=items)
        assert [r.url.params["name"] for r in api.calls("/v1/dns/")] == items


async def test_use_case_4_triage_a_pasted_list(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        domains = [f"d{i}.example.com" for i in range(10)]

        def answer(request: Any) -> Any:
            name = request.url.params["name"]
            weak = int(name[1:].split(".")[0]) % 2 == 0
            posture = fx.mail_posture(dmarc_policy="none" if weak else "reject")
            records = [fx.dns_record("A", name, "203.0.113.7")]
            return fx.dns_body(name, records) | {"meta": fx.meta(mail_posture=posture, query=name)}

        rig.api.reply("/v1/dns/", answer)
        text = await rig.call("dns_records", names=domains)
        policies = re.findall(r"dmarc_policy=(\w+)", text)
        assert policies.count("none") == 5
        assert policies.count("reject") == 5
        assert "cost: 10 units charged" in text
        assert len(text) <= 8000


async def test_use_case_5_same_name_domains(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/find-domains/",
            fx.find_domains_body([], [fx.candidate("example.net"), fx.candidate("example.org")]),
        )
        text = await rig.call("same_name_domains", domain="example.com")
        apexes = [
            r["apex"]
            for r in tables(text)["same-name domains (leads to review, not proof of ownership)"]
        ]
        assert apexes == ["example.net", "example.org"]
        rig.api.reply("/v1/dns/", fx.standard_dns())
        await rig.call("dns_records", names=apexes)
        assert [r.url.params["name"] for r in rig.api.calls("/v1/dns/")] == apexes


async def test_use_case_6_before_releasing_an_address_range(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rows = [fx.name_match(f"h{i}.example.com", f"203.0.113.{i}", type="A") for i in range(60)]
        rig.api.reply(
            "/v1/cidr/", fx.search_body(rows, next_cursor="NEXT", total_or_estimated_count=120)
        )
        text = await rig.call("reverse_ip", address="203.0.113.0/24", rows=25)
        assert rig.api.params(rig.api.calls("/v1/cidr/")[0]) == {"q": "203.0.113.0/24"}
        assert "120 matches in total" in text
        handle = handles(text)[0]
        more = await rig.call("next_page", cursor=handle, rows=25)
        assert "Showing 26-50." in more
        assert len(rig.api.calls("/v1/cidr/")) == 1
