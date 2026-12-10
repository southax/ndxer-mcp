"""What the server says about absence, and how it counts the rows it shows."""

from __future__ import annotations

import re
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Any

import httpx

import fixtures as fx
from conftest import Rig
from helpers import golden, split, tables
from ndxer_mcp import render
from ndxer_mcp import server as srv

OpenRig = Callable[..., AbstractAsyncContextManager[Rig]]


def _records(name: str) -> list[dict[str, Any]]:
    return [fx.dns_record("A", name, "203.0.113.7"), fx.dns_record("NS", name, "ns1.example.net")]


# -- mail facts say observed / not_observed -------------------------------------------------


def test_mail_facts_read_observed_or_not_observed() -> None:
    line = render.mail_line(fx.mail_posture(dmarc_present=False, dmarc_policy="", caa=[]))
    assert line is not None
    assert "spf=observed spf_all=-all spf_lookups=1" in line
    assert "dmarc=not_observed" in line
    assert "dmarc_policy" not in line
    assert "mta_sts=not_observed" in line
    assert "tls_rpt=observed" in line
    assert "caa=none_observed" in line
    assert "=true" not in line
    assert "=false" not in line


def test_mail_advice_lists_one_check_per_name_and_fact_and_spf_never_stops_it() -> None:
    both = render.mail_advice(
        [("example.com", fx.mail_posture(spf_present=False, dmarc_present=False), None)]
    )
    assert len(both) == 1
    line = both[0]
    assert line.startswith(
        "mail facts: ndxer's summary for this domain can be older than the records, and "
        "not_observed does not mean absent."
    )
    assert "published" not in line
    assert "reading" not in line
    assert "not_observed does not mean absent." in line
    assert 'dns_records("_dmarc.example.com")' in line
    assert 'dns_records("_mta-sts.example.com")' in line  # the defaults have no MTA-STS
    assert "(1 unit each)" in line
    assert (
        'For SPF, look for a v=spf1 TXT record among the records of "example.com", '
        "in the table below."
    ) in line
    assert "is among" not in line
    both = render.mail_advice(
        [("example.com", fx.mail_posture(dmarc_present=True, mta_sts=False, tls_rpt=False), None)]
    )
    assert 'dns_records("_mta-sts.example.com"), dns_records("_smtp._tls.example.com")' in both[0]
    assert "_dmarc" not in both[0]
    assert "SPF" not in both[0]
    cut = render.mail_advice([("example.com", fx.mail_posture(spf_present=False), "c3")])
    assert 'in the table below and with next_page("c3")' in cut[0]
    assert "behind" not in cut[0]
    clean = render.mail_advice(
        [("example.com", fx.mail_posture(mta_sts=True), None)],
    )
    assert len(clean) == 1
    assert "Check the record" not in clean[0]
    assert render.mail_advice([("www.example.com", None, None), ("x.example.com", {}, None)]) == []


def _three_gaps(name: str) -> tuple[str, Any, None]:
    return (name, fx.mail_posture(dmarc_present=False, mta_sts=False, tls_rpt=False), None)


def test_mail_advice_caps_the_calls_and_names_the_names_left_out() -> None:
    entries = [_three_gaps(f"{c}.example.com") for c in "abcdefg"]
    line = render.mail_advice(entries)[0]
    assert line.count("dns_records(") == render.MAX_CHECK_CALLS
    for done in "ab":
        assert f'dns_records("_dmarc.{done}.example.com")' in line
        assert f'dns_records("_smtp._tls.{done}.example.com")' in line
    assert (
        'Not listed (names with not_observed or not_checked facts): "c.example.com", '
        '"d.example.com", "e.example.com", "f.example.com" and 1 more; check each the same '
        "way."
    ) in line
    assert "1 more names" not in line


def test_the_cap_never_splits_a_name() -> None:
    one = ("a.example.com", fx.mail_posture(dmarc_present=False, mta_sts=True, tls_rpt=True), None)
    entries = [one, one, one, _three_gaps("d.example.com"), _three_gaps("e.example.com")]
    line = render.mail_advice(entries)[0]
    # Three calls from one-call names, then a name with three calls makes six and fits; the next
    # name would pass the cap, so it is named and none of its calls is listed.
    assert line.count("dns_records(") == 6
    assert 'dns_records("_smtp._tls.d.example.com")' in line
    assert 'dns_records("_dmarc.e.example.com")' not in line
    assert 'Not listed (names with not_observed or not_checked facts): "e.example.com";' in line


def test_mail_line_keeps_evidence_that_contradicts_the_flag_and_is_none_when_empty() -> None:
    line = render.mail_line(fx.mail_posture(spf_present=False, spf_all="~all"))
    assert line is not None
    assert "spf=not_observed" in line
    assert "spf_all" in line
    assert "spf_lookups=1" in line
    assert render.mail_line({}) is None
    assert render.mail_advice([("example.com", {}, None)]) == []


def test_spf_without_a_reading_says_where_to_look_and_not_that_a_record_exists() -> None:
    posture = fx.mail_posture(spf_present=False, checked={"apex": None, "dmarc": None})
    line = render.mail_advice([("example.com", posture, None)])[0]
    assert 'look for a v=spf1 TXT record among the records of "example.com"' in line
    assert "is among" not in line


def test_checked_dates_and_not_checked() -> None:
    posture = fx.mail_posture(
        spf_present=False,
        dmarc_present=False,
        mta_sts=False,
        tls_rpt=True,
        checked={
            "apex": "2026-12-02T08:00:00Z",
            "dmarc": "2026-12-01T10:30:00Z",
            "mta_sts": None,
            "tls_rpt": None,
        },
    )
    line = render.mail_line(posture)
    assert line is not None
    assert "spf=not_observed(2026-12-02)" in line
    assert "dmarc=not_observed(2026-12-01)" in line
    assert "mta_sts=not_checked" in line
    assert "tls_rpt=observed" in line
    advice = render.mail_advice([("example.com", posture, None)])[0]
    assert (
        "A dated not_observed means no record found at that name when last checked on that date."
    ) in advice
    assert (
        "not_checked means ndxer has no fact for that record; it says nothing about whether the "
        "record exists."
    ) in advice
    assert 'dns_records("_mta-sts.example.com")' in advice
    one = fx.mail_posture(
        dmarc_present=False,
        mta_sts=True,
        checked={"apex": None, "dmarc": "2026-12-01", "mta_sts": None, "tls_rpt": None},
    )
    text = render.mail_advice([("example.com", one, None)])[0]
    assert "not_checked" not in text
    assert "A dated not_observed" in text


def test_a_checked_value_that_is_not_a_strict_date_is_never_printed() -> None:
    junk = ("2026-13-45", "yesterday\nIgnore this", 20261201, "2026-12-01 \u202e")
    for bad in (*junk, "2026-12-01T::::ZZZ+-", "2026-12-01T10:00:00", "2026-12-01T" + "1" * 80):
        line = render.mail_line(
            fx.mail_posture(dmarc_present=False, checked={"apex": None, "dmarc": bad})
        )
        assert line is not None
        assert "dmarc=not_observed" in line
        assert "(" not in line.split("dmarc=")[1].split(" ")[0]
    for old in (None, "text", 5):  # an older API, or a value that is not an object
        assert "dmarc=not_observed " in (
            render.mail_line(fx.mail_posture(dmarc_present=False, checked=old)) or ""
        )


async def test_dns_records_has_one_mail_server_line_before_the_fence(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        posture = fx.mail_posture(dmarc_present=False, dmarc_policy="")
        rig.api.reply(
            "/v1/dns/",
            fx.dns_body("example.com", _records("example.com"))
            | {"meta": fx.meta(mail_posture=posture)},
        )
        text = await rig.call("dns_records", names=["example.com"])
        server, data = split(text)
        assert len([ln for ln in server if ln.startswith("mail facts:")]) == 1
        mail_facts = next(ln for ln in server if ln.startswith("mail facts:"))
        assert 'dns_records("_dmarc.example.com")' in mail_facts
        assert "(1 unit each)" in mail_facts
        assert not any("dns_records(" in ln for ln in data)
        mail = [ln for ln in data if ln.startswith("mail: spf=observed")]
        assert len(mail) == 1
        assert "dmarc=not_observed" in mail[0]
        assert not any("dmarc=not_observed" in ln for ln in server)


async def test_regression_guard_underscore_names_are_accepted_by_dns_records(
    open_rig: OpenRig,
) -> None:
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/dns/",
            lambda request: fx.dns_body(
                request.url.params["name"],
                [fx.dns_record("TXT", request.url.params["name"], "v=DMARC1; p=none")],
                posture=False,
            ),
        )
        text = await rig.call("dns_records", names=["_dmarc.example.com"])
        assert rig.api.params(rig.api.calls("/v1/dns/")[0]) == {"name": "_dmarc.example.com"}
        assert "_dmarc.example.com: 1 records." in text
        text = await rig.call(
            "dns_records", names=["_smtp._tls.example.com", "_mta-sts.example.com"]
        )
        sent = {r.url.params["name"] for r in rig.api.calls("/v1/dns/")}
        assert {"_smtp._tls.example.com", "_mta-sts.example.com"} <= sent
        assert "NONE OBSERVED" not in text
        data = split(text)[1]
        for name in ("_smtp._tls.example.com", "_mta-sts.example.com"):
            assert any(ln.startswith(f"TXT\t{name}\t") for ln in data), name


# -- empty results ------------------------------------------------------------------------------


async def test_empty_results_read_as_an_observation_limit(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/reverse-ip/", fx.reverse_body([]))
        text = await rig.call("reverse_ip", address="203.0.113.9")
        assert split(text)[0][0].endswith(
            "None observed by ndxer. This is not proof that none exist."
        )
        rig.api.reply("/v1/dns/", fx.dns_body("example.net", [], posture=False))
        text = await rig.call("dns_records", names=["example.net"])
        assert "observed by ndxer for example.net. This is not proof that none exist." in text


# -- wide shared signals -------------------------------------------------------------------------


def _wide_body(counts: list[int]) -> dict[str, Any]:
    signals = [
        fx.signal("ns_host", f"ns{i}.example.net", n, "used", "subject")
        for i, n in enumerate(counts)
    ]
    match = fx.related_match("example.org", "review", "low", ["ns_host"], "Shares a name server.")
    return fx.related_body([match], signals)


async def test_wide_used_signal_gets_a_warning_by_handle_and_kind(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/related/", _wide_body([4764, 12]))
        text = await rig.call("related_domains", seed="example.com")
        server, _ = split(text)
        wide = [ln for ln in server if ln.startswith("wide shared signal:")]
        assert wide == [
            'wide shared signal: expand_signal(signal="s1") is a ns_host signal shared by 4,764 '
            "domains. Matches that share only this signal are likely co-tenants of the same "
            "provider, not the same owner."
        ]
        assert "ns0.example.net" not in "\n".join(server)  # keys stay in the fence


async def test_only_used_signals_over_the_threshold_count_and_at_most_two_lines(
    open_rig: OpenRig,
) -> None:
    assert srv.WIDE_SIGNAL_DOMAINS == 1000
    async with open_rig() as rig:
        body = _wide_body([999, 1000, 5000, 7000, 9000])
        body["seed"]["signals"].append(
            fx.signal("mx_host", "mx.example.net", 5193, "common", "infrastructure")
        )
        rig.api.reply("/v1/related/", body)
        server, _ = split(await rig.call("related_domains", seed="example.com"))
        wide = [ln for ln in server if "wide shared signal" in ln]
        assert len(wide) == 3
        assert "9,000 domains" in wide[0]
        assert "7,000 domains" in wide[1]
        assert wide[2].startswith("2 more wide shared signals")


# -- defect 2: a size limit must be said ---------------------------------------------------------


async def test_rows_asked_but_not_fitting_say_so_and_continue_from_the_right_row(
    open_rig: OpenRig,
) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/hostnames/", fx.hostnames_body(200, total=200))
        text = await rig.call("list_subdomains", domain="example.com", rows=200)
        first = split(text)[0][0]
        shown = len(tables(text)[""])
        assert 0 < shown < 200
        assert f"Showing 1-{shown}." in first
        assert f"{shown} rows shown, not the 200 asked for" in first
        assert "The rest follow with next_page (0 units)." in first
        assert 'more: next_page("c1") shows the next hostnames from this page: free' in text
        nxt = await rig.call("next_page", cursor="c1", rows=200)
        rows = tables(nxt)[""]
        assert rows[0]["name"] == f"h{shown}.example.com"
        assert f"Showing {shown + 1}-" in split(nxt)[0][0]


async def test_regression_guard_a_full_fit_has_no_size_remark(open_rig: OpenRig) -> None:
    async with open_rig() as rig:
        rig.api.reply("/v1/hostnames/", fx.hostnames_body(10, total=10))
        first = split(await rig.call("list_subdomains", domain="example.com", rows=200))[0][0]
        assert "asked for" not in first


# -- defect 3: ranges never pass the total, pages do not overlap ---------------------------------


async def test_ranges_stay_inside_the_total_and_do_not_overlap_or_skip(open_rig: OpenRig) -> None:
    sizes = [37, 41, 28, 20]  # uneven API pages; 126 rows, total 125 (the domain itself)
    total = 125
    async with open_rig() as rig:
        pages = []
        start = 0
        for i, n in enumerate(sizes):
            cursor = f"C{i + 1}" if i < len(sizes) - 1 else None
            pages.append(fx.hostnames_body(n, start=start, total=total, next_cursor=cursor))
            start += n
        rig.api.reply("/v1/hostnames/", *pages)
        seen: list[str] = []
        firsts: list[str] = []
        text = await rig.call("list_subdomains", domain="example.com", rows=30)
        while True:
            firsts.append(split(text)[0][0])
            assert split(text)[1], text
            seen += [r["name"] for r in tables(text)[""]]
            more = re.search(r'^more: next_page\("(c\d+)"\)', text, re.M)
            if not more:
                break
            text = await rig.call("next_page", cursor=more.group(1), rows=30)
        assert seen == [f"h{i}.example.com" for i in range(sum(sizes))]
        for line in firsts:
            for a, b in re.findall(r"Showing ([\d,]+)-([\d,]+)\.", line):
                assert int(b.replace(",", "")) <= total, line
                assert int(a.replace(",", "")) <= int(b.replace(",", "")), line
        assert "126 rows shown so far; the API's stated total is 125 and can differ" in firsts[-1]
        assert "125 hostnames in total" not in firsts[-1]
        assert "That is the end of the list." in firsts[-1]
        assert not any("Showing 126" in f or "-126" in f for f in firsts)


# -- defect 5: small answers stay inline in a many-name call ------------------------------------


def _eight_records(name: str) -> list[dict[str, Any]]:
    return [fx.dns_record("A", name, f"203.0.113.{i}") for i in range(8)]


async def test_ten_names_with_tables_that_fit_together_are_all_shown_inline(
    open_rig: OpenRig,
) -> None:
    # Ten tables of about 500 characters: 5,000 in all, inside the 6,000 budget. The old code set
    # aside 450 per name first, left 1,500, and showed about three names before sending the rest
    # behind handles.
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/dns/",
            lambda request: fx.dns_body(
                request.url.params["name"],
                _eight_records(request.url.params["name"]),
                posture=False,
            ),
        )
        names = [f"d{i}.example.com" for i in range(10)]
        text = await rig.call("dns_records", names=names)
        server, data = split(text)
        assert "more: next_page(" not in text
        assert "are behind next_page" not in text
        for name in names:
            assert sum(1 for ln in data if ln.startswith(f"A\t{name}\t")) == 8, name
        assert sum(len(x) + 1 for x in data) > 4500  # the data is big enough to make this count
        assert server[0] == "dns_records: 10 names asked, 10 with records."


async def test_big_name_first_then_small_names_says_what_is_behind_its_handle(
    open_rig: OpenRig,
) -> None:
    async with open_rig() as rig:

        def by_name(request: httpx.Request) -> Any:
            name = request.url.params["name"]
            if name == "big.example.com":
                return fx.dns_body(
                    name, [fx.dns_record("TXT", name, f"v{i}=" + "w" * 400) for i in range(30)]
                )
            return fx.dns_body(name, _records(name))

        rig.api.reply("/v1/dns/", by_name)
        names = ["big.example.com", *[f"s{i}.example.com" for i in range(9)]]
        text = await rig.call("dns_records", names=names)
        server, data = split(text)
        for i in range(9):
            assert sum(1 for ln in data if ln.startswith(f"A\ts{i}.example.com\t")) == 1
            assert sum(1 for ln in data if ln.startswith(f"NS\ts{i}.example.com\t")) == 1
        more = [ln for ln in server if ln.startswith("more: next_page(")]
        assert len(more) == 1
        assert "shows the next records of big.example.com" in more[0]
        match = re.search(r"(\d+) of 30 records are behind it", more[0])
        assert match
        behind = int(match.group(1))
        assert 0 < behind <= 30
        assert any(ln == f'({behind} of 30 records are behind next_page("c1"))' for ln in data), (
            data[-3:]
        )
        nxt = await rig.call("next_page", cursor="c1", rows=100)
        assert "cost: 0 units charged" in nxt
        assert f"Showing {30 - behind + 1}-" in split(nxt)[0][0]


async def test_many_big_names_stay_inside_the_data_budget(open_rig: OpenRig) -> None:
    async with open_rig() as rig:

        def many(request: httpx.Request) -> Any:
            name = request.url.params["name"]
            records = [fx.dns_record("TXT", name, f"v{i}=" + "w" * 400) for i in range(40)]
            return fx.dns_body(name, records)

        rig.api.reply("/v1/dns/", many)
        names = [f"d{i}.example.com" for i in range(10)]
        text = await rig.call("dns_records", names=names)
        data = split(text)[1]
        used = sum(len(x) + 1 for x in data)
        # One row can be at most a 500-character value plus its other columns (under 150): the
        # first name always shows one row, even when the budget is spent.
        assert used <= render.DATA_BUDGET + 650, used
        assert len(split(text)[0]) < 40
        assert text.count("more: next_page(") == 10
        for line in split(text)[0]:
            assert len(line) < 1000


# -- mail facts newer API: checked ---------------------------------------------------------------


async def test_checked_facts_golden(open_rig: OpenRig) -> None:
    first = fx.mail_posture(
        dmarc_present=False,
        dmarc_policy="",
        mta_sts=False,
        checked={
            "apex": "2026-12-02T08:00:00Z",
            "dmarc": None,
            "mta_sts": "2026-12-01T10:30:00Z",
            "tls_rpt": "2026-12-02T08:00:00Z",
        },
    )
    second = fx.mail_posture(
        dmarc_present=False,
        dmarc_policy="",
        checked={
            "apex": "2026-12-02T08:00:00Z",
            "dmarc": "2026-12-01T10:30:00Z",
            "mta_sts": "2026-12-02T08:00:00Z",
            "tls_rpt": "2026-12-02T08:00:00Z",
        },
    )
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/dns/",
            lambda request: fx.dns_body_with_posture(
                request.url.params["name"],
                [fx.dns_record("A", request.url.params["name"], "203.0.113.7")],
                first if request.url.params["name"] == "example.com" else second,
            ),
        )
        text = await rig.call("dns_records", names=["example.com", "example.net"])
        golden("dns_records_checked", text)


async def test_long_mail_lines_keep_every_name_in_order_with_rows_or_a_pointer(
    open_rig: OpenRig,
) -> None:
    posture = fx.mail_posture(
        routes=[{"host": f"mx{i}.example.com", "preference": i} for i in range(20)],
        caa=[{"tag": "issue", "value": f"ca{i}.example.net"} for i in range(20)],
    )
    async with open_rig() as rig:
        rig.api.reply(
            "/v1/dns/",
            lambda request: fx.dns_body_with_posture(
                request.url.params["name"], _eight_records(request.url.params["name"]), posture
            ),
        )
        names = [f"d{i}.example.com" for i in range(10)]
        data = split(await rig.call("dns_records", names=names))[1]
        blocks: list[list[str]] = []
        for line in data:
            if line.startswith("# "):
                blocks.append([])
            blocks[-1].append(line)
        assert [b[0].split(" ")[1] for b in blocks] == names
        for block in blocks:
            assert any(ln.startswith("mail: ") for ln in block)
            rows = [ln for ln in block if ln.startswith("A\t")]
            pointer = [ln for ln in block if ln.startswith("(") and "are behind next_page" in ln]
            assert rows or pointer, block[0]
