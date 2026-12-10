"""Units ledger."""

from __future__ import annotations

import asyncio

import pytest

from ndxer_mcp.errors import NdxerError
from ndxer_mcp.ledger import Ledger


def test_sums_charges_and_estimates_left() -> None:
    ledger = Ledger()
    assert ledger.units_left().value is None
    ledger.observe_account(remaining=100, included=1000)
    ledger.record(1)
    ledger.record(8)
    assert ledger.spent == 9
    left = ledger.units_left()
    assert (left.value, left.exact) == (91, False)


def test_spend_before_the_account_reading_is_not_subtracted_twice() -> None:
    ledger = Ledger()
    ledger.record(5)
    ledger.observe_account(remaining=100, included=None)  # the reading already reflects it
    ledger.record(2)
    assert ledger.units_left().value == 98


def test_exact_remaining_is_exact_only_until_the_next_charge() -> None:
    ledger = Ledger()
    ledger.observe_account(remaining=100, included=1000)
    ledger.record(1, units_remaining=77)
    left = ledger.units_left()
    assert (left.value, left.exact) == (77, True)
    ledger.record(3)  # another endpoint charged, without a reading
    left = ledger.units_left()
    assert (left.value, left.exact) == (74, False)
    ledger.record(1, units_remaining=70)
    left = ledger.units_left()
    assert (left.value, left.exact) == (70, True)


def test_fresh_account_reading_is_exact_until_a_charge() -> None:
    ledger = Ledger()
    ledger.record(4)
    ledger.observe_account(remaining=50, included=1000)
    left = ledger.units_left()
    assert (left.value, left.exact) == (50, True)
    ledger.record(2)
    left = ledger.units_left()
    assert (left.value, left.exact) == (48, False)


def test_estimate_never_below_zero() -> None:
    ledger = Ledger()
    ledger.observe_account(remaining=2, included=None)
    ledger.record(8)
    assert ledger.units_left().value == 0


def test_notes_fire_once_each() -> None:
    ledger = Ledger()
    ledger.observe_account(remaining=1000, included=100)
    assert ledger.record(9) == []
    first = ledger.record(1)
    assert len(first) == 1
    assert "10%" in first[0]
    assert ledger.record(1) == []
    assert "25%" in ledger.record(15)[0]
    assert ledger.record(10) == []
    assert "50%" in ledger.record(15)[0]
    assert ledger.record(40) == []


def test_jump_over_several_thresholds_gives_one_note_and_marks_all() -> None:
    ledger = Ledger()
    ledger.observe_account(remaining=1000, included=100)
    notes = ledger.record(60)
    assert len(notes) == 1
    assert "50%" in notes[0]
    assert ledger.record(1) == []


def test_no_notes_without_allowance() -> None:
    ledger = Ledger()
    assert ledger.record(500) == []
    ledger.observe_account(remaining=None, included=None)
    assert ledger.record(500) == []
    assert ledger.included is None


def test_observe_account_can_emit_a_note() -> None:
    ledger = Ledger()
    ledger.record(20)
    assert "10%" in ledger.observe_account(remaining=80, included=100)[0]


def test_cap_refuses_before_sending() -> None:
    ledger = Ledger(max_units=10)
    held = ledger.reserve(8)
    with pytest.raises(NdxerError) as info:
        ledger.reserve(3)
    assert info.value.code == "units_cap"
    assert "used 8 of 10" in info.value.model_text()
    held.settle(2)
    ledger.reserve(8).release()  # 2 spent + 8 fits exactly
    assert ledger.spent == 2
    assert ledger.max_units == 10


def test_cap_message_uses_the_singular_for_one_unit() -> None:
    ledger = Ledger(max_units=1)
    ledger.record(1)
    with pytest.raises(NdxerError) as info:
        ledger.reserve(1)
    text = info.value.model_text()
    assert "up to 1 unit," in text
    assert "1 units" not in text


def test_settle_is_idempotent_and_release_frees() -> None:
    ledger = Ledger(max_units=10)
    held = ledger.reserve(10)
    held.release()
    held.release()
    assert held.settle(5) == []
    assert ledger.spent == 0
    ledger.reserve(10).settle(4)
    assert ledger.spent == 4
    with pytest.raises(NdxerError):
        ledger.reserve(7)


def test_cap_off_never_refuses() -> None:
    ledger = Ledger()
    for _ in range(100):
        ledger.reserve(8).settle(8)
    assert ledger.spent == 800


async def test_parallel_reservations_never_overshoot_the_cap() -> None:
    ledger = Ledger(max_units=30)
    granted = 0
    refused = 0

    async def call() -> None:
        nonlocal granted, refused
        try:
            held = ledger.reserve(8)
        except NdxerError:
            refused += 1
            return
        granted += 1
        await asyncio.sleep(0)  # the request is in flight
        held.settle(8)

    await asyncio.gather(*(call() for _ in range(5)))
    assert granted == 3
    assert refused == 2
    assert ledger.spent == 24
    assert ledger.spent <= 30
