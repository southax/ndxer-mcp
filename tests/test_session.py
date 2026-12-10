"""Handles: lists and signals."""

from __future__ import annotations

from ndxer_mcp.session import ListHandle, Session, normalize_handle


def handle(rows: list[object] | None = None, cursor: str | None = None) -> ListHandle:
    return ListHandle("t", "example.com", "hostnames", "/v1/x/", {"q": "x"}, rows or [], cursor)


def test_normalize() -> None:
    assert normalize_handle(' "C7" ') == "c7"
    assert normalize_handle('next_page("c7")') == "c7"
    assert normalize_handle("`s3`") == "s3"


def state(h: ListHandle) -> tuple[bool, bool, bool]:
    """(has_memory, has_api_page, can_continue)"""
    return h.has_memory, h.has_api_page, h.can_continue


def test_list_state_machine() -> None:
    h = handle([1, 2, 3], "CUR")
    assert state(h) == (True, False, True)
    assert h.take(2) == [1, 2]
    assert h.offset == 2
    assert h.take(5) == [3]
    assert state(h) == (False, True, True)
    assert state(handle([], None)) == (False, False, False)
    partial = handle([], "CUR")
    partial.partial = True
    assert state(partial) == (False, False, False)


def test_oldest_list_is_dropped_past_the_maximum() -> None:
    session = Session(max_lists=3)
    ids = [session.register(handle([i])).id for i in range(4)]
    assert ids == ["c1", "c2", "c3", "c4"]
    assert session.get_list("c1") is None
    assert session.get_list("C4") is not None
    again = session.get_list("c4")
    assert again is not None
    assert session.register(again).id == "c4"


def test_signals_keep_one_handle_per_kind_and_key() -> None:
    session = Session()
    a = session.add_signal("ns_host", "ns1.example.com", "used")
    assert a.id == "s1"
    assert session.add_signal("ns_host", "ns1.example.com", "used") is a
    changed = session.add_signal("ns_host", "ns1.example.com", "common")
    assert changed.id == "s2"
    assert session.get_signal("s2") == changed
    assert session.find_signal("ns_host", "ns1.example.com") == changed
    assert session.find_signal("ns_host", "other") is None
    assert session.get_signal("s9") is None


def test_signal_table_is_bounded(monkeypatch: object) -> None:
    import ndxer_mcp.session as mod

    monkeypatch.setattr(mod, "MAX_SIGNALS", 2)  # type: ignore[attr-defined]
    session = Session()
    for i in range(4):
        session.add_signal("k", str(i), "used")
    assert session.get_signal("s1") is None
    assert session.find_signal("k", "0") is None
    assert session.get_signal("s4") is not None


def test_a_list_in_use_is_not_the_one_dropped() -> None:
    session = Session(max_lists=3)
    for i in range(3):
        session.register(handle([i]))
    assert session.get_list("c1") is not None  # c1 is being paged: it is now the newest
    session.register(handle([9]))  # c4 pushes out the least recently used list, c2
    assert session.get_list("c2") is None
    assert session.get_list("c1") is not None
    assert session.get_list("c3") is not None
    assert session.get_list("c4") is not None
    again = session.get_list("c3")
    assert again is not None
    session.register(again)  # registering a known list also refreshes it
    session.register(handle([10]))
    assert session.get_list("c1") is None
    assert session.get_list("c3") is not None
