"""Per-process state: list handles and signal handles.

A list handle (``c1``, ``c2``, ...) keeps the rows of the API page that were fetched but not shown,
the API's next cursor and what is needed to render the next slice. A signal handle (``s1``, ...)
maps to the kind, key and status of one seed signal. Nothing here talks to the network.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Final

MAX_LISTS: Final = 200
MAX_SIGNALS: Final = 2000


@dataclass
class ListHandle:
    """One list the model can continue with ``next_page``."""

    tool: str
    """The tool that made it (used in the first line of later slices)."""
    label: str
    """The query as the model gave it (domain, address, seed ...)."""
    kind: str
    """Row kind: selects the columns (see ``render.SPECS``)."""
    path: str
    """API path used to fetch the next page."""
    params: dict[str, str | int | bool | None]
    """Canonical parameters, without ``cursor`` (and without ``limit``, which is never sent)."""
    rows: list[Any]
    """Rows fetched and not yet shown."""
    next_cursor: str | None = None
    """The API's cursor for the next page, if any."""
    partial: bool = False
    """The first page was partial: no further API page is offered until it is complete."""
    offset: int = 0
    """Rows of this list already shown."""
    total: int | None = None
    total_is_estimate: bool = False
    units_to_complete: int | None = None
    units_remaining: int | None = None
    shared_note: str | None = None
    shared_provider: str | None = None
    extra: dict[str, str] = field(default_factory=dict)
    """Kind-specific text: ``rows_key``, ``cursor_key``, ``source``, ``status_key``."""
    id: str = ""
    lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False, compare=False)
    """Held while ``next_page`` serves this list, so two calls never fetch the same page."""

    @property
    def has_memory(self) -> bool:
        """True when rows already fetched are waiting to be shown (free)."""
        return bool(self.rows)

    @property
    def has_api_page(self) -> bool:
        """True when the next call would have to fetch one more API page (1 unit)."""
        return not self.rows and self.next_cursor is not None and not self.partial

    @property
    def can_continue(self) -> bool:
        """True when ``next_page`` has something to give."""
        return self.has_memory or self.has_api_page

    def take(self, count: int) -> list[Any]:
        """Remove and return the first ``count`` rows."""
        taken, self.rows = self.rows[:count], self.rows[count:]
        self.offset += len(taken)
        return taken


@dataclass(frozen=True)
class SignalHandle:
    """A seed signal of a related lookup."""

    id: str
    kind: str
    key: str
    status: str


def normalize_handle(text: str) -> str:
    """``' "C7" '`` and ``'next_page("c7")'`` both become ``c7``."""
    text = text.strip()
    if "(" in text and text.endswith(")"):
        text = text[text.index("(") + 1 : -1]
    return text.strip(" \t\"'`").lower()


class Session:
    """Handles for one server process."""

    def __init__(self, max_lists: int = MAX_LISTS) -> None:
        self._max_lists = max_lists
        self._lists: OrderedDict[str, ListHandle] = OrderedDict()
        self._next_list = 1
        self._signals: OrderedDict[str, SignalHandle] = OrderedDict()
        self._by_value: dict[tuple[str, str], str] = {}
        self._next_signal = 1

    def register(self, handle: ListHandle) -> ListHandle:
        """Give ``handle`` an id and keep it; past the maximum the least recently used goes."""
        if not handle.id:
            handle.id = f"c{self._next_list}"
            self._next_list += 1
        self._lists[handle.id] = handle
        self._lists.move_to_end(handle.id)
        while len(self._lists) > self._max_lists:
            self._lists.popitem(last=False)
        return handle

    def get_list(self, text: str) -> ListHandle | None:
        """The list for a handle the model typed, or ``None``. A use refreshes its position."""
        found = self._lists.get(normalize_handle(text))
        if found is not None:
            self._lists.move_to_end(found.id)
        return found

    def add_signal(self, kind: str, key: str, status: str) -> SignalHandle:
        """A handle for a seed signal; the same kind and key keep one handle."""
        known = self._by_value.get((kind, key))
        if known is not None and known in self._signals:
            existing = self._signals[known]
            if existing.status == status:
                return existing
        handle = SignalHandle(f"s{self._next_signal}", kind, key, status)
        self._next_signal += 1
        self._signals[handle.id] = handle
        self._by_value[(kind, key)] = handle.id
        while len(self._signals) > MAX_SIGNALS:
            old = self._signals.popitem(last=False)[1]
            if self._by_value.get((old.kind, old.key)) == old.id:
                del self._by_value[(old.kind, old.key)]
        return handle

    def get_signal(self, text: str) -> SignalHandle | None:
        """The signal for a handle the model typed, or ``None``."""
        return self._signals.get(normalize_handle(text))

    def find_signal(self, kind: str, key: str) -> SignalHandle | None:
        """The signal last seen with this exact kind and key, or ``None``."""
        known = self._by_value.get((kind, key))
        return self._signals.get(known) if known is not None else None
