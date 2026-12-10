"""Units ledger: session spend, estimated units left, allowance notes and the optional cap.

All methods are synchronous and contain no ``await``, so they are atomic with respect to
asyncio tasks; a lock also makes them safe from threads.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass

from ndxer_mcp.errors import NdxerError

_THRESHOLDS = (10, 25, 50)


def _units(number: int) -> str:
    return f"{number} unit" if number == 1 else f"{number} units"


@dataclass(frozen=True)
class UnitsLeft:
    """Units left in the period. ``exact`` is False when it is an estimate (show ``~``)."""

    value: int | None
    exact: bool


class Reservation:
    """A worst-case amount held against the cap until :meth:`settle` or :meth:`release`."""

    def __init__(self, ledger: Ledger, amount: int) -> None:
        self._ledger = ledger
        self.amount = amount
        self._open = True

    def settle(
        self, charged: int, *, units_remaining: int | None = None, worst_case: bool = False
    ) -> list[str]:
        """Replace the reservation with what was charged; return any new allowance notes.

        ``charged`` is the sum of ``meta.units_charged`` of the responses. When a request was cut
        off and may have been charged, settle with the worst case (``reservation.amount``) and
        say so with ``worst_case=True``: the session total is then an upper bound.
        Idempotent: a second call does nothing.
        """
        if not self._open:
            return []
        self._open = False
        return self._ledger._settle(self.amount, charged, units_remaining, worst_case)

    def release(self) -> None:
        """Drop the reservation without charging anything (nothing was sent, or it failed)."""
        if self._open:
            self._open = False
            self._ledger._settle(self.amount, 0, None)


class Ledger:
    """Tracks units for one process."""

    def __init__(self, max_units: int | None = None) -> None:
        self._max = max_units
        self._lock = threading.Lock()
        self._spent = 0
        self._reserved = 0
        self._reading: int | None = None  # units left at the latest exact reading
        self._spent_at_reading = 0  # session spend at that moment
        self._included: int | None = None
        self._noted: set[int] = set()
        self._upper_bound = False

    @property
    def spent_is_upper_bound(self) -> bool:
        """True when the session total includes a worst case that may not have been charged."""
        return self._upper_bound

    @property
    def spent(self) -> int:
        """Units charged to this session so far (settled calls only)."""
        return self._spent

    @property
    def max_units(self) -> int | None:
        """The cap, or ``None`` when off."""
        return self._max

    @property
    def included(self) -> int | None:
        """The plan's allowance for the period, if known."""
        return self._included

    def observe_account(self, *, remaining: int | None, included: int | None) -> list[str]:
        """Record a ``/v1/me/`` reading (``usage.remaining`` and ``usage.included``)."""
        with self._lock:
            self._reading = remaining
            self._spent_at_reading = self._spent
            self._included = included
            return self._notes()

    def units_left(self) -> UnitsLeft:
        """Units left this period.

        Exact only while nothing has been charged since the latest exact reading (``/v1/me/`` or
        ``meta.units_remaining``); after that it is that reading minus the later spend (``~``).
        """
        with self._lock:
            if self._reading is None:
                return UnitsLeft(None, exact=False)
            since = self._spent - self._spent_at_reading
            return UnitsLeft(max(0, self._reading - since), exact=since <= 0)

    def reserve(self, worst_case: int) -> Reservation:
        """Hold ``worst_case`` units before a request is sent.

        Raises :class:`NdxerError` (``units_cap``) without side effects when spent plus all
        outstanding reservations plus this one would pass the cap.
        """
        with self._lock:
            if self._max is not None and self._spent + self._reserved + worst_case > self._max:
                used = self._spent + self._reserved
                raise NdxerError(
                    "units_cap",
                    detail=(
                        f"This call could cost up to {_units(worst_case)}, but the cap would be "
                        f"passed (used {used} of {self._max})"
                    ),
                )
            self._reserved += worst_case
            return Reservation(self, worst_case)

    def record(self, charged: int, *, units_remaining: int | None = None) -> list[str]:
        """Record units charged without a reservation (for example a free ``/v1/me/``)."""
        with self._lock:
            return self._apply(charged, units_remaining)

    def _settle(
        self, reserved: int, charged: int, units_remaining: int | None, worst_case: bool = False
    ) -> list[str]:
        with self._lock:
            self._reserved -= reserved
            if worst_case and charged > 0:
                self._upper_bound = True
            return self._apply(charged, units_remaining)

    def _apply(self, charged: int, units_remaining: int | None) -> list[str]:
        self._spent += max(0, charged)
        if units_remaining is not None:
            self._reading = units_remaining
            self._spent_at_reading = self._spent
        return self._notes()

    def _notes(self) -> list[str]:
        if not self._included:
            return []
        crossed = [
            pct
            for pct in _THRESHOLDS
            if pct not in self._noted and self._spent * 100 >= pct * self._included
        ]
        if not crossed:
            return []
        self._noted.update(crossed)
        return [
            f"Note: this session has used {_units(self._spent)}, {crossed[-1]}% or more of the "
            f"{_units(self._included)} included this period."
        ]
