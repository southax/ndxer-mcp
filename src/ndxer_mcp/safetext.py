"""The one escaping function for untrusted text.

Hidden and direction-changing characters (controls such as ESC, bidi controls, zero-width
characters, Unicode tag characters, variation selectors, lone surrogates, private use and
unassigned code points) are written as ``\\u`` escapes. Used for data cells (``render``) and for
text taken from API error messages (``errors``). It imports nothing from this package, so both
can use it without an import cycle.
"""

from __future__ import annotations

import unicodedata
from typing import Final

__all__ = ["escape_char", "hidden", "scrub"]

_SHORT_ESCAPES: Final = {'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
_HIDDEN_CATEGORIES: Final = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn"})
_BLANK_LOOKALIKES: Final = frozenset(
    {
        0x00AD,  # soft hyphen
        0x034F,  # combining grapheme joiner
        0x115F,  # Hangul choseong filler
        0x1160,  # Hangul jungseong filler
        0x180E,  # Mongolian vowel separator
        0x2800,  # braille pattern blank
        0x3164,  # Hangul filler
        0xFFA0,  # halfwidth Hangul filler
    }
)
"""Characters that draw nothing (or a blank) although their category looks harmless."""


def hidden(ch: str) -> bool:
    """True for a character that must not reach the model as itself."""
    cp = ord(ch)
    if cp in _BLANK_LOOKALIKES:
        return True
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF or 0x180B <= cp <= 0x180D:
        return True  # variation selectors
    return unicodedata.category(ch) in _HIDDEN_CATEGORIES


def escape_char(ch: str) -> str:
    """One character as it is written inside a JSON string (hidden ones as ``\\u`` escapes)."""
    short = _SHORT_ESCAPES.get(ch)
    if short is not None:
        return short
    if not hidden(ch):
        return ch
    cp = ord(ch)
    if cp > 0xFFFF:
        cp -= 0x10000
        return f"\\u{0xD800 + (cp >> 10):04x}\\u{0xDC00 + (cp & 0x3FF):04x}"
    return f"\\u{cp:04x}"


def scrub(text: str) -> str:
    """``text`` with hidden and direction-changing characters written as ``\\u`` escapes."""
    return "".join(escape_char(ch) if hidden(ch) else ch for ch in text)
