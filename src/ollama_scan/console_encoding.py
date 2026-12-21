"""
ASCII fallback for Windows pipes that would otherwise render UTF-8 as mojibake
(for example ``ollama-scan scan | Tee-Object`` in Windows PowerShell 5.1).
"""
from __future__ import annotations

import io
import sys

_UTF8_CODEPAGE = 65001

_REPLACEMENTS = {
    "—": "-", "–": "-", "→": "->", "…": "...", "•": "*", "≥": ">=", "≤": "<=", "§": "S.",
    "✅": "[OK]", "⚠": "[!]", "➖": "[-]", "◐": "[~]", "✗": "x", "✓": "v", "🔐": "", "🛠": "",
}
# Box drawing: horizontals to "-", verticals to "|", every corner and junction to "+".
for _code in range(0x2500, 0x2580):
    _REPLACEMENTS[chr(_code)] = "+"
_REPLACEMENTS.update(dict.fromkeys("─━┄┅┈┉╌╍═╴╶╸╺╼╾", "-"))
_REPLACEMENTS.update(dict.fromkeys("│┃┆┇┊┋╎╏║╵╷╹╻╽╿", "|"))
_TABLE = str.maketrans(_REPLACEMENTS)


def _console_codepage() -> int:
    """Windows console output code page, or 0 when there is no console to ask."""
    try:
        import ctypes
        return int(ctypes.windll.kernel32.GetConsoleOutputCP())
    except (AttributeError, OSError):
        return 0


def should_use_ascii(
    choice: bool | None, *, platform: str | None = None, isatty: bool | None = None, codepage: int | None = None,
) -> bool:
    """
    An explicit ``choice`` wins. Otherwise ASCII is used only for piped or
    redirected output on a Windows console whose code page is not UTF-8.
    """
    if choice is not None:
        return choice
    platform = sys.platform if platform is None else platform
    if platform != "win32":
        return False
    if isatty is None:
        isatty = bool(getattr(sys.stdout, "isatty", lambda: False)())
    if isatty:
        return False
    codepage = _console_codepage() if codepage is None else codepage
    return codepage not in (0, _UTF8_CODEPAGE)


class AsciiStream(io.TextIOBase):
    """Text stream that writes only ASCII to the wrapped stream."""

    def __init__(self, wrapped):
        self._wrapped = wrapped

    encoding = "ascii"

    def writable(self) -> bool:
        return True

    def isatty(self) -> bool:
        return self._wrapped.isatty()

    def write(self, text: str) -> int:
        self._wrapped.write(text.translate(_TABLE).encode("ascii", "replace").decode("ascii"))
        return len(text)

    def flush(self) -> None:
        self._wrapped.flush()


def install():
    """Wrap stdout and stderr; returns a function that restores them."""
    original = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = AsciiStream(original[0]), AsciiStream(original[1])

    def restore() -> None:
        sys.stdout, sys.stderr = original

    return restore
