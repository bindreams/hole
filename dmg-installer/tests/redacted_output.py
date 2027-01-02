"""What this suite prints, with the address of a case's server replaced in it.

The address is that of this machine's default interface (`connect_journey.run_far_side`), which the machine's routes,
pf's rules and the server's own log name. The lane runs with `-s`, so every print and every report of pytest's goes
through `sys.stdout` and `sys.stderr`. The JUnit file holds reports too, and CI does not publish it.
"""

import re
import sys
from collections.abc import Iterable
from typing import TextIO, cast

_hidden: re.Pattern[str] | None = None


def hide(address: str) -> None:
    """Replace `address` in everything printed from now on."""
    global _hidden
    _hidden = re.compile(rf"(?<![\d.]){re.escape(address)}(?!\d)")


class _Redacted:
    """`stream`, with the hidden address replaced in each write."""

    def __init__(self, stream: TextIO) -> None:
        self._stream = stream

    def write(self, text: str) -> int:
        return self._stream.write(_hidden.sub("<server address>", text) if _hidden is not None else text)

    def writelines(self, lines: Iterable[str]) -> None:
        for line in lines:
            self.write(line)

    def __getattr__(self, name: str) -> object:
        return getattr(self._stream, name)


def redact_output() -> None:
    """Put `_Redacted` over this process's stdout and stderr, before pytest's terminal reporter takes stdout."""
    sys.stdout = cast(TextIO, _Redacted(sys.stdout))
    sys.stderr = cast(TextIO, _Redacted(sys.stderr))
