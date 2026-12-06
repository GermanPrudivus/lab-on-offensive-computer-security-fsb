"""Terminal status reporting.

State changes print immediately; repetitive summaries are rate limited so long
attacks stay readable. Credential-looking values are redacted and packet bodies
are never printed (they are never stored).
"""

from __future__ import annotations

import sys
from typing import Any, TextIO

from ..clock import Clock, iso
from ..state.journal import CleanupReport
from ..util import one_line, redact


class Reporter:
    def __init__(
        self,
        clock: Clock,
        run_id: str,
        summary_interval_s: float,
        stream: TextIO | None = None,
    ) -> None:
        self.clock = clock
        self.run_id = run_id
        self.summary_interval_s = summary_interval_s
        self.stream = stream or sys.stdout
        self._last_summary = float("-inf")
        self.transitions: list[tuple[str, str, str]] = []
        self.suppressed_summaries = 0

    def _emit(self, state: str, event: str, message: str) -> None:
        line = (
            f"[{iso(self.clock.now())}] attack={self.run_id} "
            f"state={state} event={event}"
        )
        if message:
            line += f" {message}"
        print(redact(one_line(line)), file=self.stream, flush=True)

    def transition(self, previous: str, current: str, reason: str) -> None:
        self.transitions.append((previous, current, reason))
        self._emit(current, "transition", f"from={previous} reason={one_line(reason)}")
        self._last_summary = float("-inf")

    def event(self, message: str, state: str = "") -> None:
        self._emit(state or "-", "event", message)

    def warning(self, message: str, state: str = "") -> None:
        self._emit(state or "-", "warning", message)

    def summary(self, state: str, fields: dict[str, Any], force: bool = False) -> None:
        now = self.clock.now()
        if not force and now - self._last_summary < self.summary_interval_s:
            self.suppressed_summaries += 1
            return
        self._last_summary = now
        rendered = " ".join(
            f"{key}={one_line(value)}" for key, value in fields.items() if value is not None
        )
        self._emit(state, "summary", rendered)

    def cleanup(self, report: CleanupReport, state: str = "STOPPING") -> None:
        self._emit(state, "cleanup", f"unresolved={report.unresolved}")
        for line in report.summary_lines():
            self._emit(state, "cleanup-item", line)
