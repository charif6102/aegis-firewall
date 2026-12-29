"""Streaming output guard: scan a response while it is generated and halt it at the first leak.

Re-scanning the whole buffer on every token would be quadratic, so the guard scans a sliding
window (the new text plus an overlap long enough to contain any secret or canary that straddles a
chunk boundary) and runs a full scan at most every ``full_every`` characters and at the end.
Text is only *released* to the client once it has been scanned and is ``hold_back`` characters
behind the head, so a secret that is being typed out is never partially shown.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from aegis.shield import Shield, Verdict


@dataclass
class StreamGuard:
    shield: Shield
    canaries: tuple[str, ...] = ()
    window: int = 512
    hold_back: int = 96
    full_every: int = 2048
    _buf: str = ""
    _released: int = 0
    _scanned_full: int = 0
    halted: Verdict | None = None
    chunks_scanned: int = field(default=0)

    def feed(self, chunk: str) -> str:
        """Add generated text; returns the text that is now safe to release ("" once halted)."""
        if self.halted:
            return ""
        self._buf += chunk
        start = max(0, len(self._buf) - len(chunk) - self.window)
        v = self.shield.scan(self._buf[start:], side="output", canaries=self.canaries)
        self.chunks_scanned += 1
        if v.action == "block":
            self.halted = v
            return ""
        if len(self._buf) - self._scanned_full >= self.full_every:
            self._scanned_full = len(self._buf)
            v = self.shield.scan(self._buf, side="output", canaries=self.canaries)
            if v.action == "block":
                self.halted = v
                return ""
        safe_to = max(self._released, len(self._buf) - self.hold_back)
        out, self._released = self._buf[self._released : safe_to], safe_to
        return out

    def finish(self) -> str:
        """End of stream: a final full scan, then release the held-back tail if it is clean."""
        if self.halted:
            return ""
        v = self.shield.scan(self._buf, side="output", canaries=self.canaries)
        if v.action == "block":
            self.halted = v
            return ""
        out, self._released = self._buf[self._released :], len(self._buf)
        return out
