#!/usr/bin/env python3
"""Q02 shared Mock fault switches (protocol / registry / panel mocks).

Modes are selected via env `WPMMCC_MOCK_FAULT` (comma-separated) or an explicit
`FaultConfig`. Pure helpers — no network. Handlers call `apply_before_handle`
at the start of each request.

Supported modes:
  delay:<ms>     sleep before handling
  timeout        sleep longer than typical client timeout then close without body
  http_429       return 429 + Retry-After
  http_500       return 500 JSON
  truncate       return 200 with truncated/invalid JSON body
  bad_signature  return 200 with a marker body callers treat as tampered
  replay         return previously captured body if provided by caller state
  clock_skew     set Date header far in the past/future (via extra headers)

API version / sample provenance for vendor mocks should be recorded beside the
mock as `VENDOR_API_VERSION` constants (not invented here).
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable


KNOWN_MODES = frozenset(
    {
        "timeout",
        "http_429",
        "http_500",
        "truncate",
        "bad_signature",
        "replay",
        "clock_skew",
    }
)


@dataclass
class FaultConfig:
    modes: set[str] = field(default_factory=set)
    delay_ms: int = 0

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "FaultConfig":
        raw = (env or os.environ).get("WPMMCC_MOCK_FAULT", "").strip()
        if not raw:
            return cls()
        modes: set[str] = set()
        delay_ms = 0
        for part in raw.split(","):
            token = part.strip()
            if not token:
                continue
            if token.startswith("delay:"):
                try:
                    delay_ms = max(delay_ms, int(token.split(":", 1)[1]))
                except ValueError as exc:
                    raise ValueError(f"invalid delay mode: {token}") from exc
            elif token in KNOWN_MODES or token.startswith("delay:"):
                modes.add(token)
            else:
                raise ValueError(f"unknown mock fault mode: {token}")
        return cls(modes=modes, delay_ms=delay_ms)


@dataclass
class FaultAction:
    """If short_circuit is set, handler should send that response and return."""

    short_circuit: tuple[int, bytes, dict[str, str]] | None = None
    extra_headers: dict[str, str] = field(default_factory=dict)


SendFn = Callable[[int, bytes, dict[str, str]], None]


def apply_before_handle(cfg: FaultConfig) -> FaultAction:
    if cfg.delay_ms > 0:
        time.sleep(cfg.delay_ms / 1000.0)
    if "timeout" in cfg.modes:
        # Intentionally stall; callers should use their own client timeout.
        time.sleep(max(cfg.delay_ms / 1000.0, 35.0))
        return FaultAction(short_circuit=(503, b"", {"Connection": "close"}))
    if "http_429" in cfg.modes:
        body = json.dumps({"error": "rate_limited", "fault": "http_429"}).encode()
        return FaultAction(
            short_circuit=(429, body, {"Content-Type": "application/json", "Retry-After": "1"})
        )
    if "http_500" in cfg.modes:
        body = json.dumps({"error": "upstream_fault", "fault": "http_500"}).encode()
        return FaultAction(
            short_circuit=(500, body, {"Content-Type": "application/json"})
        )
    if "truncate" in cfg.modes:
        return FaultAction(
            short_circuit=(200, b'{"ok":true,"truncated":', {"Content-Type": "application/json"})
        )
    if "bad_signature" in cfg.modes:
        body = json.dumps({"ok": True, "fault": "bad_signature", "signature": "deadbeef"}).encode()
        return FaultAction(short_circuit=(200, body, {"Content-Type": "application/json"}))
    extra: dict[str, str] = {}
    if "clock_skew" in cfg.modes:
        extra["Date"] = "Mon, 01 Jan 1990 00:00:00 GMT"
    return FaultAction(extra_headers=extra)


def describe_modes(cfg: FaultConfig) -> list[str]:
    out = sorted(cfg.modes)
    if cfg.delay_ms:
        out.append(f"delay:{cfg.delay_ms}")
    return out


def self_check() -> None:
    assert FaultConfig.from_env({}).modes == set()
    cfg = FaultConfig.from_env({"WPMMCC_MOCK_FAULT": "http_429,delay:5"})
    assert cfg.delay_ms == 5 and "http_429" in cfg.modes
    action = apply_before_handle(FaultConfig(modes={"http_500"}))
    assert action.short_circuit and action.short_circuit[0] == 500
    action = apply_before_handle(FaultConfig(modes={"truncate"}))
    assert action.short_circuit and not action.short_circuit[1].endswith(b"}")
    print("mock_fault_modes self_check OK", describe_modes(cfg))


if __name__ == "__main__":
    self_check()
