"""Thread-safe sliding-window rate limiter (per-minute and per-day) with standard HTTP headers."""
from __future__ import annotations

import math
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Deque


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    reset_epoch: int
    retry_after: int
    window: str  # "minute" | "day"

    def headers(self) -> dict[str, str]:
        h = {
            "X-RateLimit-Limit": str(self.limit),
            "X-RateLimit-Remaining": str(max(0, self.remaining)),
            "X-RateLimit-Reset": str(self.reset_epoch),
        }
        if not self.allowed:
            h["Retry-After"] = str(max(1, self.retry_after))
        return h


class SlidingWindowRateLimiter:
    """In-memory thread-safe sliding-window limiter for per-minute and per-day quotas."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._minute_hits: dict[str, Deque[float]] = {}
        self._day_hits: dict[str, Deque[float]] = {}

    def reset(self) -> None:
        with self._lock:
            self._minute_hits.clear()
            self._day_hits.clear()

    def check_and_record(
        self,
        identifier: str,
        per_minute: int,
        per_day: int,
        now: float | None = None,
    ) -> RateLimitResult:
        ts = time.time() if now is None else now
        minute_cutoff = ts - 60.0
        day_cutoff = ts - 86400.0

        with self._lock:
            m_q = self._minute_hits.setdefault(identifier, deque())
            d_q = self._day_hits.setdefault(identifier, deque())

            while m_q and m_q[0] <= minute_cutoff:
                m_q.popleft()
            while d_q and d_q[0] <= day_cutoff:
                d_q.popleft()

            # Check per-minute window first
            if len(m_q) >= per_minute:
                oldest = m_q[0]
                retry_after = max(1, int(math.ceil((oldest + 60.0) - ts)))
                reset_epoch = int(math.ceil(oldest + 60.0))
                return RateLimitResult(
                    allowed=False,
                    limit=per_minute,
                    remaining=0,
                    reset_epoch=reset_epoch,
                    retry_after=retry_after,
                    window="minute",
                )

            # Check per-day window
            if len(d_q) >= per_day:
                oldest = d_q[0]
                retry_after = max(1, int(math.ceil((oldest + 86400.0) - ts)))
                reset_epoch = int(math.ceil(oldest + 86400.0))
                return RateLimitResult(
                    allowed=False,
                    limit=per_day,
                    remaining=0,
                    reset_epoch=reset_epoch,
                    retry_after=retry_after,
                    window="day",
                )

            # Record hit
            m_q.append(ts)
            d_q.append(ts)

            remaining_min = max(0, per_minute - len(m_q))
            reset_epoch = int(math.ceil(m_q[0] + 60.0))
            return RateLimitResult(
                allowed=True,
                limit=per_minute,
                remaining=remaining_min,
                reset_epoch=reset_epoch,
                retry_after=0,
                window="minute",
            )


limiter = SlidingWindowRateLimiter()
