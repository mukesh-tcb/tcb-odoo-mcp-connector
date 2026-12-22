"""A small per-tenant fixed-window rate limiter.

In-process only (good enough for a single gateway worker). If the gateway is
ever run with multiple workers or replicas, move this to Redis so the window is
shared; until then, size ``rate_limit_per_min`` with that in mind.
"""

import threading
import time


class RateLimiter:
    def __init__(self, per_min: int):
        self._per_min = per_min
        self._lock = threading.Lock()
        # key -> (window_start_epoch_minute, count)
        self._counts: dict[str, list] = {}

    def allow(self, key: str) -> bool:
        window = int(time.time() // 60)
        with self._lock:
            entry = self._counts.get(key)
            if entry is None or entry[0] != window:
                self._counts[key] = [window, 1]
                return True
            if entry[1] >= self._per_min:
                return False
            entry[1] += 1
            return True
