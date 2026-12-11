from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from app.config import get_settings


class RateLimiter:
    def __init__(self, requests_per_minute: int = 120, burst: int = 60, window_seconds: int = 60) -> None:
        self.requests_per_minute = max(1, requests_per_minute)
        self.burst = max(1, burst)
        self.window_seconds = max(1, window_seconds)
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.RLock()

    def _client_key(self, request) -> str:
        settings = get_settings()
        forwarded = [item.strip() for item in request.headers.get("x-forwarded-for", "").split(",") if item.strip()]
        if forwarded:
            hops = max(0, int(settings.trusted_proxy_hops))
            index = max(0, len(forwarded) - hops)
            return forwarded[index]
        return request.client.host if request.client else "unknown"

    def allow(self, request) -> bool:
        client_key = self._client_key(request)
        now = time.monotonic()
        with self._lock:
            history = self._buckets[client_key]
            cutoff = now - self.window_seconds
            while history and history[0] <= cutoff:
                history.popleft()
            max_allowed = max(self.burst, self.requests_per_minute)
            if len(history) >= max_allowed:
                return False
            history.append(now)
            return True


class MetricsStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.started_at = time.time()
        self.requests = 0
        self.errors = 0
        self.last_status = 0
        self.status_counts: dict[int, int] = defaultdict(int)
        self.path_counts: dict[str, int] = defaultdict(int)
        self.last_path: str | None = None
        self._events: deque[tuple[float, int, str]] = deque(maxlen=3600)

    def record_request(self, path: str, status_code: int) -> None:
        with self._lock:
            self.requests += 1
            self.last_status = status_code
            self.status_counts[status_code] += 1
            self.path_counts[path] += 1
            self.last_path = path
            self._events.append((time.time(), status_code, path))
            if status_code >= 400:
                self.errors += 1

    def _window_summary(self, seconds: float) -> dict:
        now = time.time()
        recent_events = [event for event in self._events if now - event[0] <= seconds]
        response_count = len(recent_events)
        error_count = sum(1 for _, status, _ in recent_events if status >= 400)
        error_rate = (error_count / response_count) if response_count else 0.0
        settings = get_settings()
        warning_threshold = float(settings.slo_error_rate_warning)
        critical_threshold = float(settings.slo_error_rate_critical)
        if error_rate >= critical_threshold:
            status = "critical"
        elif error_rate >= warning_threshold:
            status = "degraded"
        else:
            status = "healthy"
        error_budget_remaining = max(0.0, 1.0 - (error_rate / critical_threshold)) if critical_threshold else 1.0
        return {
            "window_seconds": int(seconds),
            "status": status,
            "error_rate": round(error_rate, 4),
            "recent_requests": response_count,
            "recent_errors": error_count,
            "warning_threshold": round(warning_threshold, 4),
            "critical_threshold": round(critical_threshold, 4),
            "error_budget_remaining": round(error_budget_remaining, 4),
        }

    def summary(self) -> dict:
        with self._lock:
            window_rollups = {
                "60s": self._window_summary(60.0),
                "5m": self._window_summary(300.0),
                "15m": self._window_summary(900.0),
                "1h": self._window_summary(3600.0),
            }
            worst_status = "healthy"
            for data in window_rollups.values():
                if data["status"] == "critical":
                    worst_status = "critical"
                    break
                if data["status"] == "degraded":
                    worst_status = "degraded"
            primary = window_rollups["60s"]
            return {
                "status": worst_status,
                "error_rate_60s": primary["error_rate"],
                "recent_requests_60s": primary["recent_requests"],
                "recent_errors_60s": primary["recent_errors"],
                "requests_total": self.requests,
                "errors_total": self.errors,
                "warning_threshold": primary["warning_threshold"],
                "critical_threshold": primary["critical_threshold"],
                "error_budget_remaining": primary["error_budget_remaining"],
                "windows": window_rollups,
            }

    def snapshot(self) -> dict:
        with self._lock:
            uptime_seconds = max(0.0, time.time() - self.started_at)
            summary = self.summary()
            return {
                "started_at": self.started_at,
                "uptime_seconds": round(uptime_seconds, 3),
                "requests": self.requests,
                "errors": self.errors,
                "last_status": self.last_status,
                "status_counts": dict(self.status_counts),
                "path_counts": dict(self.path_counts),
                "last_path": self.last_path,
                "summary": summary,
            }


metrics = MetricsStore()
rate_limiter = RateLimiter()
