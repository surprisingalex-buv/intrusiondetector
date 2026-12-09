"""Per-IP sliding-window detection for repeated failed HTTP requests."""

from collections import deque
from typing import Dict, Deque, List, Optional, Set, Any
from .log_parser import LogEntry


class RateLimitFinder:
    """
    Stage 4 of the Core Detection Pipeline:
    Tracks failed HTTP status codes (401/404) per IP within a rolling time window
    using a Hash Map of Double-Ended Queues (Deques) in amortized O(1) time.
    """

    def __init__(
        self,
        max_failures: int = 5,
        window_seconds: int = 60,
        monitored_statuses: Optional[Set[int]] = None
    ):
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.monitored_statuses = monitored_statuses or {401, 404}
        # Hash Table: IP string -> Deque of failed attempt timestamps
        self.ip_history: Dict[str, Deque[int]] = {}

    def check_entry(self, entry: LogEntry) -> Optional[Dict[str, Any]]:
        """
        Evaluates a single chronologically ordered LogEntry.
        Returns an alert dictionary if the IP exceeds the failure threshold
        within the sliding window; otherwise returns None.
        Time Complexity: Amortized O(1) per log entry.
        """
        if entry.status not in self.monitored_statuses:
            return None

        # O(1) Hash Map lookup / initialization
        if entry.ip not in self.ip_history:
            self.ip_history[entry.ip] = deque()

        timestamps = self.ip_history[entry.ip]

        # Sliding Window Eviction: Pop timestamps older than window_seconds (O(1) per pop)
        while timestamps and (entry.timestamp - timestamps[0]) > self.window_seconds:
            timestamps.popleft()

        # Record current failed attempt at the right end of the queue (O(1))
        timestamps.append(entry.timestamp)

        # Trigger alert when failed attempts exceed threshold (> 5 within 60s)
        if len(timestamps) > self.max_failures:
            return {
                "type": "BRUTE_FORCE",
                "ip": entry.ip,
                "timestamp": entry.timestamp,
                "detail": (
                    f"Brute-force alert: Threshold exceeded "
                    f"({len(timestamps)} in {self.window_seconds}s)"
                )
            }

        return None

    def scan_logs(self, sorted_entries: List[LogEntry]) -> List[Dict[str, Any]]:
        """
        Scans a chronologically sorted list of LogEntry objects and returns
        all triggered brute-force alerts.
        Time Complexity: O(N) total across N log entries.
        """
        # The ordered input lets each IP's deque evict expired events from its front.
        alerts: List[Dict[str, Any]] = []
        for entry in sorted_entries:
            alert = self.check_entry(entry)
            if alert is not None:
                alerts.append(alert)
        return alerts