"""Timing comparisons between optimized detection algorithms and simple baselines."""

import time
from typing import Any, Dict, List, Optional

from main_module.ip_checker import IPChecker
from main_module.log_parser import LogEntry, LogParser
from main_module.rate_limiter import RateLimitFinder
from main_module.warning_searcher import WarningSearcher


class Benchmarker:
    """Compares the optimized detection stages with straightforward baselines."""

    SORT_SAMPLE_LIMIT = 2000

    def __init__(
        self,
        parser: LogParser,
        ip_checker: IPChecker,
        warning_searcher: WarningSearcher,
        rate_limiter: RateLimitFinder
    ):
        """Keep references to pipeline components and their source feed data."""
        self.parser = parser
        self.ip_checker = ip_checker
        self.warning_searcher = warning_searcher
        self.rate_limiter = rate_limiter
        self.raw_bot_ip_list = ip_checker.raw_bot_ip_list
        self.signatures_list = warning_searcher.signatures_list

    @staticmethod
    def _unavailable_metrics(note: str, record_count: int) -> Dict[str, Any]:
        """Return the common result shape when an external threat feed is unavailable."""
        return {
            "dsa_time_seconds": None,
            "baseline_time_seconds": None,
            "speedup_factor": None,
            "records_tested": record_count,
            "available": False,
            "note": note
        }

    @staticmethod
    def _speedup(baseline_time: float, dsa_time: float) -> Optional[float]:
        """Calculate baseline-to-optimized speedup, or None for a zero duration."""
        if dsa_time == 0:
            return None
        return baseline_time / dsa_time

    @staticmethod
    def _selection_sort(entries: List[LogEntry]) -> None:
        """Sorts entries in place by timestamp in O(N^2) time."""
        for current in range(len(entries) - 1):
            earliest = current
            for candidate in range(current + 1, len(entries)):
                if entries[candidate].timestamp < entries[earliest].timestamp:
                    earliest = candidate
            if earliest != current:
                entries[current], entries[earliest] = entries[earliest], entries[current]

    def _baseline_bot_scan(self, entries: List[LogEntry]) -> List[Dict[str, Any]]:
        """Perform linear list membership checks as the bot-IP comparison baseline."""
        alerts: List[Dict[str, Any]] = []
        for entry in entries:
            if entry.ip in self.raw_bot_ip_list:
                alerts.append({
                    "type": "BOT_IP_DETECTED",
                    "ip": entry.ip,
                    "timestamp": entry.timestamp,
                    "detail": (
                        f"Suspicious bot IP matched threat feed "
                        f"({entry.method} {entry.endpoint})"
                    )
                })
        return alerts

    def _baseline_signature_scan(self, entries: List[LogEntry]) -> List[Dict[str, Any]]:
        """Try each signature against each endpoint as a simple comparison baseline."""
        alerts: List[Dict[str, Any]] = []
        for entry in entries:
            for signature in self.signatures_list:
                if signature in entry.endpoint:
                    alerts.append({
                        "type": "INTRUSION_SIGNATURE",
                        "ip": entry.ip,
                        "timestamp": entry.timestamp,
                        "detail": (
                            f"Exploit signature detected: '{signature}' "
                            f"in {entry.endpoint}"
                        )
                    })
                    break
        return alerts

    def _baseline_rate_limit_scan(self, entries: List[LogEntry]) -> List[Dict[str, Any]]:
        """Recount recent failures by walking prior events instead of using per-IP deques."""
        alerts: List[Dict[str, Any]] = []
        past_events: List[LogEntry] = []
        monitored_statuses = self.rate_limiter.monitored_statuses
        window_seconds = self.rate_limiter.window_seconds

        # The input is chronological, so scanning backward can stop at the window boundary.
        for entry in entries:
            if entry.status in monitored_statuses:
                failures = 1
                for previous in reversed(past_events):
                    if entry.timestamp - previous.timestamp > window_seconds:
                        break
                    if (
                        previous.ip == entry.ip
                        and previous.status in monitored_statuses
                    ):
                        failures += 1

                if failures > self.rate_limiter.max_failures:
                    alerts.append({
                        "type": "BRUTE_FORCE",
                        "ip": entry.ip,
                        "timestamp": entry.timestamp,
                        "detail": (
                            f"Brute-force alert: Threshold exceeded "
                            f"({failures} in {window_seconds}s)"
                        )
                    })
                past_events.append(entry)

        return alerts

    def benchmark(self, parsed_entries: List[LogEntry]) -> Dict[str, Any]:
        """Times each optimized stage and its naive baseline on the same records."""
        results: Dict[str, Any] = {}
        entry_count = len(parsed_entries)
        # Limit the quadratic selection-sort sample so large demos remain responsive.
        sort_sample_size = (
            self.SORT_SAMPLE_LIMIT
            if entry_count > 2500
            else entry_count
        )
        sort_sample = parsed_entries[:sort_sample_size]

        started = time.perf_counter()
        self.parser.merge_sort_logs(sort_sample)
        dsa_time = time.perf_counter() - started

        baseline_sort_sample = list(sort_sample)
        started = time.perf_counter()
        self._selection_sort(baseline_sort_sample)
        baseline_time = time.perf_counter() - started

        results["sorting"] = {
            "dsa_time_seconds": dsa_time,
            "baseline_time_seconds": baseline_time,
            "speedup_factor": self._speedup(baseline_time, dsa_time),
            "records_tested": sort_sample_size,
            "total_records": entry_count,
            "note": (
                f"Sorting comparison uses the first {sort_sample_size:,} records "
                f"of {entry_count:,}; the quadratic baseline is capped to keep "
                "the demo responsive."
                if sort_sample_size < entry_count
                else f"Sorting comparison uses all {entry_count:,} parsed records."
            )
        }

        # Detection comparisons use chronologically ordered copies for equivalent behavior.
        sorted_entries = self.parser.merge_sort_logs(parsed_entries)

        if self.ip_checker.is_loaded:
            started = time.perf_counter()
            self.ip_checker.scan_logs(sorted_entries)
            dsa_time = time.perf_counter() - started
            started = time.perf_counter()
            self._baseline_bot_scan(sorted_entries)
            baseline_time = time.perf_counter() - started
            results["bot_ip_search"] = {
                "dsa_time_seconds": dsa_time,
                "baseline_time_seconds": baseline_time,
                "speedup_factor": self._speedup(baseline_time, dsa_time),
                "records_tested": entry_count,
                "available": True
            }
        else:
            results["bot_ip_search"] = self._unavailable_metrics(
                self.ip_checker.error_message or "The bot IP feed was not loaded.",
                entry_count
            )

        if self.warning_searcher.is_loaded:
            started = time.perf_counter()
            self.warning_searcher.scan_logs(sorted_entries)
            dsa_time = time.perf_counter() - started
            started = time.perf_counter()
            self._baseline_signature_scan(sorted_entries)
            baseline_time = time.perf_counter() - started
            results["signature_search"] = {
                "dsa_time_seconds": dsa_time,
                "baseline_time_seconds": baseline_time,
                "speedup_factor": self._speedup(baseline_time, dsa_time),
                "records_tested": entry_count,
                "available": True
            }
        else:
            results["signature_search"] = self._unavailable_metrics(
                self.warning_searcher.error_message or "The signature feed was not loaded.",
                entry_count
            )

        # Use fresh limiter state so benchmark results do not depend on the live scan.
        benchmark_rate_limiter = RateLimitFinder(
            max_failures=self.rate_limiter.max_failures,
            window_seconds=self.rate_limiter.window_seconds,
            monitored_statuses=set(self.rate_limiter.monitored_statuses)
        )
        started = time.perf_counter()
        benchmark_rate_limiter.scan_logs(sorted_entries)
        dsa_time = time.perf_counter() - started
        started = time.perf_counter()
        self._baseline_rate_limit_scan(sorted_entries)
        baseline_time = time.perf_counter() - started
        results["rate_limit"] = {
            "dsa_time_seconds": dsa_time,
            "baseline_time_seconds": baseline_time,
            "speedup_factor": self._speedup(baseline_time, dsa_time),
            "records_tested": entry_count
        }

        return results
