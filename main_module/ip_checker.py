"""Threat-feed loading and binary-search based source-IP detection."""

import json
from typing import List, Dict, Any, Optional
from .log_parser import LogEntry


class IPBinarySearchStore:
    """
    Converts IPv4 strings into 32-bit unsigned integers, stores them in a
    sorted array, and performs O(log M) Binary Search lookups.
    """

    def __init__(self, ip_list: List[str]):
        # Convert all IPs to 32-bit integers and sort ascending in O(M log M) time
        self.sorted_ips: List[int] = sorted(self.ip_to_int(ip) for ip in ip_list)

    @staticmethod
    def ip_to_int(ip_str: str) -> int:
        """
        Converts 'A.B.C.D' into a 32-bit integer:
        (A << 24) | (B << 16) | (C << 8) | D
        Time Complexity: O(1).
        """
        parts = ip_str.split(".")
        if len(parts) != 4:
            return -1
        try:
            a, b, c, d = (int(p) for p in parts)
            if not (0 <= a <= 255 and 0 <= b <= 255 and 0 <= c <= 255 and 0 <= d <= 255):
                return -1
            return (a << 24) | (b << 16) | (c << 8) | d
        except ValueError:
            return -1

    def contains(self, ip_str: str) -> bool:
        """
        Standard iterative Binary Search over sorted 32-bit IP integers.
        Time Complexity: O(log M) where M is the number of blacklisted IPs.
        """
        target = self.ip_to_int(ip_str)
        if target == -1:
            return False

        low = 0
        high = len(self.sorted_ips) - 1

        while low <= high:
            mid = (low + high) // 2
            mid_val = self.sorted_ips[mid]

            if mid_val == target:
                return True
            elif mid_val < target:
                low = mid + 1
            else:
                high = mid - 1

        return False


class IPChecker:
    """
    Stage 2 of the Core Detection Pipeline:
    Screens incoming IP addresses against known malicious bot feeds using
    32-bit integer encoding and Binary Search.
    """

    def __init__(self, bot_ip_file: str = "storage/bot_ips.json"):
        self.is_loaded = False
        self.error_message: Optional[str] = None
        self.raw_bot_ip_list = self._load_bot_ips(bot_ip_file)
        self.ip_store = IPBinarySearchStore(self.raw_bot_ip_list)

    def _load_bot_ips(self, filepath: str) -> List[str]:
        """Load and validate the JSON threat feed, recording a usable error on failure."""
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                self.error_message = (
                    f"Threat feed '{filepath}' is missing a valid 'bot_ips' list. "
                    "Run prerequisites/generate_bot_ips.py to recreate it."
                )
                return []
            bot_ips = data["bot_ips"]
            if not isinstance(bot_ips, list):
                self.error_message = (
                    f"Threat feed '{filepath}' is missing a valid 'bot_ips' list. "
                    "Run prerequisites/generate_bot_ips.py to recreate it."
                )
                return []
            if not bot_ips or not all(isinstance(ip, str) and ip for ip in bot_ips):
                self.error_message = (
                    f"Threat feed '{filepath}' is empty or contains invalid entries. "
                    "Run prerequisites/generate_bot_ips.py to recreate it."
                )
                return []
            self.is_loaded = True
            return bot_ips
        except (FileNotFoundError, json.JSONDecodeError, KeyError, OSError) as exc:
            if isinstance(exc, FileNotFoundError):
                reason = "was not found"
            elif isinstance(exc, json.JSONDecodeError):
                reason = "contains invalid JSON"
            elif isinstance(exc, KeyError):
                reason = "is missing the required 'bot_ips' field"
            else:
                reason = f"could not be read ({exc})"
            self.error_message = (
                f"Threat feed '{filepath}' {reason}. "
                "Run prerequisites/generate_bot_ips.py to recreate it."
            )
            return []

    def check_entry(self, entry: LogEntry) -> Optional[Dict[str, Any]]:
        """Screens a single LogEntry's IP address in O(log M) time."""
        if self.ip_store.contains(entry.ip):
            return {
                "type": "BOT_IP_DETECTED",
                "ip": entry.ip,
                "timestamp": entry.timestamp,
                "detail": f"Suspicious bot IP matched threat feed ({entry.method} {entry.endpoint})"
            }
        return None

    def scan_logs(self, sorted_entries: List[LogEntry]) -> List[Dict[str, Any]]:
        """Scans all parsed log entries in O(N log M) total time."""
        # Preserve log order in the emitted alerts by scanning entries as supplied.
        alerts: List[Dict[str, Any]] = []
        for entry in sorted_entries:
            alert = self.check_entry(entry)
            if alert is not None:
                alerts.append(alert)
        return alerts