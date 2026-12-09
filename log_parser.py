"""Parsing, normalization, and chronological sorting for server access logs."""

import re
from dataclasses import dataclass
from urllib.parse import unquote
from typing import List, Optional, Tuple


@dataclass
class LogEntry:
    """Represents a single parsed and normalized server log record."""
    ip: str
    timestamp: int
    method: str
    endpoint: str
    status: int


class LogParser:
    """
    Extracts structured fields from raw log strings, handles invalid/edge cases,
    normalizes payloads, and runs Stage 1 (Chronological Merge Sort).
    """
    # Expected format: 203.0.113.19 - - [1697460120] "GET /login.php HTTP/1.1" 401
    LOG_PATTERN = re.compile(
        r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+-\s+-\s+'
        r'\[(?P<timestamp>\d+)\]\s+'
        r'"(?P<method>[A-Z]+)\s+(?P<endpoint>\S+)\s+HTTP/[\d.]+"\s+'
        r'(?P<status>\d{3})$'
    )

    def parse_line(self, raw_line: str) -> Optional[LogEntry]:
        """
        Parses a single raw log line. Returns None for empty or malformed lines.
        Time Complexity: O(L) where L is line length.
        """
        cleaned = raw_line.strip()
        if not cleaned:
            return None  # Edge case: empty log string

        match = self.LOG_PATTERN.match(cleaned)
        if not match:
            return None  # Invalid case: missing values or corrupted structure

        try:
            ip = match.group("ip")
            timestamp = int(match.group("timestamp"))
            method = match.group("method")
            # Normalize URL (decode %27 -> ' and lowercase) to prevent evasion
            raw_endpoint = match.group("endpoint")
            normalized_endpoint = unquote(raw_endpoint).lower()
            status = int(match.group("status"))

            return LogEntry(
                ip=ip,
                timestamp=timestamp,
                method=method,
                endpoint=normalized_endpoint,
                status=status
            )
        except ValueError:
            return None

    def parse_lines(self, raw_lines: List[str]) -> Tuple[List[LogEntry], int]:
        """
        Processes a list of raw strings into LogEntry objects.
        Returns (valid_entries, skipped_malformed_count).
        """
        # Keep valid records and malformed-line counts separately for the audit report.
        valid_entries: List[LogEntry] = []
        skipped_count = 0

        for line in raw_lines:
            entry = self.parse_line(line)
            if entry is not None:
                valid_entries.append(entry)
            else:
                skipped_count += 1

        return valid_entries, skipped_count

    # =========================================================================
    # STAGE 1: CHRONOLOGICAL SYNCHRONIZER (Custom Merge Sort)
    # =========================================================================
    def merge_sort_logs(self, entries: List[LogEntry]) -> List[LogEntry]:
        """
        Sorts LogEntry records chronologically by timestamp in O(N log N) time.
        Guarantees ordered input for downstream sliding-window rate limiters.
        """
        # A zero- or one-item list is already sorted and forms the recursion base case.
        if len(entries) <= 1:
            return entries

        # Sort each half independently, then merge the ordered halves.
        mid = len(entries) // 2
        left_half = self.merge_sort_logs(entries[:mid])
        right_half = self.merge_sort_logs(entries[mid:])

        return self._merge(left_half, right_half)

    def _merge(self, left: List[LogEntry], right: List[LogEntry]) -> List[LogEntry]:
        """Merges two chronologically sorted sublists in O(N) time."""
        merged: List[LogEntry] = []
        # Compare the next unconsumed timestamp from each half and take the earlier one.
        i = 0
        j = 0

        while i < len(left) and j < len(right):
            if left[i].timestamp <= right[j].timestamp:
                merged.append(left[i])
                i += 1
            else:
                merged.append(right[j])
                j += 1

        # Append any remaining elements
        merged.extend(left[i:])
        merged.extend(right[j:])
        return merged