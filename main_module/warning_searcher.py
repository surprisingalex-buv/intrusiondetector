"""Signature-feed loading and trie-based detection of suspicious URL payloads."""

import json
from typing import List, Dict, Any, Optional
from .log_parser import LogEntry


class TrieNode:
    """Single node inside the Signature Trie."""
    def __init__(self):
        self.children: Dict[str, "TrieNode"] = {}
        self.is_end_of_pattern: bool = False
        self.matched_pattern: Optional[str] = None


class SignatureTrie:
    """
    Prefix Tree storing 500+ exploit patterns for fast multi-pattern matching.
    """
    def __init__(self):
        self.root = TrieNode()

    def insert(self, pattern: str) -> None:
        """Inserts a normalized exploit signature into the Trie in O(M) time."""
        node = self.root
        for char in pattern:
            if char not in node.children:
                node.children[char] = TrieNode()
            node = node.children[char]
        node.is_end_of_pattern = True
        node.matched_pattern = pattern

    def search_payload(self, text: str) -> Optional[str]:
        """
        Scans normalized URL text for any embedded signature in the Trie.
        Returns the first matched signature string, or None if clean.
        """
        # Start a trie walk at every payload position to find embedded patterns.
        n = len(text)
        for start_idx in range(n):
            node = self.root
            for curr_idx in range(start_idx, n):
                char = text[curr_idx]
                if char not in node.children:
                    break
                node = node.children[char]
                if node.is_end_of_pattern:
                    return node.matched_pattern
        return None


class WarningSearcher:
    """
    Stage 3 of the Core Detection Pipeline:
    Loads 500+ malicious patterns into a SignatureTrie and scans normalized
    URL endpoints for SQLi, XSS, Path Traversal, and RCE payloads.
    """

    def __init__(self, signature_file: str = "storage/signatures.json"):
        self.trie = SignatureTrie()
        self.is_loaded = False
        self.error_message: Optional[str] = None
        self.signatures_list: List[str] = []
        self.pattern_count = self._load_signatures(signature_file)

    def _load_signatures(self, filepath: str) -> int:
        """Load validated signatures and insert them into the search trie."""
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                self.error_message = (
                    f"Signature feed '{filepath}' is missing a valid 'signatures' list. "
                    "Run prerequisites/generate_signatures.py to recreate it."
                )
                return 0
            signatures = data["signatures"]
            if not isinstance(signatures, list):
                self.error_message = (
                    f"Signature feed '{filepath}' is missing a valid 'signatures' list. "
                    "Run prerequisites/generate_signatures.py to recreate it."
                )
                return 0
            if not signatures or not all(
                isinstance(signature, str) and signature for signature in signatures
            ):
                self.error_message = (
                    f"Signature feed '{filepath}' is empty or contains invalid entries. "
                    "Run prerequisites/generate_signatures.py to recreate it."
                )
                return 0
            for signature in signatures:
                self.trie.insert(signature)
            self.signatures_list = signatures
            self.is_loaded = True
            return len(signatures)
        except (FileNotFoundError, json.JSONDecodeError, KeyError, OSError) as exc:
            if isinstance(exc, FileNotFoundError):
                reason = "was not found"
            elif isinstance(exc, json.JSONDecodeError):
                reason = "contains invalid JSON"
            elif isinstance(exc, KeyError):
                reason = "is missing the required 'signatures' field"
            else:
                reason = f"could not be read ({exc})"
            self.error_message = (
                f"Signature feed '{filepath}' {reason}. "
                "Run prerequisites/generate_signatures.py to recreate it."
            )
            return 0

    def check_entry(self, entry: LogEntry) -> Optional[Dict[str, Any]]:
        """
        Evaluates a single LogEntry's normalized endpoint against the Trie.
        """
        matched_sig = self.trie.search_payload(entry.endpoint)
        if matched_sig is not None:
            return {
                "type": "INTRUSION_SIGNATURE",
                "ip": entry.ip,
                "timestamp": entry.timestamp,
                "detail": f"Exploit signature detected: '{matched_sig}' in {entry.endpoint}"
            }
        return None

    def scan_logs(self, sorted_entries: List[LogEntry]) -> List[Dict[str, Any]]:
        """Scans all parsed log entries and returns triggered signature alerts."""
        # Evaluate normalized endpoints and retain findings in input order.
        alerts: List[Dict[str, Any]] = []
        for entry in sorted_entries:
            alert = self.check_entry(entry)
            if alert is not None:
                alerts.append(alert)
        return alerts