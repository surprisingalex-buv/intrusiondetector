import json
from typing import List, Dict, Any, Optional
from log_parser import LogEntry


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

    def __init__(self, signature_file: str = "signatures.json"):
        self.trie = SignatureTrie()
        self.pattern_count = self._load_signatures(signature_file)

    def _load_signatures(self, filepath: str) -> int:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        signatures = data["signatures"]
        for sig in signatures:
            self.trie.insert(sig)
        return len(signatures)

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
        alerts: List[Dict[str, Any]] = []
        for entry in sorted_entries:
            alert = self.check_entry(entry)
            if alert is not None:
                alerts.append(alert)
        return alerts