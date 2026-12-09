import os
from datetime import datetime, timezone
from typing import List, Dict, Any
from log_parser import LogEntry


class CLIInterface:
    """
    Interface / I/O Layer: Handles reading raw log files and displaying
    clean, human-readable security reports in the terminal.
    """

    def load_log_file(self, filepath: str) -> List[str]:
        """Reads raw lines from a target log file."""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Log file not found: {filepath}")

        with open(filepath, "r", encoding="utf-8", errors="replace") as file:
            return file.readlines()

    @staticmethod
    def _format_timestamp(unix_ts: int) -> str:
        """Converts a raw UNIX timestamp into a readable YYYY-MM-DD HH:MM:SS string."""
        dt = datetime.fromtimestamp(unix_ts, tz=timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")

    def display_header(self, filepath: str) -> None:
        print("\n" + "=" * 72)
        print("  INTRUSION DETECTOR - AUTOMATED SERVER LOG SECURITY AUDIT")
        print("=" * 72)
        print(f"  Analyzing Log File : {filepath}")
        print(f"  Audit Started      : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 72 + "\n")

    def display_stage1_report(
        self,
        total_raw: int,
        valid_entries: List[LogEntry],
        skipped: int,
        parse_time: float,
        sort_time: float
    ) -> None:
        """Displays a plain-English summary of log ingestion and chronological sorting."""
        print("STEP 1: READING & ORGANIZING SERVER LOGS")
        print("-" * 72)
        print(f"  • Total lines read from file       : {total_raw:,} lines")
        print(f"  • Valid traffic records extracted  : {len(valid_entries):,} records")
        print(f"  • Corrupted / blank lines ignored  : {skipped:,} lines")
        print(f"  • Time taken to clean & sort logs  : {(parse_time + sort_time):.4f} seconds")

        if valid_entries:
            start_str = self._format_timestamp(valid_entries[0].timestamp)
            end_str = self._format_timestamp(valid_entries[-1].timestamp)
            print(f"  • Activity timeframe covered       : {start_str}  -->  {end_str}")
        print()

    def display_detection_progress(
        self,
        bot_count: int,
        bot_time: float,
        sig_count: int,
        sig_time: float,
        brute_count: int,
        brute_time: float
    ) -> None:
        """Displays a beginner-friendly breakdown of what each security scan found."""
        print("STEP 2: RUNNING SECURITY THREAT SCANS")
        print("-" * 72)
        print(f"  1. Known Bot & Malicious IP Check  : {bot_count:>3} threat(s) found  ({bot_time:.4f}s)")
        print(f"  2. Cyberattack Signature Scan      : {sig_count:>3} threat(s) found  ({sig_time:.4f}s)")
        print(f"  3. Brute-Force Login Burst Check   : {brute_count:>3} threat(s) found  ({brute_time:.4f}s)")
        print()

    def display_alerts_summary(self, alerts: List[Dict[str, Any]], total_time: float) -> None:
        """Formats all detected threats into a clear, readable incident report."""
        print("STEP 3: SECURITY INCIDENT REPORT")
        print("=" * 72)

        if not alerts:
            print("  STATUS: ALL CLEAR - No suspicious activity or attacks detected.")
            print("=" * 72)
            print(f"  Total Scan Time: {total_time:.4f} seconds\n")
            return

        print(f"  STATUS: ATTENTION REQUIRED - {len(alerts)} Security Alert(s) Triggered\n")

        # Friendly labels for non-technical readers
        friendly_titles = {
            "BOT_IP_DETECTED": "BLACKLISTED BOT TRAFFIC",
            "INTRUSION_SIGNATURE": "CYBERATTACK PAYLOAD DETECTED",
            "BRUTE_FORCE": "BRUTE-FORCE PASSWORD ATTACK"
        }

        for idx, alert in enumerate(alerts, start=1):
            title = friendly_titles.get(alert["type"], alert["type"])
            readable_time = self._format_timestamp(alert["timestamp"])

            print(f"  [Alert #{idx}] {title}")
            print(f"     • Source IP   : {alert['ip']}")
            print(f"     • Time        : {readable_time}")
            print(f"     • What Happened: {alert['detail']}")
            print()

        print("=" * 72)
        print(f"  Audit Complete | Total Processing Time: {total_time:.4f} seconds")
        print("=" * 72 + "\n")