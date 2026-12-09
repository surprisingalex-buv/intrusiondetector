"""Terminal and file-output helpers for the intrusion-detection audit."""

import json
import os
from datetime import datetime, timezone
from typing import List, Dict, Any
from main_module.log_parser import LogEntry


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
        """Print the audit title, input path, and start time."""
        print("\n" + "=" * 72)
        print("  INTRUSION DETECTOR - AUTOMATED SERVER LOG SECURITY AUDIT")
        print("=" * 72)
        print(f"  Analyzing Log File : {filepath}")
        print(f"  Audit Started      : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 72 + "\n")

    def display_warning(self, title: str, message: str) -> None:
        """Displays an easy-to-notice warning during a live audit."""
        print("\n" + "!" * 72)
        print(f"  WARNING: {title}")
        print(f"  {message}")
        print("!" * 72 + "\n")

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
        brute_time: float,
        bot_ip_loaded: bool = True,
        signatures_loaded: bool = True
    ) -> None:
        """Displays a beginner-friendly breakdown of what each security scan found."""
        print("STEP 2: RUNNING SECURITY THREAT SCANS")
        print("-" * 72)
        if bot_ip_loaded:
            print(f"  1. Known Bot & Malicious IP Check  : {bot_count:>3} threat(s) found  ({bot_time:.4f}s)")
        else:
            print("  1. Known Bot & Malicious IP Check  : [SKIPPED - File Missing]")
        if signatures_loaded:
            print(f"  2. Cyberattack Signature Scan      : {sig_count:>3} threat(s) found  ({sig_time:.4f}s)")
        else:
            print("  2. Cyberattack Signature Scan      : [SKIPPED - File Missing]")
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

        # Translate internal alert codes into labels that are clear to report readers.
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

    def display_benchmark_report(self, benchmark_results: Dict[str, Any]) -> None:
        """Displays optimized-versus-baseline timings for each pipeline stage."""
        print("STEP 4: DSA VS. BRUTE-FORCE BENCHMARK")
        print("-" * 72)
        print(f"  {'Stage':<22} {'DSA time':>14} {'Baseline time':>16} {'Speedup':>12}")
        print(f"  {'-' * 22} {'-' * 14} {'-' * 16} {'-' * 12}")

        # Keep display labels separate from the stable keys used by the benchmark data.
        stage_names = {
            "sorting": "Chronological sorting",
            "bot_ip_search": "Bot IP search",
            "signature_search": "Signature search",
            "rate_limit": "Rate-limit scan"
        }
        for key, label in stage_names.items():
            metrics = benchmark_results[key]
            dsa_time = metrics["dsa_time_seconds"]
            baseline_time = metrics["baseline_time_seconds"]
            speedup = metrics["speedup_factor"]
            if dsa_time is None or baseline_time is None:
                dsa_text = "N/A"
                baseline_text = "N/A"
            else:
                dsa_text = f"{dsa_time:.4f}s"
                baseline_text = f"{baseline_time:.4f}s"
            speedup_text = f"{speedup:.2f}x" if speedup is not None else "N/A"
            print(
                f"  {label:<22} "
                f"{dsa_text:>12} "
                f"{baseline_text:>14} "
                f"{speedup_text:>11}"
            )
            note = metrics.get("note")
            if note:
                print(f"    Note: {note}")
        print()

    def save_audit_report(
        self,
        filepath: str,
        summary_data: Dict[str, Any],
        alerts: List[Dict[str, Any]],
        benchmark_results: Dict[str, Any]
    ) -> None:
        """Write dated JSON and human-readable text versions of the audit report."""
        # Copy inputs before adding presentation fields so callers' data stays unchanged.
        report_metadata = dict(summary_data)
        audit_timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        report_metadata["audit_timestamp_utc"] = audit_timestamp

        report_alerts = []
        for alert in alerts:
            report_alert = dict(alert)
            report_alert["timestamp_utc"] = self._format_timestamp(alert["timestamp"])
            report_alerts.append(report_alert)

        # Keep run metadata, performance results, and security findings in distinct sections.
        report = {
            "metadata": report_metadata,
            "benchmark_comparison": benchmark_results,
            "detected_alerts": report_alerts
        }

        with open(filepath, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=2)
            file.write("\n")

        text_filepath = os.path.splitext(filepath)[0] + ".txt"
        text_lines = [
            "INTRUSION DETECTOR - SECURITY AUDIT REPORT",
            "=" * 48,
            f"Audit date (UTC): {audit_timestamp}",
            "",
            "AUDIT SUMMARY",
            "-" * 48
        ]
        for key, value in report_metadata.items():
            text_lines.append(f"{key.replace('_', ' ').capitalize()}: {value}")

        text_lines.extend(["", "BENCHMARK COMPARISON", "-" * 48])
        for stage, metrics in benchmark_results.items():
            dsa_time = metrics.get("dsa_time_seconds")
            baseline_time = metrics.get("baseline_time_seconds")
            speedup = metrics.get("speedup_factor")
            dsa_text = f"{dsa_time:.6f} seconds" if dsa_time is not None else "N/A"
            baseline_text = (
                f"{baseline_time:.6f} seconds"
                if baseline_time is not None else "N/A"
            )
            speedup_text = f"{speedup:.2f}x" if speedup is not None else "N/A"
            text_lines.append(
                f"{stage.replace('_', ' ').title()}: "
                f"optimized={dsa_text}, baseline={baseline_text}, speedup={speedup_text}"
            )
            if metrics.get("note"):
                text_lines.append(f"  Note: {metrics['note']}")

        text_lines.extend(["", "DETECTED ALERTS", "-" * 48])
        if not report_alerts:
            text_lines.append("No suspicious activity or attacks detected.")
        else:
            for index, alert in enumerate(report_alerts, start=1):
                text_lines.extend([
                    f"Alert #{index}: {alert['type'].replace('_', ' ').title()}",
                    f"  Date/time (UTC): {alert['timestamp_utc']}",
                    f"  Source IP: {alert['ip']}",
                    f"  Details: {alert['detail']}",
                    ""
                ])

        with open(text_filepath, "w", encoding="utf-8") as file:
            file.write("\n".join(text_lines).rstrip() + "\n")

        print(f"  JSON audit report saved to: {os.path.abspath(filepath)}")
        print(f"  Text audit report saved to: {os.path.abspath(text_filepath)}")