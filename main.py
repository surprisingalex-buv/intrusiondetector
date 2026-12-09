"""Entrypoint for generating sample traffic and running the intrusion audit."""

import time
from datetime import datetime, timezone
from pathlib import Path
from log_generator import create_sample_log_file
from interface import CLIInterface
from benchmarker import Benchmarker
from main_module.log_parser import LogParser
from main_module.ip_checker import IPChecker
from main_module.warning_searcher import WarningSearcher
from main_module.rate_limiter import RateLimitFinder


def main():
    """Run log parsing, threat scans, benchmarks, and final report generation."""
    test_file = str(Path("storage") / "sample_access.log")
    run_timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M-%S-%f_UTC")

    # Initialize the interface, parser, and threat feeds used throughout the audit.
    ui = CLIInterface()
    parser = LogParser()
    ip_checker = IPChecker(bot_ip_file="storage/bot_ips.json")
    warning_searcher = WarningSearcher(signature_file="storage/signatures.json")

    ui.display_header(test_file)

    # Stop before generating or processing logs if required threat data is unavailable.
    if not ip_checker.is_loaded or not warning_searcher.is_loaded:
        if not ip_checker.is_loaded:
            ui.display_warning(
                "Bot IP feed unavailable",
                ip_checker.error_message or "The bot IP feed could not be loaded."
            )
        if not warning_searcher.is_loaded:
            ui.display_warning(
                "Signature feed unavailable",
                warning_searcher.error_message or "The signature feed could not be loaded."
            )
        ui.display_warning(
            "Audit stopped",
            "Required threat feeds are unavailable. No log analysis or audit report was generated."
        )
        return

    reports_dir = Path("reports")
    if not reports_dir.exists():
        reports_dir.mkdir()
        print(f"Created reports directory: {reports_dir}")
    json_report_path = reports_dir / f"audit_report_{run_timestamp}.json"

    # Generate synthetic input containing benign traffic and controlled attack examples.
    create_sample_log_file(
        filepath=test_file,
        num_records=10000,
        bot_traffic_range=(2, 5),
        intrusion_range=(2, 5),
        brute_force_bursts_range=(1, 2)
    )

    # Configure the rate-limit detector and share pipeline components with the benchmarker.
    rate_limiter = RateLimitFinder(max_failures=5, window_seconds=60)
    benchmarker = Benchmarker(
        parser=parser,
        ip_checker=ip_checker,
        warning_searcher=warning_searcher,
        rate_limiter=rate_limiter
    )

    pipeline_start = time.perf_counter()

    # 1. Read the generated file as raw lines before parsing.
    raw_lines = ui.load_log_file(test_file)

    # 2. Extract structured fields, normalize endpoints, and measure parsing time.
    t0 = time.perf_counter()
    parsed_logs, skipped_count = parser.parse_lines(raw_lines)
    parse_duration = time.perf_counter() - t0

    # 3. Sort by timestamp so time-window scans process events in chronological order.
    t1 = time.perf_counter()
    sorted_logs = parser.merge_sort_logs(parsed_logs)
    sort_duration = time.perf_counter() - t1

    ui.display_stage1_report(
        total_raw=len(raw_lines),
        valid_entries=sorted_logs,
        skipped=skipped_count,
        parse_time=parse_duration,
        sort_time=sort_duration
    )

    # 4. Run each threat detector independently and capture its elapsed time.
    t2 = time.perf_counter()
    bot_alerts = ip_checker.scan_logs(sorted_logs)
    bot_duration = time.perf_counter() - t2

    t3 = time.perf_counter()
    signature_alerts = warning_searcher.scan_logs(sorted_logs)
    sig_duration = time.perf_counter() - t3

    t4 = time.perf_counter()
    rate_limit_alerts = rate_limiter.scan_logs(sorted_logs)
    rate_limit_duration = time.perf_counter() - t4

    ui.display_detection_progress(
        bot_count=len(bot_alerts),
        bot_time=bot_duration,
        sig_count=len(signature_alerts),
        sig_time=sig_duration,
        brute_count=len(rate_limit_alerts),
        brute_time=rate_limit_duration,
        bot_ip_loaded=ip_checker.is_loaded,
        signatures_loaded=warning_searcher.is_loaded
    )

    # 5. Compare optimized algorithms with simple baselines for the audit metrics.
    benchmark_results = benchmarker.benchmark(parsed_logs)
    ui.display_benchmark_report(benchmark_results)

    # 6. Combine findings, display the incident summary, and persist the audit report.
    detected_alerts = bot_alerts + signature_alerts + rate_limit_alerts
    total_duration = time.perf_counter() - pipeline_start
    ui.display_alerts_summary(detected_alerts, total_duration)
    ui.save_audit_report(
        filepath=str(json_report_path),
        summary_data={
            "target_file": test_file,
            "total_raw_lines": len(raw_lines),
            "valid_parsed_logs": len(parsed_logs),
            "skipped_malformed_lines": skipped_count,
            "total_processing_time_seconds": total_duration
        },
        alerts=detected_alerts,
        benchmark_results=benchmark_results
    )


if __name__ == "__main__":
    # Execute the pipeline only when launched as a script.
    main()