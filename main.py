"""Entrypoint that generates demo data and runs the intrusion-detection audit."""

import time
from log_generator import create_sample_log_file
from log_parser import LogParser
from interface import CLIInterface
from ip_checker import IPChecker
from warning_searcher import WarningSearcher
from rate_limiter import RateLimitFinder
from benchmarker import Benchmarker


def main():
    """Run the full log-analysis, threat-detection, and reporting pipeline."""
    test_file = "sample_access.log"

    # Create reproducible-format input data so the demo can run without an external log.
    create_sample_log_file(
        filepath=test_file,
        num_records=10000,
        bot_traffic_range=(2, 5),
        intrusion_range=(2, 5),
        brute_force_bursts_range=(1, 2)
    )

    # Build the components once and share them with the pipeline and benchmarker.
    ui = CLIInterface()
    parser = LogParser()
    ip_checker = IPChecker(bot_ip_file="bot_ips.json")
    warning_searcher = WarningSearcher(signature_file="signatures.json")
    rate_limiter = RateLimitFinder(max_failures=5, window_seconds=60)
    benchmarker = Benchmarker(
        parser=parser,
        ip_checker=ip_checker,
        warning_searcher=warning_searcher,
        rate_limiter=rate_limiter
    )

    ui.display_header(test_file)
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

    pipeline_start = time.perf_counter()

    # 1. Load raw log lines
    raw_lines = ui.load_log_file(test_file)

    # 2. Extract fields & normalize URLs
    t0 = time.perf_counter()
    parsed_logs, skipped_count = parser.parse_lines(raw_lines)
    parse_duration = time.perf_counter() - t0

    # 3. Chronologically sort logs (Merge Sort)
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

    # 4. Run Threat Scans (Stages 2, 3, and 4)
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

    # 5. Compare optimized stages with straightforward baselines
    benchmark_results = benchmarker.benchmark(parsed_logs)
    ui.display_benchmark_report(benchmark_results)

    # 6. Display Final Incident Report
    detected_alerts = bot_alerts + signature_alerts + rate_limit_alerts
    total_duration = time.perf_counter() - pipeline_start
    ui.display_alerts_summary(detected_alerts, total_duration)
    ui.save_audit_report(
        filepath="audit_report.json",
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
    # Run the audit only when this file is executed directly, not when imported.
    main()