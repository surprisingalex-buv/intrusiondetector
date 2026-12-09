"""Generate synthetic access logs containing clean traffic and test attacks."""

import random
from typing import Tuple


def create_sample_log_file(
    filepath: str,
    num_records: int = 10000,
    bot_traffic_range: Tuple[int, int] = (2, 8),
    intrusion_range: Tuple[int, int] = (3, 15),
    brute_force_bursts_range: Tuple[int, int] = (1, 4)
) -> None:
    """
    Generates clean background traffic plus a controlled, randomized number of
    bot IP requests, signature intrusion attempts, and brute-force bursts.
    """
    # Separate benign traffic from the reserved demo IPs used to trigger detections.
    normal_ips = ["192.168.1.10", "10.0.0.5", "172.16.0.12", "192.168.1.25"]
    normal_endpoints = ["/index.html", "/about", "/contact", "/api/v1/status", "/products"]
    normal_statuses = [200, 200, 200, 304]

    # Use one time range for all generated records; later shuffling tests sorting.
    lines = []
    base_time = 1697460000

    # 1. Generate clean background traffic
    for _ in range(num_records):
        ip = random.choice(normal_ips)
        ts = base_time + random.randint(0, 3600)
        ep = random.choice(normal_endpoints)
        status = random.choice(normal_statuses)
        lines.append(f'{ip} - - [{ts}] "GET {ep} HTTP/1.1" {status}\n')

    # 2. Randomly inject known bot IP traffic (matches fixed IPs in the prerequisite feed).
    known_bot_ips = [
        "198.51.100.45",
        "198.51.100.99",
        "203.0.113.50",
        "185.220.101.1",
        "91.240.118.172"
    ]
    num_bot_requests = random.randint(*bot_traffic_range)
    for _ in range(num_bot_requests):
        bot_ip = random.choice(known_bot_ips)
        ts = base_time + random.randint(0, 3600)
        ep = random.choice(normal_endpoints)
        lines.append(f'{bot_ip} - - [{ts}] "GET {ep} HTTP/1.1" 200\n')

    # 3. Randomly inject signature-based intrusion attempts (for Stage 3)
    intrusion_templates = [
        "/login.php?user=admin%27--",           # SQL Injection
        "/../../etc/passwd",                    # Path Traversal
        "/search?q=<script>alert(1)</script>",  # XSS
        "/.env",                                # Sensitive File Recon
        "/cgi-bin/shell.php",                   # Webshell Probe
        "/products?id=1%20union%20select%20null"
    ]
    num_intrusions = random.randint(*intrusion_range)
    for _ in range(num_intrusions):
        attacker_ip = f"198.51.100.{random.randint(120, 200)}"
        payload = random.choice(intrusion_templates)
        ts = base_time + random.randint(0, 3600)
        lines.append(f'{attacker_ip} - - [{ts}] "GET {payload} HTTP/1.1" 200\n')

    # 4. Randomly inject brute-force bursts (each burst exceeds 5 failures in 60s)
    num_bursts = random.randint(*brute_force_bursts_range)
    total_brute_alerts_expected = 0

    for b in range(num_bursts):
        brute_ip = f"203.0.113.{10 + b}"
        attack_start = base_time + random.randint(100, 3400)
        attempts_in_burst = random.randint(6, 10)
        total_brute_alerts_expected += (attempts_in_burst - 5)

        for offset in range(attempts_in_burst):
            ts = attack_start + (offset * 4)
            lines.append(f'{brute_ip} - - [{ts}] "POST /login.php HTTP/1.1" 401\n')

    # 5. Inject edge & invalid test cases
    lines.append("\n")
    lines.append("CORRUPTED_LOG_ENTRY_MISSING_FIELDS\n")
    lines.append('999.999.999.999 - - [bad_ts] "GET / HTTP/1.1" 200\n')

    # Randomize input order so the parser's sorting stage is exercised.
    random.shuffle(lines)
    with open(filepath, "w", encoding="utf-8") as f:
        f.writelines(lines)

    print(
        f"[TEST GENERATOR] Injected {num_bot_requests} bot IP requests, "
        f"{num_intrusions} signature attacks, and {num_bursts} brute-force burst(s) "
        f"({total_brute_alerts_expected} expected rate-limit alerts)."
    )