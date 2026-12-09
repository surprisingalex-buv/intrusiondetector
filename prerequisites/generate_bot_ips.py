"""Generate a JSON file containing the demo's known-bot IP threat feed."""

import json
import random
from pathlib import Path
from typing import Optional


def build_bot_ip_list(output_file: Optional[str] = None, total_ips: int = 5000) -> int:
    """
    Generates a threat intelligence feed of known malicious bot IPs
    for Stage 2 (IPChecker).
    """
    # Fixed IPs for deterministic testing (matches proposal example IP)
    known_bot_ips = {
        "198.51.100.45",
        "198.51.100.99",
        "203.0.113.50",
        "203.0.113.77",
        "192.0.2.14",
        "192.0.2.88",
        "45.33.32.156",
        "185.220.101.1",
        "185.220.101.4",
        "91.240.118.172"
    }

    # Populate remaining entries with realistic non-private botnet IPs
    # Avoids 192.168.x.x, 10.x.x.x, and 172.16.x.x used by normal traffic in log_generator.py
    bot_prefixes = ["45.33", "185.220", "91.240", "103.145", "194.26", "89.248"]

    while len(known_bot_ips) < total_ips:
        prefix = random.choice(bot_prefixes)
        octet3 = random.randint(1, 254)
        octet4 = random.randint(1, 254)
        known_bot_ips.add(f"{prefix}.{octet3}.{octet4}")

    # Create the project-level storage directory for generated feed files.
    storage_dir = Path(__file__).resolve().parent.parent / "storage"
    storage_dir.mkdir(parents=True, exist_ok=True)
    output_path = Path(output_file) if output_file else storage_dir / "bot_ips.json"
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Sort the set for deterministic file output and include its actual item count.
    sorted_ips = sorted(known_bot_ips)
    with output_path.open("w", encoding="utf-8") as f:
        json.dump({"count": len(sorted_ips), "bot_ips": sorted_ips}, f, indent=2)

    return len(sorted_ips)


if __name__ == "__main__":
    # Allow this feed to be regenerated directly from the command line.
    count = build_bot_ip_list(total_ips=5000)
    print(f"Generated {count} malicious bot IPs in storage/bot_ips.json")