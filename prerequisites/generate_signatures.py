"""Build the JSON signature feed used by the URL payload scanner."""

import json
from pathlib import Path
from typing import Optional


def build_signature_repository(output_file: Optional[str] = None) -> int:
    """Combine representative and generated attack patterns into a sorted feed."""
    # 1. Core high-confidence exploit signatures (lowercase & URL-decoded)
    core_signatures = [
        # SQL Injection (SQLi)
        "' or 1=1", "' or '1'='1", "\" or \"1\"=\"1", "admin'--", "admin' #",
        "union select", "union all select", "select * from", "drop table",
        "insert into", "delete from", "update set", "information_schema",
        "sleep(5)", "sleep(10)", "waitfor delay", "benchmark(", "pg_sleep(",
        "having 1=1", "order by 10", "' and 1=1--", "' and 1=2--",
        # Path Traversal & Local File Inclusion (LFI)
        "../", "..\\", "/etc/passwd", "/etc/shadow", "/etc/hosts",
        "/proc/self/environ", "/var/log/auth.log", "windows/win.ini",
        "windows/system32", "boot.ini", "....//", "..;/",
        # Cross-Site Scripting (XSS)
        "<script>", "</script>", "javascript:", "onerror=", "onload=",
        "onmouseover=", "onfocus=", "alert(", "prompt(", "confirm(",
        "document.cookie", "document.location", "<img src=x", "<svg/onload=",
        # OS Command Injection (RCE)
        "; ls", "; cat ", "; pwd", "; id", "| whoami", "| netstat",
        "&& whoami", "&& id", "$(whoami)", "$(cat ", "`id`", "`whoami`",
        "/bin/sh", "/bin/bash", "cmd.exe", "powershell -e",
        # Sensitive Files & Recon
        "/.env", "/.git/config", "/.git/head", "/.htaccess", "/.htpasswd",
        "/wp-config.php", "/wp-admin/setup-config.php", "/phpmyadmin",
        "/backup.sql", "/database.sql", "/dump.sql", "/backup.zip",
        "/server-status", "/actuator/env", "/actuator/health"
    ]

    # 2. Parameter + attack payload combinations (10 * 14 = 140 patterns)
    vuln_params = ["id=", "user=", "username=", "q=", "search=", "page=", "file=", "path=", "url=", "redirect="]
    sqli_tails = ["' or 1=1--", "' union select null--", "1' order by 1--", "'; drop table users--", "' and sleep(5)--"]
    lfi_tails = ["../../etc/passwd", "../../../etc/shadow", "../../../../windows/win.ini", "../.env", "../../.git/config"]
    xss_tails = ["<script>alert(1)</script>", "\"><svg/onload=alert(1)>", "javascript:alert(1)", "' onmouseover='alert(1)"]

    # 3. Sensitive directory + exposed file permutations (10 * 10 * 2 = 200 patterns)
    sensitive_dirs = ["/admin", "/backup", "/config", "/db", "/private", "/secret", "/internal", "/test", "/dev", "/staging"]
    sensitive_files = [".env", ".bak", ".old", ".sql", ".tar.gz", ".zip", ".log", ".conf", ".ini", ".swp"]

    # 4. Common CMS / CVE webshell endpoints (12 * 13 = 156 patterns)
    cms_paths = [
        "/wp-content/uploads/", "/wp-includes/", "/xmlrpc.php", "/cgi-bin/",
        "/vendor/phpunit/", "/solr/admin/", "/jenkins/script", "/manager/html",
        "/struts2-showcase/", "/axis2/axis2-admin/", "/jmx-console/", "/web-console/"
    ]
    exploit_suffixes = [
        "shell.php", "cmd.php", "c99.php", "r57.php", "backdoor.php",
        "eval-stdin.php", "upload.php", "webshell.jsp", "exploit.py",
        "test.cgi", "status.cgi", "admin.cgi", "setup.cgi"
    ]

    # A set deduplicates overlaps between the hand-picked and generated patterns.
    patterns = set(core_signatures)

    for param in vuln_params:
        for tail in (sqli_tails + lfi_tails + xss_tails):
            patterns.add(f"{param}{tail}")

    for directory in sensitive_dirs:
        for ext in sensitive_files:
            patterns.add(f"{directory}/data{ext}")
            patterns.add(f"{directory}/config{ext}")

    for path in cms_paths:
        for suffix in exploit_suffixes:
            patterns.add(f"{path}{suffix}")

    # Create the project-level storage directory for generated feed files.
    storage_dir = Path(__file__).resolve().parent.parent / "storage"
    storage_dir.mkdir(parents=True, exist_ok=True)
    output_path = Path(output_file) if output_file else storage_dir / "signatures.json"
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Stable ordering makes the generated feed easier to inspect and compare.
    sorted_patterns = sorted(patterns)
    with output_path.open("w", encoding="utf-8") as f:
        json.dump({"count": len(sorted_patterns), "signatures": sorted_patterns}, f, indent=2)

    return len(sorted_patterns)


if __name__ == "__main__":
    # Allow the signature feed to be regenerated directly from the command line.
    total = build_signature_repository()
    print(f"Generated {total} malicious patterns in storage/signatures.json")