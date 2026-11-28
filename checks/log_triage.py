#!/usr/bin/env python3
"""Basic log triage for failed SSH/auth attempts on self-hosted servers."""

import argparse
import re
from collections import Counter
from pathlib import Path

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FAIL_KEYWORDS = ("failed password", "invalid user", "authentication failure", "401", "403")


def triage_log(log_path: Path, top_n: int = 10) -> None:
    if not log_path.exists():
        print(f"[ERROR] Log file not found: {log_path}")
        return

    ip_counts: Counter[str] = Counter()
    matched_lines = 0

    with log_path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            low = line.lower()
            if any(k in low for k in FAIL_KEYWORDS):
                matched_lines += 1
                for ip in IPV4_RE.findall(line):
                    ip_counts[ip] += 1

    print(f"=== Log Triage: {log_path} ===")
    print(f"Matched auth/access warning lines: {matched_lines}")
    print(f"\nTop {top_n} source IPs in matched lines:")
    for ip, count in ip_counts.most_common(top_n):
        print(f"  - {ip}: {count}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Triage authentication/access logs")
    parser.add_argument("logfile", type=Path, help="Path to log file (e.g., /var/log/auth.log)")
    parser.add_argument("--top", type=int, default=10, help="Number of top IPs to show")
    args = parser.parse_args()
    triage_log(args.logfile, args.top)


if __name__ == "__main__":
    main()
