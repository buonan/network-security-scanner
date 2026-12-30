#!/usr/bin/env python3

import sys
import ipaddress
from pathlib import Path
from urllib.parse import urlsplit

BASE = Path(__file__).resolve().parent

domains = set(
    (BASE / "malicious-domains.txt").read_text().splitlines()
)

ips = set(
    (BASE / "combined-malicious-ips.txt").read_text().splitlines()
)

if len(sys.argv) < 2:
    print(f"Usage: {sys.argv[0]} DOMAIN_OR_IP [...]")
    sys.exit(1)

RED = "\033[91m"
GREEN = "\033[92m"
RESET = "\033[0m"

for target in sys.argv[1:]:
    host = target.strip().lower().rstrip(".")

    if "://" in host:
        try:
            host = urlsplit(host).hostname or ""
        except ValueError:
            print(f"[INVALID] {target}")
            continue

    try:
        host = str(ipaddress.ip_address(host))
        match = host if host in ips else None

    except ValueError:
        labels = host.split(".")
        match = next(
            (
                ".".join(labels[i:])
                for i in range(len(labels) - 1)
                if ".".join(labels[i:]) in domains
            ),
            None
        )

    if match:
        print(f"{RED}[THREAT MATCH]{RESET} {target}")
        print(f"  Matched indicator: {match}")
    else:
        print(f"{GREEN}[NO MATCH]{RESET} {target}")
