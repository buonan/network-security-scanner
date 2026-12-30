#!/usr/bin/env python3

import sys
import re
import ipaddress
from pathlib import Path
from datetime import datetime

BASE = Path(__file__).resolve().parent

print("Loading threat intelligence databases...", file=sys.stderr)

domains = set(
    (BASE / "malicious-domains.txt").read_text().splitlines()
)

ips = set(
    (BASE / "combined-malicious-ips.txt").read_text().splitlines()
)

print(f"Loaded {len(domains):,} domains", file=sys.stderr)
print(f"Loaded {len(ips):,} IP addresses", file=sys.stderr)
print("Monitoring router logs...\n", file=sys.stderr)

RED = "\033[91m"
YELLOW = "\033[93m"
RESET = "\033[0m"

domain_re = re.compile(
    r'(?<![\w.-])(?:[a-zA-Z0-9-]+\.)+'
    r'[a-zA-Z0-9-]{2,63}(?![\w.-])'
)

ip_re = re.compile(
    r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])'
)

def match_domain(host):
    labels = host.lower().rstrip(".").split(".")

    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        if candidate in domains:
            return candidate

    return None

scanned = 0
alerts = 0
show_all = "--all" in sys.argv

for line in sys.stdin:
    line = line.rstrip()
    scanned += 1
    matches = set()

    for host in domain_re.findall(line):
        match = match_domain(host)

        if match:
            matches.add(("DOMAIN", host, match))

    for address in ip_re.findall(line):
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError:
            continue

        if address in ips:
            matches.add(("IP", address, address))

    if matches:
        alerts += 1
        timestamp = datetime.now().isoformat(timespec="seconds")

        print(f"\n{RED}[THREAT ALERT]{RESET} {timestamp}")

        for kind, observed, indicator in sorted(matches):
            print(f"  Type:      {kind}")
            print(f"  Observed:  {observed}")
            print(f"  Indicator: {indicator}")

        print(f"  Router log: {line}", flush=True)

    elif show_all:
        print(line, flush=True)

    if scanned % 1000 == 0:
        print(
            f"{YELLOW}[STATUS] Scanned: {scanned:,} | "
            f"Alert lines: {alerts:,}{RESET}",
            file=sys.stderr,
            flush=True
        )

print(
    f"\nScan complete: {scanned:,} lines, "
    f"{alerts:,} alert lines",
    file=sys.stderr
)
