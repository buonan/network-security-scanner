#!/usr/bin/env python3

from pathlib import Path
from urllib.parse import urlsplit
import ipaddress
import re

BASE = Path(__file__).resolve().parent

domains = set()
ips = set()

domain_feeds = [
    "hagezi-tif.txt",
    "openphish.txt",
]

ip_feeds = [
    "malicious-ips.txt",
    "botnet-ips.txt",
    "hagezi-ips.txt",
]

domain_pattern = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
)

def read_feed(filename):
    path = BASE / filename

    if not path.is_file():
        print(f"[WARNING] Missing feed: {filename}")
        return

    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip().lower()

            if not line or line.startswith(("#", "!", ";")):
                continue

            yield line

def add_entry(value):
    value = value.strip().rstrip(".")

    if value.startswith("*."):
        value = value[2:]

    try:
        ips.add(str(ipaddress.ip_address(value)))
        return True
    except ValueError:
        pass

    if len(value) <= 253 and domain_pattern.fullmatch(value):
        domains.add(value)
        return True

    return False

print("=== Processing domain feeds ===")

for filename in domain_feeds:
    count = 0

    for line in read_feed(filename):
        if "://" in line:
            try:
                line = urlsplit(line).hostname or ""
            except ValueError:
                continue

        if add_entry(line):
            count += 1

    print(f"{filename:25} {count:>10,} valid entries")

print("\n=== Processing IP feeds ===")

for filename in ip_feeds:
    count = 0

    for line in read_feed(filename):
        try:
            ips.add(str(ipaddress.ip_address(line)))
            count += 1
        except ValueError:
            continue

    print(f"{filename:25} {count:>10,} valid entries")

def save_database(filename, entries):
    if not entries:
        print(f"[WARNING] No entries for {filename}")
        return

    path = BASE / filename
    temp = path.with_suffix(".tmp")

    temp.write_text(
        "\n".join(sorted(entries)) + "\n",
        encoding="utf-8"
    )

    temp.replace(path)

save_database("malicious-domains.txt", domains)
save_database("combined-malicious-ips.txt", ips)

print("\n=== Threat Database Summary ===")
print(f"Unique domains:    {len(domains):>12,}")
print(f"Unique IPs:        {len(ips):>12,}")
print(f"Total indicators:  {len(domains) + len(ips):>12,}")
print("\nDatabase build complete.")
