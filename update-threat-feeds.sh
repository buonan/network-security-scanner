#!/usr/bin/env bash

set -uo pipefail

cd "$(dirname "$(readlink -f "$0")")" || exit 1

failed=0

download() {
    local name="$1"
    local url="$2"
    local tmp="${name}.download"

    echo "[UPDATE] $name"

    if curl -fsSL \
        --retry 3 \
        --connect-timeout 15 \
        --max-time 300 \
        "$url" -o "$tmp" &&
        [[ -s "$tmp" ]] &&
        ! grep -Eiq '^[[:space:]]*<(html|!doctype)' "$tmp"; then

        mv "$tmp" "$name"
        echo "[OK] $(wc -l < "$name") lines"
    else
        rm -f "$tmp"
        echo "[FAILED] Keeping previous $name"
        failed=1
    fi
}

download hagezi-tif.txt \
  https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif-onlydomains.txt

download hagezi-ips.txt \
  https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/ips/tif.txt

download openphish.txt \
  https://openphish.com/feed.txt

download stevenblack-hosts.txt \
  https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts

download malicious-ips.txt \
  https://lists.blocklist.de/lists/all.txt

download botnet-ips.txt \
  https://sslbl.abuse.ch/blacklist/sslipblacklist.txt

echo
python3 build-threat-db.py || exit 1

exit "$failed"
