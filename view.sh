#!/bin/sh
LOG="/tmp/mnt/USB_LOGS/dnsmasq.log"
LEASES="/var/lib/misc/dnsmasq.leases"

NOISE="in-addr\.arpa|ip6\.arpa|akadns|gvt2\.com|gstatic\.com|cloudfront\.net|amazonaws\.com|push\.apple\.com|aaplimg\.com|ess\.apple\.com|init-p01md\.apple\.com|amazonalexa\.com|api\.amazon\.com|a2z\.com|ring\.com|feed\.fm|asusrouter\.com"

CLEAN=0
if [ "$1" = "clean" ]; then
    CLEAN=1
    shift
fi

if [ "$1" = "live" ]; then
    echo "Watching live queries (Ctrl+C to stop)..."
    tail -f "$LOG" | awk -v clean="$CLEAN" -v noise="$NOISE" '
    /query\[A\]/ && $6 !~ /arpa/ {
        if (clean == 1 && tolower($6) ~ noise) next
        printf "%s %-15s %s\n", $3, $8, $6
    }'
    exit 0
fi

FILTER="${1:-.}"
COUNT="${2:-30}"

awk -v filter="$FILTER" -v clean="$CLEAN" -v noise="$NOISE" '
NR==FNR { name[$3]=$4; next }
/query\[A\]/ && $6 !~ /in-addr\.arpa|ip6\.arpa/ {
    if (clean == 1 && tolower($6) ~ noise) next
    dev = ($8 in name && name[$8] != "*") ? name[$8] : $8
    line = sprintf("%s %s %s %-18s %s", $1, $2, $3, dev, $6)
    if (tolower(line) ~ tolower(filter)) print line
}
' "$LEASES" "$LOG" | tail -n "$COUNT"

