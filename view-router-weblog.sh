#!/bin/bash
set -x

ROUTER_IP="${ROUTER_IP:-192.168.1.1}"
ROUTER_PORT="${ROUTER_PORT:-22}"
ROUTER_USER="${ROUTER_USER:-admin}"

if [ $# -eq 0 ]; then
    ARGS="clean"
elif [ "$1" = "raw" ]; then
    shift
    ARGS="$*"
else
    ARGS="$*"
fi

SSH_TTY="-T"

for arg in "$@"; do
    if [[ "$arg" == "live" ]]; then
        SSH_TTY="-t"
        break
    fi
done

ssh "$SSH_TTY" -p "$ROUTER_PORT" \
    "$ROUTER_USER@$ROUTER_IP" \
    "/tmp/mnt/USB_LOGS/view.sh $ARGS"
