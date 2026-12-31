#!/bin/bash
set -x

SIZE="${1:-100000}"

./view-router-weblog.sh clean . $SIZE |   python3 -u ./scan-router-logs.py

