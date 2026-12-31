#!/bin/bash

./view-router-weblog.sh | \
  python3 -u ~/security/threat-feeds/scan-router-logs.py
