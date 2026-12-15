#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Error: run this script with sudo" >&2
    exit 1
fi

ip netns del vpn_c 2>/dev/null || true
ip netns del vpn_s 2>/dev/null || true

echo "[+] Testbed namespaces removed."