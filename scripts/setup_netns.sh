#!/usr/bin/env bash
set -euo pipefail

NS_CLIENT="vpn_c"
NS_SERVER="vpn_s"
VETH_CLIENT="veth_c"
VETH_SERVER="veth_s"
IP_CLIENT="192.168.100.1/24"
IP_SERVER="192.168.100.2/24"

if [[ $EUID -ne 0 ]]; then
    echo "Error: run this script with sudo" >&2
    exit 1
fi

echo "[*] Cleaning up previous namespaces if present..."
ip netns del "${NS_CLIENT}" 2>/dev/null || true
ip netns del "${NS_SERVER}" 2>/dev/null || true

echo "[*] Creating namespaces ${NS_CLIENT} and ${NS_SERVER}..."
ip netns add "${NS_CLIENT}"
ip netns add "${NS_SERVER}"

echo "[*] Creating veth pair ${VETH_CLIENT} <-> ${VETH_SERVER}..."
ip link add "${VETH_CLIENT}" type veth peer name "${VETH_SERVER}"
ip link set "${VETH_CLIENT}" netns "${NS_CLIENT}"
ip link set "${VETH_SERVER}" netns "${NS_SERVER}"

echo "[*] Configuring interfaces..."
ip netns exec "${NS_CLIENT}" ip link set lo up
ip netns exec "${NS_CLIENT}" ip addr add "${IP_CLIENT}" dev "${VETH_CLIENT}"
ip netns exec "${NS_CLIENT}" ip link set "${VETH_CLIENT}" up

ip netns exec "${NS_SERVER}" ip link set lo up
ip netns exec "${NS_SERVER}" ip addr add "${IP_SERVER}" dev "${VETH_SERVER}"
ip netns exec "${NS_SERVER}" ip link set "${VETH_SERVER}" up

echo "[*] Verifying underlay connectivity..."
ip netns exec "${NS_CLIENT}" ping -c 2 -W 1 192.168.100.2 >/dev/null

echo "[+] Testbed ready:"
echo "    Client namespace: ${NS_CLIENT} (underlay: 192.168.100.1)"
echo "    Server namespace: ${NS_SERVER} (underlay: 192.168.100.2)"