#!/usr/bin/env bash
set -euo pipefail

cleanup() {
    docker compose down
}
trap cleanup EXIT

docker compose down
docker compose up -d --build
docker compose exec -T victim ping -c 1 172.28.0.30
docker compose exec -T server ip neigh flush dev eth0
docker compose exec -T server sh -c \
    'arpwatch -d -i eth0 -f /var/lib/arpwatch/arp.dat >/tmp/arpwatch-smoke.log 2>&1 & echo $! >/tmp/arpwatch-smoke.pid'
docker compose exec -T observer sh -c \
    'tcpdump -i eth0 -U -w /captures/arp-smoke.pcap arp >/tmp/tcpdump-smoke.log 2>&1 & echo $! >/tmp/tcpdump-smoke.pid'
sleep 2
docker compose exec -T server ping -c 1 172.28.0.20
sleep 2
docker compose exec -T server grep -E 'new station|changed ethernet address' /tmp/arpwatch-smoke.log
old_victim_mac="$(docker compose exec -T victim cat /sys/class/net/eth0/address | tr -d '\r')"
docker compose up -d --force-recreate --no-deps victim
sleep 2
victim_mac="$(docker compose exec -T victim cat /sys/class/net/eth0/address | tr -d '\r')"
if [ "$victim_mac" = "$old_victim_mac" ]; then
    echo "Recreated client did not receive a new MAC address." >&2
    exit 1
fi
docker compose exec -T server ip neigh flush dev eth0
docker compose exec -T server ping -c 1 172.28.0.20
sleep 2
docker compose exec -T server grep -E 'changed ethernet address|flip flop' /tmp/arpwatch-smoke.log
docker compose exec -T observer sh -c \
    'kill -INT "$(cat /tmp/tcpdump-smoke.pid)"; sleep 1'
docker compose exec -T observer tcpdump -nn -e -r /captures/arp-smoke.pcap arp |
    grep -F 'tell 172.28.0.30'
server_mac="$(docker compose exec -T server cat /sys/class/net/eth0/address | tr -d '\r')"
docker compose exec -T victim ip neigh replace 172.28.0.30 \
    lladdr "$server_mac" \
    dev eth0 nud permanent
docker compose exec -T server ip neigh replace 172.28.0.20 \
    lladdr "$victim_mac" dev eth0 nud permanent
docker compose exec -T victim ping -c 1 172.28.0.30
docker compose exec -T victim ip -4 neigh show dev eth0 |
    grep -F "172.28.0.30 lladdr $server_mac PERMANENT"
docker compose exec -T server ip -4 neigh show dev eth0 |
    grep -F "172.28.0.20 lladdr $victim_mac PERMANENT"
static_victim_mac="$victim_mac"
docker compose up -d --force-recreate --no-deps victim
sleep 2
new_victim_mac="$(docker compose exec -T victim cat /sys/class/net/eth0/address | tr -d '\r')"
if [ "$new_victim_mac" = "$static_victim_mac" ]; then
    echo "Recreated client did not receive a new MAC address." >&2
    exit 1
fi
if docker compose exec -T victim ping -c 1 -W 1 172.28.0.30; then
    echo "Ping unexpectedly succeeded with the server's stale static ARP entry." >&2
    exit 1
fi
docker compose exec -T server ip -4 neigh show dev eth0 |
    grep -F "172.28.0.20 lladdr $static_victim_mac PERMANENT"
docker compose exec -T server grep -F "old ethernet address: $static_victim_mac" \
    /tmp/arpwatch-smoke.log
docker compose exec -T server grep -F "ethernet address: $new_victim_mac" \
    /tmp/arpwatch-smoke.log
docker compose exec -T server ip neigh replace 172.28.0.20 \
    lladdr "$new_victim_mac" dev eth0 nud permanent
docker compose exec -T server ping -c 1 172.28.0.20
docker compose exec -T server ip -4 neigh show dev eth0 |
    grep -F "172.28.0.20 lladdr $new_victim_mac PERMANENT"

docker compose exec -T victim ip neigh del 172.28.0.30 dev eth0
docker compose exec -T server ip neigh del 172.28.0.20 dev eth0
docker compose exec -T server ping -c 1 172.28.0.20
docker compose exec -T victim ping -c 1 172.28.0.30
docker compose exec -T victim nft add table arp arp_guard
docker compose exec -T victim nft add chain arp arp_guard input \
    '{ type filter hook input priority 0; policy accept; }'
docker compose exec -T victim nft add rule arp arp_guard input \
    arp saddr ip 172.28.0.30 arp saddr ether != "$server_mac" counter drop
docker compose exec -T server nft add table arp arp_guard
docker compose exec -T server nft add chain arp arp_guard input \
    '{ type filter hook input priority 0; policy accept; }'
docker compose exec -T server nft add rule arp arp_guard input \
    arp saddr ip 172.28.0.20 arp saddr ether != "$new_victim_mac" counter drop
docker compose up -d --force-recreate --no-deps victim
sleep 2
filtered_victim_mac="$(docker compose exec -T victim cat /sys/class/net/eth0/address | tr -d '\r')"
if [ "$filtered_victim_mac" = "$new_victim_mac" ]; then
    echo "Recreated client did not receive a new MAC address." >&2
    exit 1
fi
docker compose exec -T server ip neigh flush dev eth0
if docker compose exec -T server ping -c 1 -W 1 172.28.0.20; then
    echo "Ping unexpectedly succeeded with an unapproved client MAC." >&2
    exit 1
fi
docker compose exec -T server nft list chain arp arp_guard input |
    grep -Eq 'counter packets [1-9][0-9]*'
docker compose exec -T server nft flush chain arp arp_guard input
docker compose exec -T server nft add rule arp arp_guard input \
    arp saddr ip 172.28.0.20 arp saddr ether != "$filtered_victim_mac" counter drop
docker compose exec -T server ip neigh flush dev eth0
docker compose exec -T server ping -c 1 172.28.0.20
docker compose exec -T server ip -4 neigh show dev eth0 |
    grep -F "172.28.0.20 lladdr $filtered_victim_mac"
echo "Smoke test ARP, statycznych mapowań i filtra nftables zakończony."
