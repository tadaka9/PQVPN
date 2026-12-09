#!/bin/bash
# usage: run2.sh <binary> <one_way_us> <loss> <up|down> [secs]
bin=$1; delay=$2; loss=$3; dir=$4; secs=${5:-6}
ip netns del c 2>/dev/null; pkill -x harness_orig; pkill -x harness_work; pkill -f "tput.py server"; sleep 0.3
ip link set lo up
ip addr add 198.51.100.1/32 dev lo 2>/dev/null
ip netns add c
./$bin tlab "$delay" "$loss" > /tmp/harness.log 2>&1 &
H=$!
sleep 0.4
ip link set tlab netns c
ip netns exec c ip link set lo up
ip netns exec c ip addr add 10.8.0.2/24 dev tlab
ip netns exec c ip link set tlab up mtu 1380
ip netns exec c ip route add default dev tlab
[ -n "$CC" ] && ip netns exec c sysctl -qw net.ipv4.tcp_congestion_control=$CC
[ -n "$WMEM" ] && ip netns exec c sysctl -qw net.ipv4.tcp_wmem="4096 16384 $WMEM" net.ipv4.tcp_rmem="4096 131072 $WMEM"
(sleep 0.9; ip netns exec c timeout $((secs+3)) tcpdump -ni tlab -s 96 -w /tmp/cap.pcap tcp port 5300 >/dev/null 2>&1) &
python3 tput.py server "$secs" > /tmp/server.log 2>&1 &
S=$!
sleep 0.4
(sleep 5; ip netns exec c ss -tin dst 198.51.100.1 > /tmp/ss_mid.txt) &
ip netns exec c timeout $((secs+25)) python3 tput.py "$dir" "$secs"
sleep 0.5
cat /tmp/server.log
ip netns exec c ss -tin dst 198.51.100.1 2>/dev/null | grep -o "retrans:[0-9/]*" | head -1
kill $H $S 2>/dev/null; wait $H $S 2>/dev/null
grep -E "reset|overflow|dropping|full" /tmp/harness.log | sort | uniq -c | head -5
tail -1 /tmp/harness.log
ip netns del c
