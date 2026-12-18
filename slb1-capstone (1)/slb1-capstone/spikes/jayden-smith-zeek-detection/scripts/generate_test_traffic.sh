#!/usr/bin/env bash
# Generates "normal" traffic plus labeled anomalies against YOUR OWN test target,
# and records ground truth so you can score Zeek afterwards.
#
# AUTHORIZED TEST NETWORKS ONLY (your own VMs, or your private Tailscale network).
# Do not point this at the JMU network without written approval. The script refuses
# public IPs.
#
# Run this on the ATTACKER machine (not the one running Zeek). The target machine
# must be running target_server.py. Both machines' clocks must be in sync.
#
# Usage:
#   TARGET=192.168.56.20 ./generate_test_traffic.sh
#   TARGET=192.168.56.20 NORMAL_MINUTES=1 TAIL_MINUTES=1 GAP_SECONDS=15 ./generate_test_traffic.sh   # quick dry run
#
# Needs: curl, ping, nmap, nc (netcat), python3.

set -euo pipefail

TARGET="${TARGET:?Set TARGET to the IP of your test host}"
NORMAL_MINUTES="${NORMAL_MINUTES:-20}"
TAIL_MINUTES="${TAIL_MINUTES:-3}"
GAP_SECONDS="${GAP_SECONDS:-90}"
HTTP_PORT="${HTTP_PORT:-80}"
HTTPS_PORT="${HTTPS_PORT:-8443}"
GROUND_TRUTH="${GROUND_TRUTH:-ground_truth.csv}"

for tool in curl ping nmap nc python3; do
    command -v "$tool" >/dev/null || { echo "Missing tool: $tool"; exit 1; }
done

python3 - "$TARGET" <<'EOF' || { echo "Refusing: $TARGET is not a private/Tailscale address."; exit 1; }
import ipaddress, sys
ip = ipaddress.ip_address(sys.argv[1])
ok = ip.is_private or ip in ipaddress.ip_network("100.64.0.0/10")
sys.exit(0 if ok else 1)
EOF

curl -s -m 5 -o /dev/null "http://$TARGET:$HTTP_PORT/" \
    || { echo "Target web server not reachable on port $HTTP_PORT. Is target_server.py running?"; exit 1; }

echo "ts_start,ts_end,type,description" > "$GROUND_TRUTH"

mark() {  # mark <type> <description> <command...>
    local type="$1" desc="$2"; shift 2
    local start end
    start=$(date +%s)
    "$@" >/dev/null 2>&1 || true
    end=$(date +%s)
    echo "$start,$end,$type,$desc" >> "$GROUND_TRUTH"
    echo "[anomaly] $type ($((end - start))s)"
}

normal_phase() {  # normal_phase <minutes>
    local end=$(( $(date +%s) + $1 * 60 ))
    echo "[normal] generating benign traffic for $1 min"
    while [ "$(date +%s)" -lt "$end" ]; do
        curl -s -m 3 -o /dev/null "http://$TARGET:$HTTP_PORT/" || true
        curl -sk -m 3 -o /dev/null "https://$TARGET:$HTTPS_PORT/" || true
        ping -c 2 -W 1 "$TARGET" >/dev/null || true
        sleep $(( (RANDOM % 4) + 1 ))
    done
}

port_scan()        { nmap -sT -p 1-1000 --max-rate 300 "$TARGET"; }
port_scan_wide()   { nmap -sT -p 1-5000 --max-rate 500 "$TARGET"; }
conn_burst()       { for _ in $(seq 1 200); do nc -z -w1 "$TARGET" 4444; done; }
odd_port_probe()   { for p in 23 2323 5900 8888 31337; do nc -z -w1 "$TARGET" "$p"; done; }
tls_bulk_transfer() { for _ in 1 2 3; do curl -sk -m 120 -o /dev/null "https://$TARGET:$HTTPS_PORT/bigfile.bin"; done; }

normal_phase "$NORMAL_MINUTES"
echo "[normal] done; injecting labeled anomalies with quiet gaps between"

mark port_scan       "nmap TCP connect ports 1-1000"           port_scan;        sleep "$GAP_SECONDS"
mark conn_burst      "200 rapid connects to closed port 4444"  conn_burst;       sleep "$GAP_SECONDS"
mark odd_port_probe  "probe of 5 uncommon ports"               odd_port_probe;   sleep "$GAP_SECONDS"
mark port_scan_wide  "nmap TCP connect ports 1-5000"           port_scan_wide;   sleep "$GAP_SECONDS"
mark tls_bulk        "3x 50 MB transfer over HTTPS"            tls_bulk_transfer; sleep "$GAP_SECONDS"

normal_phase "$TAIL_MINUTES"

echo "Ground truth written to $GROUND_TRUTH"
