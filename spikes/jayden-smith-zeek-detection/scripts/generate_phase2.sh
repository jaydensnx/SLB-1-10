#!/usr/bin/env bash
# Phase 2 traffic: benign AND malicious bulk HTTPS transfers, so the host log (FR-09)
# can be tested as a second signal. Run on the ATTACKER VM. Your own VMs only.
#
# Needs a second IP on this VM to act as the legitimate backup client:
#   ip -br addr                                   # find the host-only interface (e.g. ens33)
#   sudo ip addr add 192.168.56.11/24 dev ens33   # alias; disappears on reboot
#
# Usage:
#   TARGET=192.168.56.20 BENIGN_SRC=192.168.56.11 ./generate_phase2.sh
#   (quick dry run: NORMAL_MINUTES=1 TAIL_MINUTES=1 GAP_SECONDS=20)
#
# Needs target_server.py (new version) running on the target. Needs: curl, ip, python3.

set -euo pipefail

TARGET="${TARGET:?Set TARGET to the IP of your test host}"
BENIGN_SRC="${BENIGN_SRC:?Set BENIGN_SRC to the second IP on this VM (the legitimate backup client)}"
NORMAL_MINUTES="${NORMAL_MINUTES:-5}"
TAIL_MINUTES="${TAIL_MINUTES:-2}"
GAP_SECONDS="${GAP_SECONDS:-90}"
HTTPS_PORT="${HTTPS_PORT:-8443}"
GROUND_TRUTH="${GROUND_TRUTH:-ground_truth_phase2.csv}"
BASE="https://$TARGET:$HTTPS_PORT"

for tool in curl ip python3; do
    command -v "$tool" >/dev/null || { echo "Missing tool: $tool"; exit 1; }
done

python3 - "$TARGET" <<'PY' || { echo "Refusing: $TARGET is not a private/Tailscale address."; exit 1; }
import ipaddress, sys
ip = ipaddress.ip_address(sys.argv[1])
sys.exit(0 if ip.is_private or ip in ipaddress.ip_network("100.64.0.0/10") else 1)
PY

ip -o addr show | grep -q " $BENIGN_SRC/" \
    || { echo "$BENIGN_SRC is not an address on this VM. Add it with: sudo ip addr add $BENIGN_SRC/24 dev <interface>"; exit 1; }

code=$(curl -sk -m 5 -o /dev/null -w '%{http_code}' -u backup:backup-pass "$BASE/secure/index.html" || true)
[ "$code" = "200" ] || { echo "Target did not answer 200 for the authenticated page (got $code). Is the NEW target_server.py running?"; exit 1; }

echo "ts_start,ts_end,type,expected,description" > "$GROUND_TRUTH"

mark() {  # mark <type> <anomaly|benign> <description> <command...>
    local type="$1" expected="$2" desc="$3"; shift 3
    local start end
    start=$(date +%s)
    "$@" >/dev/null 2>&1 || true
    end=$(date +%s)
    echo "$start,$end,$type,$expected,$desc" >> "$GROUND_TRUTH"
    echo "[$expected] $type ($((end - start))s)"
}

normal_phase() {  # light traffic, with an occasional mistyped password (one 401 is normal)
    local end=$(( $(date +%s) + $1 * 60 )) n=0
    echo "[normal] benign traffic for $1 min"
    while [ "$(date +%s)" -lt "$end" ]; do
        curl -sk -m 3 -o /dev/null "$BASE/" || true
        curl -sk -m 3 -o /dev/null -u backup:backup-pass "$BASE/secure/index.html" || true
        n=$((n + 1))
        # one mistyped password every ~4 minutes from the legitimate client (well under the rule threshold)
        if [ $((n % 100)) -eq 0 ]; then curl -sk -m 3 --interface "$BENIGN_SRC" -o /dev/null -u backup:typo "$BASE/secure/index.html" || true; fi
        sleep $(( (RANDOM % 4) + 1 ))
    done
}

# Benign bulk transfers come from BENIGN_SRC (a different host from the attacker)
benign_backup() { for _ in 1 2 3; do curl -sk -m 120 --interface "$BENIGN_SRC" -o /dev/null -u backup:backup-pass "$BASE/secure/bigfile.bin"; done; }
benign_update() { curl -sk -m 120 --interface "$BENIGN_SRC" -o /dev/null "$BASE/bigfile.bin"; }

# Attacker (this VM's normal IP): guess passwords, then pull the big file with the right one
WORDS="123456 password letmein qwerty admin welcome Passw0rd dragon monkey sunshine iloveyou trustno1 master shadow hunter2 summer2025 Winter2026 Spring2026 changeme root toor test1234 abc123 admin123 company1"
guess() { for pw in $WORDS; do curl -sk -m 3 -o /dev/null -u "admin:$pw" "$BASE/secure/index.html" || true; done; }
exfil_after_bruteforce() {
    guess
    for _ in 1 2 3; do curl -sk -m 120 -o /dev/null -u 'admin:Summer2026!' "$BASE/secure/bigfile.bin"; done
}
bruteforce_only() { for _ in 1 2; do guess; done; }

normal_phase "$NORMAL_MINUTES"
echo "[normal] done; running labeled events with quiet gaps between"

mark benign_backup          benign  "legitimate backup client: 3x 50 MB over HTTPS with correct login"  benign_backup;          sleep "$GAP_SECONDS"
mark exfil_after_bruteforce anomaly "25 wrong passwords then login then 3x 50 MB over HTTPS"            exfil_after_bruteforce; sleep "$GAP_SECONDS"
mark benign_update          benign  "legitimate client: one 50 MB public download over HTTPS"            benign_update;          sleep "$GAP_SECONDS"
mark bruteforce_only        anomaly "50 wrong login attempts and no transfer"                            bruteforce_only;        sleep "$GAP_SECONDS"
mark benign_backup          benign  "second legitimate backup: 3x 50 MB over HTTPS"                      benign_backup;          sleep "$GAP_SECONDS"

normal_phase "$TAIL_MINUTES"
echo "Ground truth written to $GROUND_TRUTH"
