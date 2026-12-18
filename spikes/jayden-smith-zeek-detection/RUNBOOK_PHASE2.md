# Phase 2 runbook: host log (FR-09) as a second signal

**Question:** a bulk TLS transfer by an attacker looks the same as a legitimate one in conn.log
and ssl.log (bytes, duration, timing, TLS fields). Does adding the target's own web/auth log
separate them?

**Time:** about 75 minutes including setup. Same VMs as before: pc1 = target (192.168.56.20, Zeek,
Postgres, target_server), pc2 = attacker (192.168.56.10). Use a NEW run folder so phase 1 results stay untouched.

Copy the new/changed files to the VMs first: `target_server.py` (CHANGED: replace the old one on pc1),
`schema_host.sql`, `host_to_postgres.py`, `detect_host.sql`, `evaluate_phase2.py`, `compare_tls.py` (pc1);
`generate_phase2.sh` (pc2).

## 0. Save phase 1 first (pc1)
```bash
cd ~/spike
mkdir -p phase1_backup && cp ground_truth_full.csv flags.csv notice_detections.log phase1_backup/
psql "$PGDSN" -c "SELECT count(*) FROM traffic_event;"      # note it (7190 for the phase 1 run)
```
Phase 2 scores a separate ground truth, so start from empty tables:
```bash
psql "$PGDSN" -c "TRUNCATE traffic_event, zeek_notice;"
psql "$PGDSN" -f schema_host.sql
rm -f host_access.log
```
(Only truncate after you have saved your phase 1 screenshots and flags.csv.)

## 1. Second IP on the attacker (pc2)
```bash
ip -br addr                                   # note the host-only interface, e.g. ens33
sudo ip addr add 192.168.56.11/24 dev ens33   # use your interface name
ip -br addr                                   # 192.168.56.11 should be listed
```
This is the "legitimate backup server". It disappears at reboot.

## 2. Start everything on pc1 (four terminals, in ~/spike, with PGDSN exported in each)
1. Zeek:   `mkdir -p run3 && cd run3 && sudo zeek -C -i ens33 ../local-spike.zeek`  (same command you used for run2)
2. Zeek collector:  `export ZEEK_LOG_DIR=$HOME/spike/run3; python3 zeek_to_postgres.py`
3. Target:  `sudo python3 target_server.py`    (new version; it now also writes host_access.log)
4. Host collector:  `export HOST_LOG=$HOME/spike/host_access.log; python3 host_to_postgres.py`

Check it works, from pc2:
```bash
curl -sk -u backup:backup-pass -o /dev/null -w '%{http_code}\n' https://192.168.56.20:8443/secure/index.html   # 200
curl -sk -u backup:wrong       -o /dev/null -w '%{http_code}\n' https://192.168.56.20:8443/secure/index.html   # 401
```
Then on pc1: `tail -2 host_access.log` shows both requests, and
`psql "$PGDSN" -c "SELECT status, username FROM host_event ORDER BY ts DESC LIMIT 2;"` shows them in the database.

## 3. Run the test (pc2)
```bash
cd ~/spike
TARGET=192.168.56.20 BENIGN_SRC=192.168.56.11 ./generate_phase2.sh
```
About 17 minutes (5 normal + 5 events with 90 s gaps + 2 tail). Do not let the VMs lock/sleep.
When it finishes it writes `ground_truth_phase2.csv`. Print it and screenshot it (`cat ground_truth_phase2.csv`).
Copy it to pc1 (same way as before).

## 4. Stop and score (pc1)
Wait 60 seconds, then Ctrl-C Zeek (terminal 1), then the two collectors.
```bash
cd ~/spike
psql "$PGDSN" -c "SELECT count(*) FROM traffic_event;" -c "SELECT count(*) FROM host_event;"
wc -l run3/conn.log host_access.log          # both counts should match the tables
psql "$PGDSN" -A -t -F, -f detect_thresholds.sql -o flags_meta.csv
psql "$PGDSN" -A -t -F, -f detect_host.sql       -o flags_host.csv
python3 evaluate_phase2.py ground_truth_phase2.csv flags_meta.csv flags_host.csv
python3 compare_tls.py ground_truth_phase2.csv run3
```
(`run3` is root-owned because Zeek ran with sudo; reading is fine.)

## Screenshots for the report
1. `cat ground_truth_phase2.csv`
2. `python3 compare_tls.py ...` output: benign and malicious bulk transfers look the same (bytes, duration, TLS version, cipher)
3. `python3 evaluate_phase2.py ...` output (the A vs B table)
4. the row-count / `wc -l` check
5. `head -3 host_access.log` showing the log format; optionally `grep ' 401' ... | head`

## What to expect (and what would be suspicious)
- Detector A (metadata only) flags every big transfer: the attack AND the three benign events. Expected.
- Detector B flags the exfil attempt and the brute force and none of the benign events. If a benign event is flagged, check the source IP in flags_host.csv: failed logins from 192.168.56.11 would mean the typo rate or alias setup is off.
- If bruteforce_only is NOT caught: check `SELECT count(*) FROM host_event WHERE status=401;` (expect about 75+).
- If nothing from host_event: the host collector was not running or HOST_LOG pointed at the wrong file.
- Report whatever comes out. Do not edit thresholds after seeing results without saying so.

## How to describe it honestly
- Both the attack pattern (many failed logins, then a bulk transfer) and the benign clients are ones WE designed, and the rule thresholds (10 failures a minute, 5 in 15 minutes) were set by us before the run. This shows the second signal CAN separate the cases; it does not show how often real attackers or real backups look like this.
- Policy B ignores a big transfer with no failed logins before it. An attacker who already holds valid credentials would be missed. That is the price of cutting the benign false alarms.
- Host signal here = a web server access log written by our own test server. A real deployment would read authentication and system logs (for example sshd or Windows event logs); that is future work.
- Five events, one run.
