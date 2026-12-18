# Zeek technical spike: step-by-step runbook

Team 10 (SLB-1) · IT 444 · spike deliverable due **Friday, November 13**

## 0. What this spike answers

The risk you are testing: can Zeek act as the telemetry collector for the system (FR-08, FR-10, FR-12)?

Three questions, and the numbers that answer them:

1. **How much does Zeek catch on its own?** Count how many of the 5 injected anomalies appear in `notice.log`, and how many notices fire outside the injected windows (false positives).
2. **How much more do simple threshold rules catch?** Run the SQL rules in `detect_thresholds.sql` over the data in Postgres. The anomalies they add are the work the detection layer must do before any LLM is involved.
3. **Does the data reach Postgres in a usable shape?** Compare `conn.log` line count to rows stored, check collector lag, and check how big the data is for an LLM (this settles the argument about feeding raw logs to a model).

Done means: one clean full run, scored, plus a short write-up (section 9).

## 1. Rules

- **Authorized networks only.** Use your own VMs on a host-only/internal network, or your private Tailscale network. Do not run any scan on the JMU network without written approval from your advisor or the system administrators. The generator refuses public IP addresses, but it cannot stop you from scanning a lab network you have no permission to use.
- If you borrow department hardware, tell the sysadmins what you are running.

## 2. What you need

| Item | Details |
|---|---|
| Two machines (VMs are fine) | **Target/sensor**: Ubuntu 22.04 or 24.04, 2 CPUs, 4 GB RAM, 30 GB disk. Runs Zeek, Postgres, the collector and the test web server. **Attacker**: any Linux with `nmap`, `netcat-openbsd`, `curl`, `python3`. |
| A shared network | Option A (recommended): VirtualBox or VMware **host-only** or **internal** network, both VMs on it. Option B: both machines on your private Tailscale network. |
| The kit | The files from this runbook's zip: `schema.sql`, `zeek_to_postgres.py`, `target_server.py`, `generate_test_traffic.sh`, `evaluate_spike.py`, `detect_thresholds.sql`, `make_sample_logs.py`. Put them in `~/spike` on both machines. |

Example addresses used below: target `192.168.56.20`, attacker `192.168.56.10`. Use your own.

## 3. Schedule

| Date | Goal |
|---|---|
| Fri Nov 6 | Steps 1–4: VMs, installs, database, smoke test with fake logs |
| Sat–Sun Nov 7–8 | Steps 5–6: Zeek running, dry run, full run |
| **Mon Nov 9** | Internal checkpoint (matches risk 4 in your register): one full run scored |
| Tue–Wed Nov 10–11 | Step 8 tuning if needed, second run, write-up |
| Thu Nov 12 | Buffer and teammate review |
| Fri Nov 13 | Submit |

## 4. Steps

### Step 1. Build the network (15–30 min)

1. Create two VMs. Give both a network adapter on the same host-only or internal network. Keep a second NAT adapter on the target only if you need internet for installs, then remember it is not the monitored interface.
2. Assign static IPs (or note the DHCP ones). From the attacker: `ping -c 3 192.168.56.20` must work.
3. **Check the clocks.** Scoring matches timestamps across the two machines. On both, run `date +%s`. The numbers must be within about 2 seconds. If not: `sudo timedatectl set-ntp true`, or set the time manually.
4. If the target runs a firewall (`sudo ufw status`), allow your test network: `sudo ufw allow from 192.168.56.0/24`.

### Step 2. Install software on the target (20 min)

```bash
sudo apt update
sudo apt install -y postgresql python3-psycopg2 openssl curl
```

Install Zeek using the current instructions at https://docs.zeek.org/en/current/install.html (the Ubuntu packages from the openSUSE build service are the easiest). It installs to `/opt/zeek`. Then:

```bash
export PATH=/opt/zeek/bin:$PATH      # add to ~/.bashrc
zeek --version
```

I could not test the Zeek install here, so use the official page, not memory, if a command fails.

On the **attacker**:

```bash
sudo apt install -y nmap netcat-openbsd curl python3
```

### Step 3. Create the database (5 min, on the target)

```bash
sudo -u postgres createuser --pwprompt spike        # choose a password
sudo -u postgres createdb -O spike cve_spike
export PGDSN="dbname=cve_spike user=spike password=YOURPASSWORD host=localhost"
psql "$PGDSN" -f ~/spike/schema.sql
psql "$PGDSN" -c "\dt"                              # expect traffic_event and zeek_notice
```

Keep `PGDSN` exported in every terminal you use below.

### Step 4. Smoke test with fake logs (10 min, on the target)

This proves the collector, the SQL rules and the scorer work **before** Zeek is involved. The data is fake, so never report these numbers.

```bash
cd ~/spike
python3 make_sample_logs.py ./sample_logs
ZEEK_LOG_DIR=./sample_logs python3 zeek_to_postgres.py --once
psql "$PGDSN" -At -c "select count(*) from traffic_event"     # expect 1950
psql "$PGDSN" -At -c "select count(*) from zeek_notice"       # expect 1
psql "$PGDSN" -A -t -F, -f detect_thresholds.sql -o flags.csv
python3 evaluate_spike.py sample_logs/ground_truth.csv sample_logs/notice.log --flags flags.csv
```

Expected: "Zeek notice.log alone" 1/4 and "SQL threshold rules alone" 4/4, both with 0 false positives. Those results come from data I wrote, and I tested this exact sequence on my side against a local Postgres. I had to substitute a small stand-in for the `psycopg2` library, because PyPI was unreachable here. If this step fails on your machine with a database error, that is the one part I could not check, so send me the error.

Then clear the tables:

```bash
psql "$PGDSN" -c "TRUNCATE traffic_event, zeek_notice RESTART IDENTITY"
rm -rf sample_logs flags.csv
```

### Step 5. Start Zeek and the target services (20 min, on the target)

1. Find the interface on your test network: `ip -br addr` (for example `enp0s8`, or `tailscale0` for Tailscale).
2. Make a **new folder for every run** (Zeek writes logs into the current directory):

```bash
mkdir -p ~/spike/run1 && cd ~/spike/run1
cat > local-spike.zeek <<'EOF'
@load misc/scan
@load policy/tuning/json-logs
redef Site::local_nets += { 192.168.56.0/24 };
# Tailscale only: redef Site::local_nets += { 100.64.0.0/10 };
EOF
```

3. **Terminal 1, Zeek:**

```bash
cd ~/spike/run1
sudo /opt/zeek/bin/zeek -i enp0s8 -C local local-spike.zeek
```

`-C` matters: virtual NICs often produce bad checksums and Zeek silently ignores those packets without it.

4. **Terminal 2, test web server:**

```bash
cd ~/spike
sudo python3 target_server.py        # HTTP on 80, HTTPS on 8443; creates a 50 MB test file
```

5. **Terminal 3, collector:**

```bash
cd ~/spike
export ZEEK_LOG_DIR=$HOME/spike/run1
python3 zeek_to_postgres.py
```

6. Check Zeek sees traffic. From the attacker run `curl http://192.168.56.20/` a few times. Back on the target, `head -3 ~/spike/run1/conn.log` should show JSON lines with `id.orig_h`, `id.resp_p` and so on. Zeek writes a connection only when it ends, and buffers writes, so allow up to a minute. If it stays empty, see Troubleshooting.

### Step 6. Dry run, then the full run (attacker)

Copy `generate_test_traffic.sh` to the attacker.

**Dry run (about 5 minutes):**

```bash
chmod +x generate_test_traffic.sh
TARGET=192.168.56.20 NORMAL_MINUTES=1 TAIL_MINUTES=1 GAP_SECONDS=15 ./generate_test_traffic.sh
```

It writes `ground_truth.csv`. Copy it to the target (`scp ground_truth.csv user@192.168.56.20:~/spike/`) and score it:

```bash
cd ~/spike
psql "$PGDSN" -A -t -F, -f detect_thresholds.sql -o flags.csv
python3 evaluate_spike.py ground_truth.csv run1/notice.log --flags flags.csv
```

If every anomaly shows as missed by **all** methods and everything is a false positive, your clocks disagree (Step 1.3) or the collector is not running. Fix that before the full run.

**Full run (about 35 minutes).** Stop Zeek (Ctrl-C in terminal 1), start a fresh run folder `run2` (repeat Step 5.2 and 5.3), restart the collector pointing at `run2` after truncating the tables:

```bash
psql "$PGDSN" -c "TRUNCATE traffic_event, zeek_notice RESTART IDENTITY"
```

Then on the attacker:

```bash
TARGET=192.168.56.20 ./generate_test_traffic.sh
```

During this run do not browse, update, or SSH between the machines. Any unlabeled traffic is counted as a false positive. Use the VM console, not SSH, to watch things.

### Step 7. Stop and collect

1. When the generator prints "Ground truth written", wait 2 minutes, then Ctrl-C Zeek (this flushes the logs).
2. Run the collector once more to pick up the tail: `ZEEK_LOG_DIR=$HOME/spike/run2 python3 zeek_to_postgres.py --once`
3. Copy `ground_truth.csv` from the attacker to `~/spike/` on the target.

### Step 8. Score and gather the numbers

```bash
cd ~/spike
psql "$PGDSN" -A -t -F, -f detect_thresholds.sql -o flags.csv
python3 evaluate_spike.py ground_truth.csv run2/notice.log --flags flags.csv
```

Record these for the write-up:

| Number | How to get it |
|---|---|
| Zeek alone: anomalies caught of 5 | evaluator, first section |
| Zeek alone: false positives | evaluator, first section |
| SQL rules: caught and false positives | evaluator, second section |
| Combined: caught and false positives | evaluator, third section |
| Ingestion completeness | `wc -l run2/conn.log` vs `psql "$PGDSN" -At -c "select count(*) from traffic_event"` (they should match) |
| Collector lag | `psql "$PGDSN" -c "select avg(ingested_at - ts), max(ingested_at - ts) from traffic_event"` |
| Which notices fired | `psql "$PGDSN" -c "select note, count(*) from zeek_notice group by 1"` |
| Volume for the LLM question | `psql "$PGDSN" -c "select date_trunc('hour', ts) h, count(*) from traffic_event group by 1 order by 1"`, plus `ls -lh run2/conn.log` |
| Fields available | `psql "$PGDSN" -c "select * from traffic_event limit 5"` |

**LLM volume estimate:** one connection record is roughly 250 characters, about 70 tokens. Multiply your connections per hour by 70. If that is far beyond a practical model context, you have your evidence that raw logs cannot go to the model and detection has to happen first.

**Optional tuning (one pass only).** If a rule fires on normal traffic or misses an anomaly, adjust its threshold in `detect_thresholds.sql`, rerun, and write down both versions. You are tuning on the same traffic you score, which flatters the result, so say so.

### Step 9. Write-up

Use this structure for the spike report. Fill the brackets with your real numbers.

> **Risk tested.** Whether Zeek can serve as the telemetry collector (FR-08, FR-10, FR-12) and how much anomaly detection remains for the layers above it.
>
> **Method.** Two VMs on [host-only network / Tailscale]. Zeek [version] on the target with `misc/scan` loaded. 20 minutes of benign HTTP, HTTPS and ping traffic, then 5 labeled anomalies (two nmap TCP scans, 200 rapid connects to a closed port, a probe of 5 uncommon ports, three 50 MB HTTPS transfers), then 3 minutes of benign traffic. Ground truth was logged by the generator. Zeek's logs were loaded into Postgres by a Python collector.
>
> **Results.** Zeek alone caught [X] of 5 anomalies with [N] false positives. [Name which ones it missed.] Threshold rules over `conn.log` caught [Y] of 5 with [M] false positives. Combined: [Z] of 5. `conn.log` had [A] lines and Postgres stored [B] rows. Average collector lag was [t] seconds. Normal traffic produced about [R] connections per hour, which is about [R × 70] tokens per hour as raw records.
>
> **What this means for the design.** [If Zeek missed anomalies: the detection layer must add them, and the threshold rules show a simple way. If Zeek caught most: the agent's main job is triage, correlation and explanation.] Raw logs cannot be given to the LLM directly [volume figure]. The pipeline Zeek, then Postgres, then thresholds, then the agent, is supported.
>
> **Limits.** One run, 5 anomalies, so this cannot support an 80% claim (5 events give 20% steps). The anomalies are scripted nmap and netcat events, not real attacks. Thresholds were tuned on the same traffic they were scored on. The test network is small and clean. [Encrypted traffic: say whether the 50 MB HTTPS transfer was visible through byte counts, and note that payloads are invisible to Zeek.]
>
> **Fallback.** [What you do if results are weak: for example, recalibrate FR-10 and FR-12 to the measured values and narrow the claim to scans, bursts and large transfers.]

I have not seen the spike instructions in your syllabus. Check them for the required format and length and fit this to it.

### Step 10. Clean up

`TRUNCATE traffic_event, zeek_notice;`, delete the run folders, and stop the servers. This is test data from your own VMs, but practicing deletion matches the retention promise in your D6.

## 5. Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `conn.log` is empty | Wrong interface name (`ip -br addr`). Missing `-C`. Zeek writes only when connections end, so wait a minute or stop Zeek to flush. The VM adapter may not be the one carrying the traffic. |
| No `Scan::Port_Scan` in `notice.log` | `misc/scan` not loaded (check `local-spike.zeek` was passed). Zeek's scan thresholds are about 15 distinct ports, and notices can fire after the scan finishes. The target's own subnet must be in `Site::local_nets`. |
| Collector cannot connect | `PGDSN` not exported in that terminal, wrong password, or use `host=localhost` so password auth applies. |
| Evaluator shows everything missed | Clock skew between the machines (Step 1.3), or `ground_truth.csv` is from a different run than the logs. |
| Everything is a false positive | Other traffic on the network during the run, or the dry-run notices are still in the same `notice.log`. Use a fresh run folder. |
| Generator says target not reachable | `target_server.py` not running, firewall blocking, or wrong `HTTP_PORT`. |
| nmap is very slow | The `--max-rate` limits are intentional. Allow about 2 minutes per scan. |

## 6. What I tested and what I could not

Tested on my side: the collector end to end against a real local Postgres (with a stand-in for the `psycopg2` library, since PyPI was unreachable), duplicate handling on re-runs, the SQL rules, the scorer, the test web server (HTTP and HTTPS, including the 50 MB file), and the generator's full flow against localhost with a stubbed `nmap`.

Not tested: a real Zeek install, the exact Zeek config lines on your Zeek version, real `nmap`, and the real `psycopg2` library. The scores in Step 4 come from fake data I wrote, so they show the tooling works and say nothing about how Zeek performs.
