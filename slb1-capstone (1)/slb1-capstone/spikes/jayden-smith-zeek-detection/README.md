# SLB-1 Technical Spike (Team 10, IT 444)

Question: can Zeek logs, loaded into PostgreSQL and checked by simple SQL threshold rules, flag injected
network anomalies before any LLM sees the data? Phase 2 adds the target's web log (host log, FR-09) as a
second signal to separate benign from malicious bulk HTTPS transfers.

## Results (summary)
- Phase 1: Zeek notices alone caught 0 of 5 anomalies; SQL threshold rules caught 5 of 5 with 0 false positives.
- Phase 2: network metadata alone caught 1 of 2 anomalies and falsely flagged 3 of 3 benign events;
  metadata plus host log caught 2 of 2 and flagged 0 of 3 benign events.
- Limits: one run per phase, test VMs only, thresholds and attack patterns set by us. See the report.

## Layout
- `scripts/`  collector, SQL rules, traffic generators, test server, scoring scripts
- `results/`  ground truth, detection flags, saved scoring output

## Notes
- Two Ubuntu VMs on a host-only network: target 192.168.56.20 (Zeek, Postgres), attacker 192.168.56.10.
- Test accounts in target_server.py are fake and exist only for this spike. Database password is a placeholder.
- Raw Zeek logs and packet captures are not included (they contain captured network data).
- Use only on networks you own.
