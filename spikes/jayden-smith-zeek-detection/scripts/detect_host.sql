-- Phase 2: rules that use the HOST log (host_event) as a second signal.
-- Output (no header): ts_epoch,rule,src   -- same shape as detect_thresholds.sql
--
-- Run:
--   psql "$PGDSN" -A -t -F, -f detect_host.sql -o flags_host.csv
--
-- Rules
--   auth_bruteforce_rule        10 or more failed logins (HTTP 401) from one IP in a minute.
--                               Uses the host log only; the network metadata rules do not see it.
--   exfil_after_bruteforce_rule a big transfer (10 MB or more in one connection, from traffic_event)
--                               whose source IP had 5 or more failed logins in the 15 minutes before.
--                               This is what separates a bulk TLS transfer by an attacker from a
--                               legitimate bulk transfer: the network bytes look the same, the host
--                               history of the client does not.

WITH brute AS (
    SELECT max(ts) AS ts, 'auth_bruteforce_rule' AS rule, host(client_ip) AS src
    FROM host_event
    WHERE status = 401
    GROUP BY date_trunc('minute', ts), client_ip
    HAVING count(*) >= 10
),
big AS (
    SELECT ts, src_ip FROM traffic_event
    WHERE COALESCE(orig_bytes, 0) + COALESCE(resp_bytes, 0) >= 10 * 1024 * 1024
),
exfil AS (
    SELECT b.ts, 'exfil_after_bruteforce_rule' AS rule, host(b.src_ip) AS src
    FROM big b
    WHERE (SELECT count(*) FROM host_event h
           WHERE h.client_ip = b.src_ip AND h.status = 401
             AND h.ts BETWEEN b.ts - interval '15 minutes' AND b.ts) >= 5
)
SELECT extract(epoch FROM ts)::bigint AS ts_epoch, rule, src
FROM (SELECT * FROM brute UNION ALL SELECT * FROM exfil) f
ORDER BY 1;
