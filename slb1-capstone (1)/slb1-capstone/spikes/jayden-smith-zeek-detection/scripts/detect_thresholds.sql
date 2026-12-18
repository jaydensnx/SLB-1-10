-- Simple threshold rules over the traffic_event table.
-- This is "Plan B" detection from the risk register: statistics in the data layer,
-- BEFORE any LLM sees the data. Output columns: ts_epoch, rule, src (no header),
-- which is what evaluate_spike.py --flags expects.
--
-- Run:
--   psql "$PGDSN" -A -t -F, -f detect_thresholds.sql -o flags.csv
--
-- Thresholds are starting points. Tune them on your NORMAL traffic first, then
-- report the final values in your write-up (and say that you tuned them on the
-- same traffic you scored, which flatters the result).

WITH base AS (
    SELECT ts, date_trunc('minute', ts) AS minute, src_ip, dst_port, proto,
           COALESCE(orig_bytes, 0) + COALESCE(resp_bytes, 0) AS total_bytes
    FROM traffic_event
    -- Ignore multicast/broadcast discovery chatter (mDNS, SSDP, LLMNR, NetBIOS):
    -- it is not host-to-host traffic and looks like a "many odd ports" pattern.
    WHERE dst_ip IS NULL
       OR NOT (dst_ip <<= '224.0.0.0/4'::inet
            OR dst_ip <<= 'ff00::/8'::inet
            OR dst_ip = '255.255.255.255'::inet
            OR host(dst_ip) LIKE '%.255')
),
port_scan AS (          -- many distinct destination ports from one source in a minute
    SELECT max(ts) AS ts, 'port_scan_rule' AS rule, host(src_ip) AS src
    FROM base
    WHERE proto IN ('tcp', 'udp')
    GROUP BY minute, src_ip
    HAVING count(DISTINCT dst_port) >= 15
),
conn_burst AS (         -- many connections to a single port from one source in a minute
    SELECT max(ts) AS ts, 'conn_burst_rule' AS rule, host(src_ip) AS src
    FROM base
    WHERE proto IN ('tcp', 'udp')
    GROUP BY minute, src_ip, dst_port
    HAVING count(*) >= 80
),
odd_ports AS (          -- several distinct uncommon ports from one source in a minute
    SELECT max(ts) AS ts, 'odd_port_rule' AS rule, host(src_ip) AS src
    FROM base
    WHERE proto IN ('tcp', 'udp') AND dst_port NOT IN (22, 53, 80, 123, 443, 8443)
    GROUP BY minute, src_ip
    HAVING count(DISTINCT dst_port) >= 4
),
big_transfer AS (       -- single connection moving 10 MB or more
    SELECT ts, 'big_transfer_rule' AS rule, host(src_ip) AS src
    FROM base
    WHERE total_bytes >= 10 * 1024 * 1024
)
SELECT extract(epoch FROM ts)::bigint AS ts_epoch, rule, src
FROM (
    SELECT * FROM port_scan
    UNION ALL SELECT * FROM conn_burst
    UNION ALL SELECT * FROM odd_ports
    UNION ALL SELECT * FROM big_transfer
) flagged
ORDER BY 1;
