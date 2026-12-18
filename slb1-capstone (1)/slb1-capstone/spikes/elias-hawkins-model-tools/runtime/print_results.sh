jq -s -r '
  ["file","test","avg_t/s","stddev","min_t/s","max_t/s","avg_s","worst_s"],
  (to_entries[] | .key as $i | .value[] | [
    "results_\($i + 1).json",
    (if .n_prompt > 0 and .n_gen > 0 then "pp\(.n_prompt)+tg\(.n_gen)"
     elif .n_prompt > 0 then "pp\(.n_prompt)"
     else "tg\(.n_gen)" end),
    (.avg_ts    | . * 100 | round / 100),
    (.stddev_ts | . * 100 | round / 100),
    (.samples_ts | min),
    (.samples_ts | max),
    (.avg_ns / 1e9 | . * 1000 | round / 1000),
    ((.samples_ns | max) / 1e9 | . * 1000 | round / 1000)
  ]) | @tsv
' bench_results/results_{1..5}.json | column -t
