# Response-time spike

Measures how long Qwen3.5-9B (Q4_K_M) takes on llama.cpp for a fixed 1,024-token prompt plus 128 generated tokens. Pass mark: **5/5** runs under 5 seconds.

```bash
./run.sh            # run llama-bench 5 times
./print_results.sh  # print timing summary from bench_results/
```

Results are written to `bench_results/results_1.json` … `results_5.json`.
