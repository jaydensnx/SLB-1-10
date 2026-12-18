#!/usr/bin/env bash

MODEL="$HOME/self-hosting/models/Qwen3.5-9B-Q4_K_M.gguf"

for i in {1..5}; do
    echo "=== Run $i of 5 ==="
    llama bench -m "$MODEL" -p 0 -n 0 -pg 1024,128 -r 5 -o json > ./bench_results/results_$i.json
done
