# Technical spike (SLB-1)

Spike tests for Qwen3.5-9B (Q4_K_M) on llama.cpp:

| Test | Directory | Pass mark |
|------|-----------|-----------|
| MCP tool calls | [`mcp/`](mcp/) | 19/20 valid calls |
| CVE identification | [`cve/`](cve/) | 15/20 correct CVE IDs |
| Response time | [`runtime/`](runtime/) | 5/5 under 5 seconds |

## Print all results

```bash
./results.sh
```

## Run each test

```bash
cd mcp && ./run.sh && ./print_results.sh
cd ../cve && ./run.sh && ./print_results.sh
cd ../runtime && ./run.sh && ./print_results.sh
```

Model path (override with `SPIKE_MODEL` for MCP/CVE):

`$HOME/self-hosting/models/Qwen3.5-9B-Q4_K_M.gguf`
