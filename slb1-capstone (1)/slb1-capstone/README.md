# SLB-1: Self-hosted CVE triage and network-traffic analysis

IT 444 Capstone Project Design, Fall 2026, James Madison University
Team 10: Jayden Smith, Elias Hawkins, Zach Ceniccola
Advisor: Dr. Emil Salib. Instructor: Dr. Ahmad Salman. IT 445 term: Spring 2027.

SLB-1 is a small-company security tool that runs on a server the company controls. A user asks a question in plain language. A local open-weight model answers it by calling read-only tools against a PostgreSQL + pgvector database. The database is filled by four feeds: Zeek network logs, a host-log collector, a software-inventory agent, and an ingest of public CVE records from the NVD. The model never sees raw traffic and has no database credentials.

This repository holds the team's deliverables and the three technical spikes, with each spike's code and results.

## Contents

| Folder | What is in it |
|---|---|
| [`proposal/`](proposal/) | `Team10_Final_Proposal.pdf` (final written proposal, with its LaTeX source) and `Team10_Draft_Proposal.pdf` (the draft the final proposal revises) |
| [`deliverables/`](deliverables/) | D1 team charter and concept, D2 requirements, D3 literature and technology survey, D4 system architecture, D6 ethics and risk plan, D7 implementation and test plan, and `Team10_SRF_Zeek.pdf` (software request form for Zeek) |
| [`presentations/`](presentations/) | `SLB1_Final_Presentation` (12-slide final presentation) and `SLB1_Showcase_3min` (3-slide, three-minute showcase), each as .pptx and .pdf |
| [`spikes/`](spikes/) | One folder per team member: the submitted spike report plus code and results |

## Technical spikes at a glance

| Spike | Question | Result | Folder |
|---|---|---|---|
| Jayden Smith | Can Zeek logs, loaded into PostgreSQL and checked by SQL threshold rules, flag anomalies, including an encrypted (TLS) case? | Zeek's own notices flagged 0 of 5 anomalies; SQL rules flagged 5 of 5 with 0 false positives; 7,190 of 7,190 conn.log rows stored. Phase 2: metadata alone caught 1 of 2 attacks and wrongly flagged 3 of 3 benign transfers; metadata plus the host log caught 2 of 2 and wrongly flagged 0 of 3. | [`spikes/jayden-smith-zeek-detection/`](spikes/jayden-smith-zeek-detection/) |
| Elias Hawkins | Does the open-weight model (Qwen3.5 9B, quantized, on llama.cpp) call MCP tools correctly, name correct CVEs, and answer fast enough? | Valid tool calls 20 of 20; correct CVE IDs 16 of 20 (the 4 misses were confident wrong IDs); latency 5 of 5 runs under 5 s, worst 4.58 s. | [`spikes/elias-hawkins-model-tools/`](spikes/elias-hawkins-model-tools/) |
| Zach Ceniccola | Given a software name and version, does a local lookup return the correct CVEs? | 10 of 10 test cases returned exactly the expected CVEs on a 60-record dataset (Apache HTTP Server, OpenSSL, curl); precision 100%, recall 100%. | [`spikes/zach-ceniccola-cve-lookup/`](spikes/zach-ceniccola-cve-lookup/) |

What these results changed in the design: the model orchestrates and explains but is not the source of CVE facts, so CVE lookup goes through the database and tools; Zeek is the logger and detection is SQL rules plus host logs; and a version-matching lookup is the starting point for FR-01. The final proposal (Sections 5 and 6) explains each change.

## Notes on the materials

- The spikes ran on substitute hardware (two VMs for Jayden's, a laptop for Elias's and Zach's), because the project server does not exist yet. Each report or the final proposal says so. Each is a small single-setup test: Jayden's is one run per phase, Zach's is one run of 10 test cases, and Elias's latency test is five benchmark runs.
- Zach's report lists its benchmark screenshot as `cve_benchmark_results.png`; in his folder the file is named `benchmark_results.png`.
- Each spike folder keeps the code as its author committed it. Original repositories: [tripicol/SLB1-Technical-Spike](https://github.com/tripicol/SLB1-Technical-Spike), [eh050/technical-spike](https://github.com/eh050/technical-spike), [Zceniccola/cve-technical-spike](https://github.com/Zceniccola/cve-technical-spike).
- `presentations/SLB1_Final_Presentation` is the deck as presented in December. The final proposal was written afterward and is the current statement of the plan; where the two differ (the budget, the usability check for NFR-05, and the score of the invented-CVE risk), the proposal governs.
- Jayden's spike scripts are MIT licensed (see the `LICENSE` in his folder; his folder also holds the two runbooks used to run the spike). The other two folders carry no license file.
- No credentials are stored here. The spike scripts use placeholder database passwords and fake test accounts, and raw Zeek logs and packet captures are not included.
- Use the traffic generators and test server only on networks you own.

## Building the final proposal

```
cd proposal
pdflatex Team10_Final_Proposal.tex
pdflatex Team10_Final_Proposal.tex
```

Two runs are needed for the table of contents. A standard full TeX Live install is enough; no extra files are needed (the architecture figure is drawn in the source).
