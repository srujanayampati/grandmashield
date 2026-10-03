# Screenshots (GrandmaShield, VM: Ubuntu Server 24.04.5, VirtualBox 7.2.20)

| File | Shows | Report section |
|---|---|---|
| w0-01 | VM configuration (2 vCPU, 3 GB RAM, 30 GB) | 8 Testing methodology (environment) |
| w0-02 | Install, 50/50 tests OK, first scan 76/100 | 8 Testing / 9 Results |
| w0-03 | Code pushed to private GitHub repo | 8 Reproducibility |
| w0-04 | Snapshot S0-clean | 8 Testing methodology |
| w0-05 | Working over SSH from Windows | (setup) |
| w1-01 | Non-root baseline: 5 collectors partial | 4 Collectors (root requirements) |
| w1-02 | sshd -T failed on Ubuntu 24.04 (bug) | 10 Limitations / failure cases |
| w1-03..04 | Root baselines after fix, all OK | 4 Collectors |
| w1-05..06 | Diff: only timestamps/durations change | 8 Testing (stable vs volatile) |
| w2-01..05 | Collectors tested independently | 4 Collectors |
| w3-01..04 | Finding model: validation tests, JSON structure | 5 Rule model |
| w4-01..05 | Rules: weakened -> 1, restored -> 0 | 8 Testing (positive/negative) |
| w5-01..02 | Technical scan, score breakdown | 5 Scoring / 9 Results |
| w5-03..04 | JSON report saved and re-rendered | 3 Architecture (reporting) |
| w5-05 | Non-root: "Could not check" (UNKNOWN) | 6 Safety / robustness |
