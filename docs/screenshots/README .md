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
| w4-01..10 | Rules: weakened -> 1, restored -> 0 | 8 Testing (positive/negative) |
| w5-01..02 | Technical scan, score breakdown | 5 Scoring / 9 Results |
| w5-03..04 | JSON report saved and re-rendered | 3 Architecture (reporting) |
| w5-05 | Non-root: "Could not check" (UNKNOWN) | 6 Safety / robustness |
| w6-01 | Transparent score explanation and default profile score (76/100) | 5 Scoring / 9 Results |
| w6-02..03 | Default and strict profile results, showing how stricter policy changes the score and findings | 5 Scoring / 9 Results |
| w6-04..05 | Scoring regression tests and full test suite: 51 tests passed | 5 Scoring / 8 Testing |
| w6-06 | Week 6 files staged for Git commit | 8 Reproducibility |
| w7-01..02 | Snapshot before hardening and firewall inactive before dry-run | 8 Testing methodology |
| w7-03..04 | Firewall dry-run plan and proof that the firewall remained unchanged | 6 Safety / 7 Hardening |
| w7-05 | Full test suite: 51 tests passed | 8 Testing / 10 Reliability |
| w7-06..07 | Firewall hardening success and independent verification | 6 Safety / 7 Hardening |
| w7-08 | Post-firewall scan: 76 → 84 and FIREWALL_INACTIVE removed | 9 Results / 8 Testing |
| w14-01 | CLI help and available commands | 3 CLI |
| w14-02 | Invalid command handling | 8 Testing |
| w14-03 | Non-root scan and incomplete checks | 6 Safety / robustness |
| w14-04 | SSH hardening dry-run and preconditions | 7 Hardening |
| w14-05 | Audit log and action history | 8 Testing / 9 Results |
| w14-06 | Security scan and generated report (84/100) | 5 Scoring / 9 Results |
| w15-01 | Final report memory measurement figures correction | 9 Results |
| w15-02 | Idle-condition measurement results | 9 Results / 10 Reliability |
| w15-03 | Ubuntu VM configuration used for measurements | 8 Testing methodology |
| w15-04 | Moderate-load measurement results | 9 Results / 10 Reliability |
| w15-05 | Collector performance comparison | 9 Results |
| w15-06 | Idle versus moderate-load impact percentages | 9 Results / 10 Reliability |
| w15-07 | Week 15 final report: methodology and measurements (part 1) | 9 Results |
| w15-08 | Week 15 final report: repeatability and conclusions (part 2) | 9 Results / 10 Reliability |
| w15-09 | Full test suite results (part 1) | 8 Testing / 10 Reliability |
| w15-10 | Full test suite results (part 2) | 8 Testing / 10 Reliability |
| w16-01 | Week 16 saved measurements: sequential vs parallel (0.555 s → 0.329 s, 40.7% faster, 10/10 identical) | 9 Results / 10 Reliability |
| w16-02 | Ubuntu VM configuration used for the Week 16 measurements | 8 Testing methodology |
| w17-01 | Week 17 final evaluation results for lab states S1–S7 (TP, FN, FP, score before and after, remediations) | 8 Testing / 9 Results |
| w17-02 | VirtualBox snapshot S0-clean restored before every lab state | 8 Testing methodology |
