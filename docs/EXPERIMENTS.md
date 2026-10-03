# Experiment notebook

Copy the template for every experiment. Keep entries short but complete.

```
Experiment ID:
Date:
VM / OS:            (e.g. VirtualBox 7, Ubuntu 24.04.1, 2 vCPU, 4 GB RAM)
Snapshot:           (e.g. S0-clean)
Security state:     (e.g. S3-perms)
Hypothesis:
Change made:
Command/configuration:
Expected result:
Observed result:
Measurements:
Pass/fail:
Interpretation:
Next action:
```

---

## E01 - Baseline stability (Week 1)
Experiment ID: E01
Date:
VM / OS:
Snapshot: S0-clean
Security state: S0
Hypothesis: Two baselines 60 s apart differ only in volatile fields.
Change made: none
Command/configuration: sudo grandmashield baseline -o results/baseline-root-{1,2}.json ; diff
Expected result: only collected_at / duration_ms (and possibly ports) differ
Observed result:
Measurements:
Pass/fail:
Interpretation:
Next action:

## Final evaluation table (Week 17) - fill from results/evaluation.csv

| State | Expected | TP | FN | FP | Score before | Remediations | Score after | Notes |
|---|---|---|---|---|---|---|---|---|
| S0-baseline | 0 | | | | | | | |
| S1-firewall-off | 1 | | | | | | | |
| S2-ssh-weak | 2 | | | | | | | |
| S3-perms | 2 | | | | | | | |
| S4-accounts | 3 | | | | | | | |
| S5-services | 4 | | | | | | | |
| S6-all-weak | 13 | | | | | | | |
| S7-false-positive | 0 | | | | | | | |

## Overhead table (Weeks 15-16) - fill from scripts/measure.py output

| Configuration | Runs | Wall mean ± sd (s) | CPU mean (s) | Peak RSS (MB) | Repeatability |
|---|---|---|---|---|---|
| sequential, idle | 10 | | | | /10 |
| sequential, load | 10 | | | | /10 |
| parallel, idle | 10 | | | | /10 |
| parallel, load | 10 | | | | /10 |

## Non-expert explanation test (Week 12)

| Finding | Tester's words for "what is wrong" | "What should you do" | Understood? | Wording change |
|---|---|---|---|---|
