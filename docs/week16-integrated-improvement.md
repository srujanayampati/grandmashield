# Week 16 – Integrated Improvement: Parallel Collectors

## Objective

Choose one measured limitation of GrandmaShield, state a hypothesis before changing anything, change one factor, and measure whether the change improves the result.

## Limitation Chosen

The Week 15 measurements showed that a scan runs its collectors one after another (sequentially), and that two collectors account for most of the scan time:

- `services` (systemd service state)
- `updates` (apt security update check)

Because these collectors are independent of each other, the total scan time is roughly the sum of their individual times.

## Hypothesis

Running the collectors in parallel (`--parallel`) will reduce the mean scan wall time by at least 30%, without changing the security score, the findings or the rule outcomes.

## Method

- The existing measurement script, `scripts/measure.py`, from the Week 15 branch was used without modification.
- Only one factor was changed between the two measurement sets: sequential vs parallel collector execution.
- Both sets were run back to back on the same VM, in the same security state and under idle conditions.
- One warm-up scan was performed before each set and discarded.
- Each condition was measured using 10 scans.

Before measuring, the VM was returned to its clean state with `sudo ./scripts/lab_state.sh restore`. The scan then reported a score of 89/100 with `SSH_PASSWORD_AUTH` (MEDIUM) and `REBOOT_REQUIRED` (LOW). This is the same security state as the Week 15 measurements.

## Test Environment

- Host: macOS (Apple Silicon), Oracle VirtualBox
- Operating System: Ubuntu 24.04.5 LTS
- Kernel: Linux 6.8.0-146-generic
- Architecture: aarch64
- CPU count: 2
- Total memory: 1.9 GiB (2048 MB VM setting)
- Swap: 2.0 GiB

The VM configuration was recorded in `results/week16/week16-vm-config.txt`.

## Test 1 – Baseline (Sequential)

Command:

`sudo python3 scripts/measure.py --runs 10 --warmup 1`

Results:

- Configuration: sequential-idle
- Measured scans: 10
- Warm-up scans: 1
- CPU load workers: 0
- Mean wall time: 0.555 seconds (sd 0.011, min 0.544, max 0.579)
- Mean CPU time: 0.304 seconds (sd 0.009)
- Mean peak RSS: 80.98 MB
- Security score: 89
- Identical rule outcomes: 10/10
- Identical findings: 10/10
- Both identical: 10/10
- Slowest collectors (mean ms): services 255, updates 209, firewall 33, ssh 7

Output: `results/week16/measure-sequential-idle.csv`

## Test 2 – Improvement (Parallel)

Command:

`sudo python3 scripts/measure.py --runs 10 --warmup 1 --parallel`

Results:

- Configuration: parallel-idle
- Measured scans: 10
- Warm-up scans: 1
- CPU load workers: 0
- Mean wall time: 0.329 seconds (sd 0.009, min 0.319, max 0.344)
- Mean CPU time: 0.323 seconds (sd 0.008)
- Mean peak RSS: 80.94 MB
- Security score: 89
- Identical rule outcomes: 10/10
- Identical findings: 10/10
- Both identical: 10/10
- Slowest collectors (mean ms): services 286, updates 257, ssh 208, firewall 96

Output: `results/week16/measure-parallel-idle.csv`

## Comparison

| Metric | Sequential | Parallel | Change |
|---|---|---|---|
| Mean wall time (s) | 0.555 | 0.329 | −0.226 s (−40.7%) |
| Wall time sd (s) | 0.011 | 0.009 | – |
| Mean CPU time (s) | 0.304 | 0.323 | +0.019 s (+6.3%) |
| Mean peak RSS (MB) | 80.98 | 80.94 | no meaningful change |
| Security score | 89 | 89 | unchanged |
| Identical outcomes and findings | 10/10 | 10/10 | unchanged |

Wall-time reduction = (0.555 − 0.329) / 0.555 × 100 = **40.7%**

The two sets do not overlap: the slowest parallel scan (0.344 s) was faster than the fastest sequential scan (0.544 s).

## Result

**Hypothesis supported.** Parallel collectors reduced the mean scan wall time by 40.7%, above the 30% target, while the security score, findings and rule outcomes stayed identical in all 20 scans.

## Observations and Interpretation

- **Why it helped:** in sequential mode the scan waits for `services` (about 255 ms) and then for `updates` (about 209 ms). In parallel mode these slow checks run at the same time, so their waiting periods overlap.
- **CPU cost:** total CPU time increased slightly (+6.3%) because of the extra work of running collectors concurrently. The scan finishes sooner, but does not do less work.
- **Memory:** peak memory was unchanged at about 81 MB.
- **Per-collector times are not comparable between modes.** In parallel mode the individual collector times increased (for example `ssh` from 7 ms to 208 ms) because the collectors share the VM's two CPUs and partly measure time spent waiting for each other. Total wall time is therefore the correct metric for this comparison.
- **Correctness was not affected:** all 10 parallel scans produced exactly the same score, findings and rule outcomes as the sequential scans.

## Limitations

- The measurements were taken on a single VM with 2 CPUs under idle conditions. The benefit may be smaller on a single-CPU machine or under heavy load.
- The parallel scan cannot be faster than its slowest collector. With `services` at about 286 ms, further improvement would require speeding up that collector, or the apt-based `updates` check (for example, by caching its result).
- Absolute times differ from the Week 15 measurements (0.360 s sequential) because they were taken on a different VM. For this reason, both conditions in this experiment were measured on the same VM.

## Next Action

- Consider making parallel collection the default scan mode, keeping sequential mode available for troubleshooting.
- Week 17: final evaluation across the lab security states S0–S7.

## Evidence and Files

- `scripts/measure.py` – measurement script (unchanged from Week 15).
- `results/week16/measure-sequential-idle.csv` – 10 sequential measurements.
- `results/week16/measure-parallel-idle.csv` – 10 parallel measurements.
- `results/week16/week16-vm-config.txt` – VM configuration.
