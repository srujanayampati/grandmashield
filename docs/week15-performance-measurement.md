# Week 15 – Performance Measurement and Repeatability

## Objective

Measure the execution overhead and repeatability of GrandmaShield security assessments under idle and moderately loaded system conditions.

## Measurement Method

The existing measurement script, `scripts/measure.py`, was used to execute security scans and record:

- Wall-clock execution time.
- CPU time consumed by the scan process.
- Peak resident memory (RSS).
- Security score and findings.
- Individual collector execution times.

One warm-up scan was performed before each measurement set. The warm-up result was discarded to reduce startup-related variation.

Each condition was measured using 10 scans.

## Test Environment

- Operating System: Ubuntu 24.04.5 LTS
- Kernel: Linux 6.8.0-149-generic
- Architecture: aarch64
- CPU count: 2
- Total memory: 3.8 GiB
- Swap: 2.1 GiB

The VM configuration was recorded in `results/week15-vm-config.txt`.

## Test 1 – Idle Condition

Command:

`sudo python3 scripts/measure.py --runs 10 --warmup 1`

Results:

- Configuration: sequential-idle
- Measured scans: 10
- Warm-up scans: 1
- CPU load workers: 0
- Mean wall time: 0.360 seconds
- Mean CPU time: 0.193 seconds
- Mean peak RSS: 80.97 MB
- Security score: 89
- Identical rule outcomes: 10/10
- Identical findings: 10/10
- Both identical: 10/10

Output: `results/measure-sequential-idle.csv`

## Test 2 – Moderately Loaded Condition

Command:

`sudo python3 scripts/measure.py --runs 10 --moderate-load --warmup 1`

Results:

- Configuration: sequential-moderate
- Measured scans: 10
- Warm-up scans: 1
- CPU load workers: 1
- Load limitation: One background CPU worker was used; CPU utilization was not calibrated to a fixed percentage.
- Mean wall time: 0.398 seconds
- Mean CPU time: 0.205 seconds
- Mean peak RSS: 80.98 MB
- Security score: 89
- Identical rule outcomes: 10/10
- Identical findings: 10/10
- Both identical: 10/10

Output: `results/measure-sequential-moderate.csv`

## Comparison and Observations

The moderately loaded condition took longer than the idle condition.

- Wall time increased from 0.360 seconds to 0.398 seconds.
- CPU time increased from 0.193 seconds to 0.205 seconds.
- Peak RSS remained effectively unchanged, increasing from 80.97 MB to 80.98 MB (0.01 MB).
- The security score remained 89 in both conditions.
- Rule outcomes and findings were identical across all 10 runs in each condition.

The results indicate that the assessment has measurable execution overhead and produced stable security conclusions in these tests.

## Evidence and Files

- `scripts/measure.py` – measurement script.
- `results/measure-sequential-idle.csv` – 10 idle measurements.
- `results/measure-sequential-moderate.csv` – 10 moderately loaded measurements.
- `results/week15-vm-config.txt` – VM configuration.
