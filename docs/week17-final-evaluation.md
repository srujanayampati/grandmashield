# Week 17 – Final Evaluation Across Security States

## Objective

Evaluate GrandmaShield against intentionally different VM security states, from weak to hardened, including a false-positive check, and record detection accuracy and remediation success for each state.

## Method

The existing evaluation tooling was used without modification:

- `scripts/lab_state.sh` – creates each intentional security state.
- `scripts/expected_states.json` – the findings each state must add compared with the clean baseline.
- `scripts/evaluate.py` – scans the VM, compares reported findings with the expected findings, applies every available safe remediation (`--remediate`), re-scans, and appends one row to `results/evaluation.csv`.

Metrics per state:

- **TP** – expected findings that were reported.
- **FN** – expected findings that were not reported (missed).
- **FP** – new findings, not present in the baseline, that were not expected (false alarms).

### Procedure

1. The VM was brought to a clean state (score 92/100, only `SSH_PASSWORD_AUTH`) and a VirtualBox snapshot `S0-clean` was taken.
2. The baseline was recorded with `sudo python3 scripts/evaluate.py --state S0-baseline`.
3. For each state S1–S7:
   - power off the VM and restore snapshot `S0-clean`
   - start the VM
   - `sudo ./scripts/lab_state.sh <state>`
   - `sudo python3 scripts/evaluate.py --state <state> --remediate`
   - copy `results/` to the host before the next restore

Restoring the snapshot before every state keeps the states independent and reproducible.

### Procedure note (re-runs)

A check of the saved `evaluation.csv` files showed that the snapshot had not been restored before the first runs of S2, S3 and S4 (their files contained rows from earlier states). These runs were discarded and S2, S3 and S4 were repeated after a correct restore. The final S2 and S3 results were identical to the discarded runs. The discarded S4 run had reported an extra `WORLD_WRITABLE_ETC` finding left over from S3; the correctly restored run did not. Each final result file contains only the `S0-baseline` row and the row for its own state, confirming a clean restore.

## Test Environment

- Host: macOS (Apple Silicon), Oracle VirtualBox
- Operating System: Ubuntu 24.04.5 LTS
- Kernel: Linux 6.8.0-151-generic
- Architecture: aarch64
- CPU count: 2
- Memory: 2048 MB (VM setting)
- Snapshot: `S0-clean` (2026-11-25)
- Code: `week15-performance-measurement` branch (includes Weeks 14 and 15)
- Profile: default

## Baseline (S0)

- Score: 92/100
- Reported findings: `SSH_PASSWORD_AUTH`
- TP=0, FN=0, FP=0

`SSH_PASSWORD_AUTH` is part of the baseline. It is therefore not counted as a false positive in later states.

## Final Experiment Table

| State | Expected | TP | FN | FP | Score before | Remediations | Score after | Notes |
|---|---|---|---|---|---|---|---|---|
| S0-baseline | 0 | 0 | 0 | 0 | 92 | – | – | Clean baseline |
| S1-firewall-off | 1 | 1 | 0 | 1 | 76 | FIREWALL_ENABLE: SUCCESS | 89 | FP = `EXPOSED_PORTS` (temporary port, see below) |
| S2-ssh-weak | 2 | 2 | 0 | 0 | 77 | SSH_DISABLE_ROOT_LOGIN: SUCCESS | 92 | Back to baseline |
| S3-perms | 2 | 2 | 0 | 0 | 69 | FIX_FILE_PERMS: SUCCESS | 84 | `WORLD_WRITABLE_ETC` has no auto-fix (recommendation only) |
| S4-accounts | 3 | 3 | 0 | 0 | 40 | none available | 40 | Critical cap applied; account changes are never automated |
| S5-services | 4 | 3 | 1 | 0 | 66 | none available | 66 | FN = `AUTO_UPDATES_DISABLED` (lab-script override, see below) |
| S6-all-weak | 13 | 12 | 1 | 0 | 0 | FIX_FILE_PERMS, SSH_DISABLE_ROOT_LOGIN, FIREWALL_ENABLE: all SUCCESS | 0 | Same FN as S5; two CRITICAL findings remain |
| S7-false-positive | 0 | 0 | 0 | 0 | 100 | – | 100 | No false alarms on acceptable configurations |

## Summary

| Metric | Result |
|---|---|
| States evaluated | 8 (S0–S7), including one false-positive state |
| Expected findings | 25 |
| Detected (TP) | 23 (92%) |
| Missed (FN) | 2, both caused by the lab script, not the detector |
| False alarms (FP) | 1, a temporary system port in S1 |
| Remediations attempted | 6 |
| Remediations successful | 6 (100%), no failures and no rollbacks needed |
| SSH access after remediation | Preserved in every state |

If the two lab-script false negatives are excluded (the condition was not actually present on the VM), the detection rate on conditions that were really present is 23/23.

## Analysis of Unexpected Results

### S1 – EXPOSED_PORTS false positive

`EXPOSED_PORTS` was reported in S1 but not in the baseline, and it remained after the firewall was re-enabled. Disabling the firewall does not open ports, so the finding was not caused by the test state. A re-scan a few minutes later no longer reported it. The most likely cause is a short-lived UDP port opened by a system service (for example `systemd-timesyncd` during time synchronisation after boot). The same behaviour was observed during the project's first scans.

Interpretation: the rule reports a real listening socket at the moment of the scan, but it does not distinguish short-lived ports from permanent services. With the firewall off, the rule correctly raises the severity from LOW to MEDIUM, which explains the score of 76.

### S5 and S6 – AUTO_UPDATES_DISABLED false negative

The lab script disables automatic updates by writing `"0"` to `/etc/apt/apt.conf.d/20auto-upgrades`. The VM also contained `/etc/apt/apt.conf.d/99grandmashield-auto-upgrades`, created earlier by GrandmaShield's own `AUTO_UPDATES_ENABLE` remediation and therefore part of the `S0-clean` snapshot. APT reads these files in alphabetical order, so the `99…` file overrides the `20…` file.

Investigation commands and results:

- `grep -r "Unattended-Upgrade" /etc/apt/apt.conf.d/` showed `"1"` in `99grandmashield-auto-upgrades` and `"0"` in `20auto-upgrades`.
- `apt-config dump | grep -i "Periodic::Unattended"` returned `APT::Periodic::Unattended-Upgrade "1";`.

The effective configuration therefore still had automatic updates enabled, and GrandmaShield's result was correct.

Validation: after temporarily moving `99grandmashield-auto-upgrades` out of `/etc/apt/apt.conf.d/`, a re-scan reported `[LOW] Automatic security updates are turned off`. This confirms the rule detects the condition when automatic updates are genuinely disabled.

Conclusion: the false negative is a limitation of `lab_state.sh`, which should disable automatic updates in every overriding file (or check the effective `apt-config` value) before the state is considered created.

### S7 – SSH access lost during the false-positive state

S7 sets `PasswordAuthentication no`. Because SSH keys were not configured for the evaluator, password-based SSH and `scp` access to the VM failed (`Permission denied (publickey)`) until the lab change was reverted from an existing session. This demonstrates in practice why GrandmaShield does not automatically disable SSH password authentication: doing so without working keys locks the user out.

## Remediation Behaviour

- All three automatic remediations that were applicable (`FIREWALL_ENABLE`, `SSH_DISABLE_ROOT_LOGIN`, `FIX_FILE_PERMS`) succeeded every time they were attempted (6/6), including when combined in S6.
- Each remediation removed exactly the finding it targets, and SSH access remained available after every remediation.
- Findings without an automatic fix were left unchanged, as designed: user accounts, sudo rules, extra UID 0 accounts, running services, kernel settings, world-writable files and SSH password authentication receive recommendations only.
- In S4 and S6 the score stayed at its capped or minimum value after remediation, because CRITICAL findings (empty password account, extra UID 0 account) remained. This confirms that a partial fix cannot hide a critical problem.

## Which Rules Work Reliably and Where Limitations Remain

Reliable in these tests (detected whenever the condition was present, no false alarms):
`FIREWALL_INACTIVE`, `SSH_ROOT_LOGIN`, `SSH_PASSWORD_AUTH`, `SENSITIVE_FILE_PERMS`, `WORLD_WRITABLE_ETC`, `TOO_MANY_ADMINS`, `SUDO_NOPASSWD`, `EMPTY_PASSWORD_ACCOUNT`, `EXTRA_UID0`, `RISKY_SERVICE`, `ASLR_DISABLED`, `AUTO_UPDATES_DISABLED` (validated separately).

Correctly not flagged in S7: SSH root login set to `prohibit-password`, a service bound only to `127.0.0.1`, and a world-writable directory with the sticky bit.

Limitations:

- `EXPOSED_PORTS` can report short-lived system ports, which makes it sensitive to the timing of the scan.
- The lab script for automatic updates does not account for overriding APT configuration files.
- Rules not exercised by these lab states: `FIREWALL_DEFAULT_ALLOW`, `SSH_EMPTY_PASSWORDS`, `SECURITY_UPDATES_PENDING`, `REBOOT_REQUIRED`. (`REBOOT_REQUIRED` was observed naturally during Week 16.)
- All states were evaluated on a single VM with the default profile.

## Next Action

- Week 18: release, final report and demonstration.
- Suggested fix for a later version: make `lab_state.sh` verify the effective `apt-config` value for automatic updates, and consider ignoring short-lived ephemeral ports in `EXPOSED_PORTS`.

## Evidence and Files

- `results/week17/S1` … `results/week17/S7` – `evaluation.csv` and the before/after scan reports for each state.
- `scripts/evaluate.py`, `scripts/lab_state.sh`, `scripts/expected_states.json` – evaluation tooling (unchanged).
