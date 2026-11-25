# GrandmaShield

[![tests](https://github.com/srujanayampati/grandmashield/actions/workflows/tests.yml/badge.svg)](https://github.com/srujanayampati/grandmashield/actions/workflows/tests.yml)

Explainable Linux security assessment with safe, verified and reversible hardening.
Target: Ubuntu 22.04 / 24.04 (Python 3.10+, standard library only, no pip packages).

```
$ sudo grandmashield scan        # real output from the project VM (Ubuntu 24.04.5)
GrandmaShield Security Assessment
----------------------------------
Overall score: 76/100  - Fair - a few things to look at

[MEDIUM] Firewall is not active
  What we found:  The firewall is switched off.
  Why it matters: Without a firewall, any program that opens a network port can be reached ...
  What to do:     Turn on the firewall. GrandmaShield can do this safely and keeps SSH access open.
  Automatic fix available: grandmashield harden FIREWALL_INACTIVE --dry-run

[MEDIUM] Security updates are waiting to be installed
  What we found:  10 security update(s) are not installed.
[MEDIUM] SSH accepts password logins
  ...
3 finding(s) require attention.
```

## Project status

| Week | Topic | Status | Notebook |
|---|---|---|---|
| 1 | Baseline | Done | [E01](docs/EXPERIMENTS.md) |
| 2 | Collectors | Done | [E02](docs/EXPERIMENTS.md) |
| 3 | Finding model | Done | [E03](docs/EXPERIMENTS.md) |
| 4 | Rules (positive/negative tests) | Done | [E04](docs/EXPERIMENTS.md) |
| 5 | Rule engine and reporting | Done | [E05](docs/EXPERIMENTS.md) |
| 6 | Transparent scoring | Done | [E06](docs/EXPERIMENTS.md) |
| 7 | Dry-run, firewall remediation | Done | [E07](docs/EXPERIMENTS.md) |
| 8 | SSH + file-permission remediations | Done | [E08](docs/EXPERIMENTS.md) |
| 9 | Verification | Done | [E09](docs/EXPERIMENTS.md) |
| 10 | Backup, rollback, failure handling | Done | [E10](docs/EXPERIMENTS.md#e10---backup-rollback-and-failure-handling-week-10) |
| 11 | Configurable rule profiles | Done | [E11](docs/EXPERIMENTS.md#e11---configurable-rule-profiles-week-11) |
| 12-13 | Explanations, robustness, CLI | Done | [E12-E13](docs/EXPERIMENTS.md) |
| 14 | CLI | Done | [E14](docs/EXPERIMENTS.md#e14-cli-and-audit-verification-week-14) |
| 15 | Measurements | Done | [E15](docs/EXPERIMENTS.md#e15-performance-measurement-and-repeatability-week-15) |
| 16 | Integrated improvement (parallel collectors) | Done | [E16](docs/EXPERIMENTS.md#e16---integrated-improvement-parallel-collectors-week-16) |
| 17 | Final evaluation (S0-S7) | Done | [E17](docs/EXPERIMENTS.md#e17---final-evaluation-across-security-states-week-17) |
| 18 | Release | Planned | |

Evidence screenshots: [docs/screenshots](docs/screenshots/)

## Install (in the VM)

```bash
sudo apt update && sudo apt install -y python3 ufw openssh-server unattended-upgrades
cd ~/grandmashield
sudo ./scripts/install.sh          # links /usr/local/bin/grandmashield
python3 -m unittest discover -s tests -t . -v
```

Without installing, run `./grandmashield-run <command>` from the project folder.

## Commands

| Command | What it does |
|---|---|
| `scan [-t] [--json] [-p PROFILE] [-o FILE] [--save] [--parallel]` | Assess the machine. Never changes anything. `-t` shows evidence and the score breakdown. |
| `baseline -o FILE` | Save raw observations (week 1 baseline). |
| `collect [NAME...]` | Run individual collectors and print their structured data. |
| `rules [-p PROFILE] [-v]` / `explain RULE` | List rules / explain one rule. |
| `harden RULE` | Dry run (the default): show preconditions, exact changes, backup, verification and rollback plan. |
| `harden RULE --apply [--yes]` | Confirm, then back up, apply, verify independently, and roll back automatically on failure. |
| `harden RULE --apply --simulate-failure apply\|verify` | Inject a failure to show that rollback works. |
| `verify RULE` | Check now whether the remediation's intended state holds. |
| `rollback CHANGE_ID\|last` | Undo an applied change from its on-disk backup manifest. |
| `history [--audit N]` | List changes and the audit log. |
| `report FILE` / `diff A B` | Render a saved JSON report / compare the conclusions of two reports. |

Exit codes: 0 = no findings or success, 1 = findings or not verified, 2 = error, 64 = usage error.

State (backups, audit log, saved reports) lives in `/var/lib/grandmashield` when run as root, otherwise in `~/.local/state/grandmashield`. Override it with `GRANDMASHIELD_STATE_DIR`.

## Architecture

```
collectors.py   OS state -> Observation(status OK|UNKNOWN, data, source, error)
rules.py        17 rules: Observation -> Hit | None | NotApplicable | Unknown
engine.py       rule registry execution -> RuleResult(PASS|FAIL|UNKNOWN|N/A) + Finding
model.py        Observation, Finding (validated: evidence + explanation required), Report
scoring.py      transparent penalties, critical cap, UNKNOWN reported beside score
profiles.py     JSON policy profiles (validated; cannot touch safety behaviour)
report.py       text (simple / technical) and JSON rendering; report diff
hardening.py    Remediation = preconditions + actions + independent verify
                safe_apply: confirm -> backup manifest -> apply -> verify -> rollback on failure
                audit log (JSON lines)
cli.py          argparse CLI
```

Data flow: `collect_all()` -> `run_rules(observations, profile)` -> `calculate_score()` -> `render_text()/render_json()`.

## Automatic remediations

| Remediation | Fixes | Safety measures | Verification |
|---|---|---|---|
| `FIREWALL_ENABLE` | FIREWALL_INACTIVE | Allows the SSH port **before** enabling ufw (prevents lock-out). Skips the rule if it already exists. | `ufw status verbose`: active, SSH port allowed |
| `SSH_DISABLE_ROOT_LOGIN` | SSH_ROOT_LOGIN | Precondition: a non-root admin exists, the current config is valid, and the Include comes first. Drop-in file; `sshd -t` before reload. | `sshd -T` shows `permitrootlogin no` |
| `FIX_FILE_PERMS` | SENSITIVE_FILE_PERMS | Changes only the flagged files; original mode and owner are recorded. | `stat` + re-run of the rule |
| `AUTO_UPDATES_ENABLE` | AUTO_UPDATES_DISABLED | Its own config file (rollback = delete it); does not install packages. | `apt-config dump` |

Deliberately **not** automated: SSH password authentication (it would lock out users without keys), removing admins or users, and stopping services. These get recommendations only.

## Profiles

`profiles/default.json`, `profiles/strict.json` (server) and `profiles/grandma.json` (home user). A profile can enable or disable rules, set thresholds, override severities and change penalties. Unknown keys are rejected, so a profile cannot switch off backups, confirmation or verification.

### Using profiles

```bash
python3 -m grandmashield rules --profile default
python3 -m grandmashield rules --profile grandma
python3 -m grandmashield scan --profile strict
```

See [E11 — Configurable Rule Profiles](docs/EXPERIMENTS.md#L199)
for profile comparisons, threshold testing, invalid configuration
handling, and automated test results.

## Tests and experiments

* `python3 -m unittest discover -s tests -t . -v`: parsers, every rule (positive, negative and "no side effects on other rules"), UNKNOWN propagation, finding validation, scoring, profiles, the hardening engine (dry run, success, apply failure, verification failure, manual rollback, abort paths) and the CLI.
* `scripts/lab_state.sh`: creates 8 intentional VM security states (S0 to S7, including false-positive checks).
* `scripts/evaluate.py`: TP/FN/FP per state plus remediation results, written to `results/evaluation.csv`.
* `scripts/measure.py`: wall time, CPU, peak RSS and repeatability over N runs, idle or under load, sequential or `--parallel`.

## Limitations

See `docs/WALKTHROUGH.md`, section "Known limitations". In short: Ubuntu/Debian only (apt, ufw, systemd); the score is a policy summary, not proof of security; `sshd -T` reads the on-disk configuration; the update count depends on how fresh the apt lists are; SSH `Match` blocks are ignored by the non-root fallback parser; firewall rollback restores enabled/disabled state and the rule GrandmaShield added, not arbitrary rule sets.
