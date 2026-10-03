# Experiment notebook

> **Progress note:** VM setup and Weeks 1-5 (E01-E05) were completed in a single session on 3 Oct 2026. Later weeks are recorded on the dates they are carried out. Setup screenshots: [docs/screenshots](screenshots/).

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
- **Experiment ID:** E01
- **Date:** 2026-10-03
- **VM / OS:** VirtualBox 7.2.20, Ubuntu Server 24.04.5 LTS, 2 vCPU, 3 GB RAM
- **Snapshot:** S0-clean
- **Security state:** S0
- **Hypothesis:** Two baselines 60 s apart differ only in volatile fields.
- **Change made:** none
- **Command/configuration:** sudo grandmashield baseline -o results/baseline-root-{1,2}.json ; diff (ignoring captured_at|collected_at|duration_ms)
- **Expected result:** only timestamps and durations differ
- **Observed result:** Only captured_at, collected_at and duration_ms differ. All security fields identical (filtered diff empty).
- **Measurements:** services 636/440 ms, updates 422/331 ms, firewall 78/82 ms; all 11 collectors OK as root
- **Pass/fail:** PASS
- **Interpretation:** Security state is stable; timestamps and timings are volatile and must be ignored when comparing scans. As non-root, 5 collectors are partial (/etc/shadow, sudoers, ufw status, socket owners, sshd -T) - these require root. Found and fixed bug: sshd -T failed on Ubuntu 24.04 because /run/sshd is missing when SSH is socket-activated (v1.0.1).
- **Next action:** Week 2 - test collectors individually.
- **Evidence:** [01](screenshots/w1-01-baseline-nonroot-partial.png), [02](screenshots/w1-02-baseline-root-sshd-T-failed-bug.png), [03](screenshots/w1-03-baseline-root-1-after-fix-v1.0.1.png), [04](screenshots/w1-04-baseline-root-2.png), [05](screenshots/w1-05-diff-only-timestamps-durations.png), [06](screenshots/w1-06-diff-filtered-empty-stable.png)

## E02 - Collectors tested independently (Week 2)
- **Experiment ID:** E02
- **Date:** 2026-10-03
- **VM / OS:** VirtualBox 7.2.20, Ubuntu Server 24.04.5 LTS, 2 vCPU, 3 GB RAM
- **Snapshot:** S0-clean
- **Security state:** S0
- **Hypothesis:** Each collector returns structured data, reflects controlled changes, and reports permission problems explicitly.
- **Change made:** (A) created and deleted testuser1; (B) ran firewall collector as non-root; (C) as root; (D) ports collector as root
- **Command/configuration:** grandmashield collect users | firewall | ports
- **Expected result:** A) user appears then disappears; B) partial note, no crash; C) runtime state; D) structured sockets with scope
- **Observed result:** A) testuser1 uid 1001 kind=human can_login=true, then count 0. B) partial: "ufw status: permission - used configured state instead". C) active=false, method=runtime, default_incoming=null (ufw shows no policy while inactive). D) 53 loopback (systemd-resolve), 68 specific (systemd-networkd, DHCP), 22 all (sshd).
- **Measurements:** -
- **Pass/fail:** PASS (4/4)
- **Interpretation:** Collectors return JSON consumed by the rule engine, not printed text. Permission failures are explicit, never silent. Ports collector distinguishes loopback-only services from network-exposed ones, which EXPOSED_PORTS relies on.
- **Next action:** Week 3 - finding model.
- **Evidence:** [01](screenshots/w2-01-test-a-new-user-detected.png), [02](screenshots/w2-02-test-a-user-removed-count-0.png), [03](screenshots/w2-03-test-b-nonroot-firewall-partial.png), [04](screenshots/w2-04-test-c-root-firewall-runtime.png), [05](screenshots/w2-05-test-d-ports-scope.png)

## E03 - Common finding model (Week 3)
- **Experiment ID:** E03
- **Date:** 2026-10-03
- **VM / OS:** VirtualBox 7.2.20, Ubuntu Server 24.04.5 LTS, 2 vCPU, 3 GB RAM
- **Snapshot:** S0-clean
- **Security state:** S0
- **Hypothesis:** All findings share one validated structure; findings without evidence or explanation are rejected.
- **Change made:** none
- **Command/configuration:** python3 -m unittest tests.test_model_scoring_profiles -v ; sudo grandmashield scan --json --no-observations
- **Expected result:** validation tests pass; findings from different categories have identical fields
- **Observed result:** 15/15 tests OK (rejects_missing_evidence, rejects_missing_explanation, rejects_bad_severity, valid_and_serialisable). 3 findings from 3 categories share one structure: FIREWALL_INACTIVE (network, evidence: tool/active/method), SECURITY_UPDATES_PENDING (updates, evidence: security_updates/all_updates/packages/package_lists_age_days), SSH_PASSWORD_AUTH (ssh, evidence: passwordauthentication/sshd_running).
- **Measurements:** -
- **Pass/fail:** PASS
- **Interpretation:** Observation (evidence) -> Finding -> Risk (why) -> Recommendation (do) -> Remediation (id) are separate fields, so one reporter displays every category. Traceability is enforced in code (validate_finding), not by convention.
- **Next action:** Week 4 - positive/negative rule tests on the VM.
- **Evidence:** [01](screenshots/w3-01-model-tests-15-ok.png), [02](screenshots/w3-02-finding-json-structure.png), [03](screenshots/w3-03-three-categories-same-structure.png), [04](screenshots/w3-04-model-py-report-class.png)

## E04 - Rules: controlled positive/negative tests (Week 4)
- **Experiment ID:** E04
- **Date:** 2026-10-03
- **VM / OS:** VirtualBox 7.2.20, Ubuntu Server 24.04.5 LTS, 2 vCPU, 3 GB RAM
- **Snapshot:** S0-clean
- **Security state:** S0 with temporary controlled changes, each reverted
- **Hypothesis:** Each rule triggers only when its condition is true and disappears when the condition is removed.
- **Change made / Observed** (matching lines, weakened → restored):
  1. FIREWALL_INACTIVE: ufw disabled -> enabled : 1 -> 0
  2. SENSITIVE_FILE_PERMS: chmod 644 /etc/shadow -> 640 : 1 -> 0
  3. ASLR_DISABLED: randomize_va_space 0 -> 2 : 2 -> 0 (2 = the word ASLR appears in title and explanation of ONE finding; grep -c counts lines)
  4. TOO_MANY_ADMINS: +2 sudo users (3 admins > threshold 2) -> removed : 1 -> 0
  5. WORLD_WRITABLE_ETC: /etc/gs-test.conf mode 666 -> deleted : 1 -> 0
- **Command/configuration:** sudo grandmashield scan | grep -c "FINDING TITLE"
- **Expected result:** finding present when weakened, absent when restored
- **Measurements:** -
- **Pass/fail:** PASS (5/5 rules). Also automated: tests/test_rules.py checks all 17 rules positive + negative + no side effects on other rules.
- **Interpretation:** Rules react only to their intended condition. Measurement note: grep -c counts lines, not findings - JSON output is the precise method.
- **Next action:** Week 5 - full scan report (text + JSON).
- **Evidence:** [01](screenshots/w4-01-rule-firewall-1-to-0.png), [02](screenshots/w4-02-rule-file-perms-1-to-0.png), [03](screenshots/w4-03-rule-aslr-2-to-0.png), [04](screenshots/w4-04-rule-too-many-admins-1-to-0.png), [05](screenshots/w4-05-rule-world-writable-1-to-0.png)

## E05 - Rule engine and reporting (Week 5)
- **Experiment ID:** E05
- **Date:** 2026-10-03
- **VM / OS:** VirtualBox 7.2.20, Ubuntu Server 24.04.5 LTS, 2 vCPU, 3 GB RAM
- **Snapshot:** S0-clean
- **Security state:** S0
- **Hypothesis:** One command produces a complete, coherent assessment (text + JSON) without changing the machine, and reports UNKNOWN instead of false 'secure' when data is missing.
- **Change made:** none
- **Command/configuration:** sudo grandmashield scan -t ; sudo grandmashield scan -o results/scan-week5.json ; grandmashield report results/scan-week5.json ; grandmashield scan (non-root)
- **Expected result:** sorted findings with evidence; JSON re-renders identically; non-root shows unknown checks
- **Observed result:** Score 76/100. 3 MEDIUM findings (FIREWALL_INACTIVE, SECURITY_UPDATES_PENDING: 10 security / 31 total, SSH_PASSWORD_AUTH), each with evidence. Breakdown -8 x3. Passed 13, Not applicable 1 (FIREWALL_DEFAULT_ALLOW - only evaluated when firewall active). Saved JSON re-rendered by 'report'. Non-root: 'Could not check (2): EMPTY_PASSWORD_ACCOUNT (/etc/shadow not readable), SUDO_NOPASSWD (sudoers not readable)' - 3 findings, 2 unknown.
- **Measurements:** -
- **Pass/fail:** PASS
- **Interpretation:** Rule outcomes are PASS / FAIL / UNKNOWN / NOT_APPLICABLE; missing data never counts as secure. Scan is read-only and useful before any hardening code exists.
- **Next action:** Week 6 - transparent scoring.
- **Evidence:** [01](screenshots/w5-01-scan-technical-part1.png), [02](screenshots/w5-02-scan-technical-part2-breakdown.png), [03](screenshots/w5-03-scan-saved-json-report.png), [04](screenshots/w5-04-report-from-json.png), [05](screenshots/w5-05-nonroot-could-not-check.png)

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
