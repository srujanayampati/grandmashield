# Experiment notebook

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
- **Evidence:** [01](screenshots/w4_01_Firewall_Insecure_Finding.jpeg), [02](screenshots/w4_02_Firewall_Secure_Passed.jpeg), [03](screenshots/w4_03_Sensitive_Permissions_Insecure.jpeg), [04](screenshots/w4_04_Sensitive_Permissions_Restored_Passed.jpeg), [05](screenshots/w4_05_ASLR_Disabled_Finding.jpeg), [06](screenshots/w4_06_ASLR_Restored_Passed.jpeg), [07](screenshots/w4_07_Too_Many_Admins_Finding.jpeg), [08](screenshots/w4_08_Admins_Restored_Passed.jpeg), [09](screenshots/w4_09_World_Writable_ETC_Finding.jpeg), [10](screenshots/w4_10_World_Writable_ETC_Restored_Passed.jpeg)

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

## E06 - Transparent scoring and profile experiments (Week 6)
- **Experiment ID:** E06
- **Date:** 2026-10-08
- **VM / OS:** VirtualBox 7.2.20, Ubuntu Server 24.04.5 LTS, 2 vCPU, 3 GB RAM
- **Snapshot:** S6-before-scoring
- **Security state:** S0 / baseline state
- **Hypothesis:** Severity penalties should produce predictable score changes; the score should explain exactly why points were lost; stricter profiles should be able to change rule severity/thresholds without changing the underlying observations.
- **Change made:** Added transparent score explanation to the technical report; added regression tests for severity penalties; tested default and strict profiles.
- **Command/configuration:** `python3 -m unittest tests.test_model_scoring_profiles -v`; `python3 -m unittest discover -s tests -t . -v`; `sudo grandmashield scan -t`; strict-profile scan; saved JSON reports under `results/`
- **Expected result:** Each severity has a documented penalty; score changes predictably when severity changes; technical output explains deductions; strict profile produces a different result from the default profile when its thresholds/severity overrides apply.
- **Observed result:** Default profile scored 76/100 with three MEDIUM findings: FIREWALL_INACTIVE, SECURITY_UPDATES_PENDING and SSH_PASSWORD_AUTH. The report explained the score as starting at 100, MEDIUM findings contributing -24, final score 76. Strict profile scored 61/100 because SSH_PASSWORD_AUTH was raised from MEDIUM to HIGH and EXPOSED_PORTS became a finding under the stricter allowed-port threshold. Strict breakdown: -15 HIGH SSH_PASSWORD_AUTH, -8 MEDIUM EXPOSED_PORTS, -8 MEDIUM FIREWALL_INACTIVE, -8 MEDIUM SECURITY_UPDATES_PENDING.
- **Measurements:** Default penalties: CRITICAL -30, HIGH -15, MEDIUM -8, LOW -3, INFO 0. Regression test confirmed MEDIUM = 92 and HIGH = 85 for a single finding. Scoring/profile test subset: 16 tests passed. Full suite: 51 tests passed.
- **Pass/fail:** PASS
- **Interpretation:** The score is a transparent summary rather than an unexplained security label. Every deduction can be traced to a finding and severity. Profiles can change policy decisions such as severity and thresholds while the underlying collected observations remain the same. The scoring weights are policy choices, not objective measures of security.
- **Next action:** Week 7 - design and test dry-run hardening, followed by safe firewall remediation with verification and rollback support.
- **Evidence:** [01](screenshots/w6-01-transparent-score-explanation.png), [02](screenshots/w6-02-default-profile-score.png), [03](screenshots/w6-03-strict-profile-score.png), [04](screenshots/w6-04-scoring-regression-test.png), [05](screenshots/w6-05-full-test-suite.png), [06](screenshots/w6-06-staged-week6-files.png)

## E07 - Dry-run and safe firewall hardening (Week 7)
- **Experiment ID:** E07
- **Date:** 2026-10-09
- **VM / OS:** VirtualBox 7.2.20, Ubuntu Server 24.04.5 LTS, 2 vCPU, 3 GB RAM
- **Snapshot:** S7-before-dry-run
- **Security state:** S0 with firewall initially inactive
- **Hypothesis:** A dry-run should show the complete remediation plan without changing the VM; applying the remediation should enable the firewall safely, preserve SSH access, create a backup/undo record, independently verify the result, and support rollback.
- **Change made:** Tested `FIREWALL_INACTIVE` remediation in dry-run mode, verified that no state changed, then applied the remediation after taking the Week 7 snapshot.
- **Command/configuration:** `sudo ufw status`; `sudo grandmashield harden FIREWALL_INACTIVE --dry-run`; `sudo ufw status verbose`; `sudo grandmashield harden FIREWALL_INACTIVE --apply`; `sudo grandmashield scan`; `sudo grandmashield scan --output results/week7-after-firewall.json`
- **Expected result:** Dry-run changes nothing. The apply operation should allow SSH before enabling UFW, enable the firewall with default deny-incoming policy, create a backup/undo record, verify the resulting state, and automatically roll back if application or verification fails.
- **Observed result:** Initial firewall state was inactive. Dry-run showed the planned commands `ufw allow 22/tcp` followed by `ufw --force enable`, together with undo commands, backup location, verification and rollback information. After the dry-run, the firewall remained inactive. The actual remediation succeeded after confirmation. Verification reported `ufw active = True`, `default incoming = deny`, and `SSH port 22 allowed = True`. A subsequent independent `ufw status verbose` confirmed the firewall was active and SSH was allowed.
- **Measurements:** Before remediation: 76/100 with 3 MEDIUM findings. After firewall remediation: 84/100 with 2 MEDIUM findings. `FIREWALL_INACTIVE` disappeared; remaining findings were SECURITY_UPDATES_PENDING and SSH_PASSWORD_AUTH. Full test suite: 51 tests passed.
- **Pass/fail:** PASS
- **Interpretation:** Dry-run mode is non-mutating and exposes the complete plan before any change. The real remediation uses preconditions, creates a backup/undo record before changes, verifies the resulting OS state independently, and supports rollback. The firewall remediation removed the expected finding and improved the score by 8 points without suppressing the remaining security findings.
- **Next action:** Week 8 - implement/test additional safe remediations while preserving dry-run, verification, backup and rollback behavior.
- **Evidence:** [01](screenshots/w7-02-firewall-before-dry-run.png), [02](screenshots/w7-03-firewall-dry-run.png), [03](screenshots/w7-04-firewall-unchanged-after-dry-run.png), [04](screenshots/w7-05-full-test-suite.png), [05](screenshots/w7-06-firewall-hardening-success.png), [06](screenshots/w7-07-firewall-independent-verification.png), [07](screenshots/w7-08-after-firewall-scan.png)

## E08 - First safe remediations: SSH root login and file permissions (Week 8)
- **Experiment ID:** E08
- **Date:** 2026-11-05
- **VM / OS:** VirtualBox 7.2.20, Ubuntu Server 24.04.5 LTS, 2 vCPU, 3 GB RAM
- **Snapshot:** S8-before-remediations
- **Security state:** S0 (76/100, firewall inactive on this VM), temporarily weakened with S2-ssh-weak and then with /etc/shadow mode 644
- **Hypothesis:** Two further remediations (SSH_DISABLE_ROOT_LOGIN and FIX_FILE_PERMS) should work end to end: the finding appears, the dry-run changes nothing, apply succeeds with independent verification, the finding disappears, SSH access is preserved, and a failure injected during apply is rolled back automatically.
- **Change made:** Weakened SSH with `sudo ./scripts/lab_state.sh S2-ssh-weak` (PermitRootLogin yes in 10-lab-weak.conf), remediated it; then weakened file permissions with `sudo chmod 644 /etc/shadow`, injected a failure, and remediated it.
- **Command/configuration:** `sudo grandmashield scan`; `sudo grandmashield harden SSH_ROOT_LOGIN`; `sudo sshd -T | grep permitrootlogin`; `sudo grandmashield harden SSH_ROOT_LOGIN --apply`; `ssh srujana@127.0.0.1 -p 2222`; `sudo grandmashield harden SENSITIVE_FILE_PERMS`; `ls -l /etc/shadow`; `sudo grandmashield harden SENSITIVE_FILE_PERMS --apply --yes --simulate-failure apply`; `sudo grandmashield harden SENSITIVE_FILE_PERMS --apply`; `sudo grandmashield history`; outputs saved in `results/week8/`
- **Expected result:** Each weakness adds one HIGH finding (-15 points). Dry-run changes nothing. Apply returns SUCCESS and VERIFIED, and the score returns to 76. The injected failure returns ROLLED_BACK with the original state restored. SSH login still works after the SSH change.
- **Observed result:** SSH weakening produced [HIGH] SSH_ROOT_LOGIN and a score of 61/100. The dry-run passed all 5 preconditions (including non-root admin srujana) and planned to write `00-grandmashield.conf` with `PermitRootLogin no`, validate with `sshd -t`, then reload SSH; afterwards `sshd -T` still reported `permitrootlogin yes`. Apply returned SUCCESS with verification `effective permitrootlogin = no (sshd -T)`, an independent `sshd -T` reported `no`, the score returned to 76/100, and a new SSH login from Windows succeeded. File-permission weakening produced [HIGH] SENSITIVE_FILE_PERMS for /etc/shadow and a score of 61/100. The dry-run planned `chmod 0640, owner root:shadow` and the file stayed `-rw-r--r--`. The injected failure returned ROLLED_BACK with "undo set_perms /etc/shadow: restored" and the file was back to `-rw-r--r--`. The real apply returned SUCCESS and VERIFIED (passwd 644, group 644, shadow 640, gshadow 640, sudoers 440), the file became `-rw-r-----`, and the score returned to 76/100. History listed SSH_DISABLE_ROOT_LOGIN applied_verified, FIX_FILE_PERMS rolled_back (simulation) and FIX_FILE_PERMS applied_verified.
- **Measurements:** Score 76 -> 61 -> 76 for each remediation (HIGH = -15). 2/2 remediations SUCCESS and VERIFIED. 1/1 injected failure rolled back with the original state restored. SSH access preserved.
- **Pass/fail:** PASS
- **Interpretation:** Together with the firewall remediation in E07, three remediations now work from finding to dry-run to apply to verification. The `00-` prefix makes the GrandmaShield drop-in take precedence because sshd uses the first value it reads. Only the intended configuration changed, and a failure during apply left no partial change.
- **Next action:** Week 9 - verification: show VERIFIED / NOT VERIFIED against intentionally broken states for each remediation.
- **Evidence:** [01](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w8-01-ssh-weak-scan-61.png), [02](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w8-02-ssh-dry-run.png), [03](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w8-03-ssh-unchanged-after-dry-run.png), [04](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w8-04-ssh-apply-success-verified.png), [05](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w8-05-ssh-login-still-works.png), [06](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w8-06-perm-weak-scan-61.png), [07](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w8-07-perm-dry-run.png), [08](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w8-08-perm-simulated-failure-rolled-back.png), [09](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w8-09-perm-apply-success-verified.png), [10](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w8-10-scan-after-both-fixes-76.png), [11](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w8-11-history.png)

## E09 - Independent verification of remediations (Week 9)
- **Experiment ID:** E09
- **Date:** 2026-11-05
- **VM / OS:** VirtualBox 7.2.20, Ubuntu Server 24.04.5 LTS, 2 vCPU, 3 GB RAM
- **Snapshot:** S8-before-remediations (state after E08)
- **Security state:** After E08 (SSH root login and file permissions remediated); firewall remediation applied on this VM at the start of the experiment
- **Hypothesis:** Verification is independent of the apply code and reads current OS state, so it should report VERIFIED when a remediation is in place, NOT VERIFIED with a concrete reason when the state is broken by hand, and VERIFIED again once restored. A verification failure during apply should trigger automatic rollback.
- **Change made:** Applied FIREWALL_ENABLE on this VM; then, for each of the three remediations, broke the hardened state by hand and restored it: removed `/etc/ssh/sshd_config.d/00-grandmashield.conf`, set `/etc/shadow` to 644, ran `ufw disable`. Injected a verification failure with `--simulate-failure verify`.
- **Command/configuration:** `sudo grandmashield harden FIREWALL_INACTIVE --apply`; `sudo grandmashield verify SSH_ROOT_LOGIN`; `sudo rm /etc/ssh/sshd_config.d/00-grandmashield.conf`; `sudo grandmashield harden SSH_ROOT_LOGIN --apply --yes`; `sudo grandmashield verify SENSITIVE_FILE_PERMS`; `sudo chmod 644|640 /etc/shadow`; `sudo grandmashield verify FIREWALL_INACTIVE`; `sudo ufw disable`; `sudo ufw --force enable`; `sudo grandmashield harden SENSITIVE_FILE_PERMS --apply --yes --simulate-failure verify`; `sudo grandmashield history --audit 40`; outputs saved in `results/week9/`
- **Expected result:** VERIFIED -> NOT VERIFIED (with reason) -> VERIFIED for each of the three remediations; ROLLED_BACK with the original state restored when verification fails during apply.
- **Observed result:** Firewall remediation on this VM returned SUCCESS with `ufw active = True`, `default incoming = deny`, `SSH port 22 allowed = True`. SSH: VERIFIED (`effective permitrootlogin = no (sshd -T)`); after removing the drop-in, NOT VERIFIED (`effective permitrootlogin = yes`); after re-applying, VERIFIED. File permissions: VERIFIED (shadow 0o640 root:shadow); after `chmod 644`, NOT VERIFIED (`/etc/shadow: 0o644`, "still unsafe: /etc/shadow"); after `chmod 640`, VERIFIED. Firewall: VERIFIED; after `ufw disable`, NOT VERIFIED (`ufw active = False`, `default incoming = None`, `SSH port 22 allowed = False`); after `ufw --force enable`, VERIFIED. Injected verification failure: the permission change was applied, verification reported NOT VERIFIED ("simulated verification failure"), the result was ROLLED_BACK with "undo set_perms /etc/shadow: restored", and `/etc/shadow` was back to `-rw-r--r--`; a normal apply then returned SUCCESS and VERIFIED. The audit log recorded plan, backup_created, action_applied, verified/verification_failed and rollback_done events. After removing the lab weakness, the final scan scored 84/100 with 2 finding(s).
- **Measurements:** 3/3 remediations detected correctly in all three states (9/9 verification results as expected: 6 VERIFIED, 3 NOT VERIFIED). 1/1 verification failure rolled back automatically with the original state restored. Final score 84/100. Full test suite: 51 tests OK.
- **Pass/fail:** PASS
- **Interpretation:** Verification does not trust the apply step or a command's return code; it re-reads OS state (`sshd -T`, `stat`, `ufw status verbose`) and reports the concrete reason when the state is wrong. A remediation that cannot be verified is rolled back rather than left half-applied. Limitation: `sshd -T` reports the configuration on disk that a reloaded daemon would use, not the in-memory state of an unreloaded daemon.
- **Next action:** Week 10 - backup, rollback and failure handling: manual rollback of applied changes and documentation of where rollback is incomplete.
- **Evidence:** [01](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w9-01-ssh-verified-then-not-verified.png), [02](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w9-02-perm-not-verified-then-verified.png), [03](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w9-03-firewall-not-verified-then-verified.png), [04](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w9-04-failed-verification-auto-rollback.png), [05](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w9-05-audit-log.png), [06](https://github.com/srujanayampati/grandmashield/blob/main/docs/screenshots/w9-06-final-scan.png)

## E10 - Backup, rollback and failure handling (Week 10)

- **Experiment ID:** E10
- **Date:** November 2026 (exact experiment date not recorded)
- **VM / OS:** VirtualBox 7.2.20, Ubuntu Server 24.04.5 LTS, 2 vCPU, 3 GB RAM
- **Snapshot:** Not recorded
- **Security state:** Controlled test environment using temporary files and mocked commands; no live firewall or SSH configuration changes.
- **Hypothesis:** GrandmaShield should create backups before remediation, restore original file contents and permissions during rollback, safely handle partially completed actions, and prevent unnecessary undo operations when commands never started.
- **Change made:** Improved rollback verification, backup failure handling, partial-action rollback and command execution failure handling. Added four automated regression tests.
- **Command/configuration:** `python3 -m unittest discover -s tests -q`; tested rollback verification, backup failure handling, partial file-action failure and command failure before execution.
- **Expected result:** Rollback restores original file contents and permissions. Backup failures abort remediation before any changes occur. Partially completed file actions are rolled back automatically. Commands that definitely never started are excluded from automatic undo.
- **Observed result:** Rollback verification was improved to check restored file contents and permissions. Backup failures correctly aborted remediation. Partially completed file actions were included in automatic rollback. Commands known not to have started were excluded from automatic undo. Audit logs recorded failures and rollback outcomes.
- **Measurements:** Four additional automated tests. Complete test suite: 55 tests passed.
- **Pass/fail:** PASS (automated tests).
- **Interpretation:** GrandmaShield's remediation process handles several important failure scenarios without leaving unintended file changes. Backup creation, rollback verification and failure handling improve the safety of automated remediation. Known limitation: a crash before automatic rollback completes may leave an attempted-action count that includes a command that never started. Crash-interruption recovery and real firewall command rollback have not been fully validated.
- **Next action:** Week 11 - verify configurable rule profiles and policy thresholds.
- **Evidence:** [01](screenshots/w10-01-backup-manifest.png), [02](screenshots/w10-02-rollback-permissions-test-failed.png), [03](screenshots/w10-03-rollback-verification-fix.png), [04](screenshots/w10-04-rollback-permissions-test-passed.png), [05](screenshots/w10-05-full-test-suite.png), [06](screenshots/w10-06-backup-failure-handling.png), [07](screenshots/w10-07-partial-action-failure-before-fix.png), [08](screenshots/w10-08-partial-action-rollback-after-fix.png), [09](screenshots/w10-09-full-test-suite-after-fixes.png), [10](screenshots/w10-10-command-rollback-before-fix.png), [11](screenshots/w10-11-command-rollback-after-fix.png), [12](screenshots/w10-12-missing-executable-detection.png), [13](screenshots/w10-13-uncertain-command-rollback.png), [14](screenshots/w10-14-final-test-suite.png), [15](screenshots/w10-15-rollback-audit-evidence.png)

## E11 - Configurable rule profiles (Week 11)

- **Experiment ID:** E11
- **Date:** 2026-11-18
- **VM / OS:** VirtualBox 7.2.20, Ubuntu Server 24.04.5 LTS, 2 vCPU, 3 GB RAM
- **Snapshot:** Not recorded
- **Security state:** Existing Ubuntu VM security configuration; profile scans performed without root privileges. Threshold testing used simulated administrator accounts.
- **Hypothesis:** Different security profiles should enable different rules and produce different security assessments without modifying the rule engine. Changing a configured threshold should change the corresponding rule outcome, while invalid configurations should be rejected.
- **Change made:** Verified default, grandma and strict profiles. Tested configurable administrator thresholds using simulated observations. Verified invalid configuration rejection and added three integration tests.
- **Command/configuration:** `python3 -m grandmashield rules --profile default`; `python3 -m grandmashield rules --profile grandma`; `python3 -m grandmashield scan --profile default`; `python3 -m grandmashield scan --profile strict`; `python3 -m unittest discover -s tests -q`.
- **Expected result:** The default profile enables all 17 rules. The grandma profile disables SSH_PASSWORD_AUTH. Strict policy settings produce different findings and scoring. Changing the administrator threshold changes the TOO_MANY_ADMINS result. Invalid configurations are rejected.
- **Observed result:** Default enabled 17/17 rules. Grandma enabled 16/17 rules, disabling SSH_PASSWORD_AUTH. Default scan scored 84/100 with two findings. Strict scan scored 69/100 with three findings. Five simulated administrator accounts produced FAIL when max_admins=2 and PASS when max_admins=100. Unknown configuration keys, unknown rule IDs and invalid threshold types were rejected.
- **Measurements:** Default score 84/100; strict score 69/100. Threshold outcomes: FAIL at 2, PASS at 100. Three additional integration tests. Complete test suite: 58 tests passed. Three checks were UNKNOWN in non-root scans.
- **Pass/fail:** PASS
- **Interpretation:** GrandmaShield supports multiple security policies using configuration rather than changes to the security rules. Profiles control rule selection, thresholds, severities and scoring penalties. The same engine produces different assessments under different policies. Configuration validation prevents unsupported settings from being silently accepted. Non-root scans explicitly report checks that cannot be completed.
- **Next action:** None within the Week 10–11 scope.
- **Evidence:** [01](screenshots/w11-01-profile-configurations.png), [02](screenshots/w11-02-default-profile-rules.png), [03](screenshots/w11-03-grandma-profile-rules.png), [04](screenshots/w11-04-threshold-configuration-test.png), [05](screenshots/w11-05-invalid-configuration-rejection.png), [06](screenshots/w11-06-final-test-suite.png), [07](screenshots/w11-07-two-profile-scan-comparison.png)



## E12 - Plain-language security findings (Week 12)

- **Experiment ID:** E12
- **Date:** 2026-11-18
- **VM / OS:** VirtualBox 7.2.20, Ubuntu Server 24.04.5 LTS, 2 vCPU, 3 GB RAM
- **Snapshot:** Not recorded
- **Security state:** Existing Ubuntu VM configuration; scans were run without root privileges. No remediation or system configuration changes were made during this experiment.
- **Hypothesis:** Security findings can be explained in language that a non-technical user can understand while retaining the underlying technical evidence and recommendations for technical review.
- **Change made:** Revised the user-facing titles, explanations ("why") and suggested actions ("do") for all 17 GrandmaShield rules. Kept the technical evidence and remediation information available in the report. Updated the CLI test expectation for the revised firewall wording.
- **Command/configuration:** `./grandmashield-run scan --profile grandma`; `./grandmashield-run scan --profile grandma --technical`; `./grandmashield-run rules`; `python3 -m unittest discover -s tests -t . -v`.
- **Expected result:** All enabled rules should have clear user-facing explanations and suggested actions. Plain-language and technical reports should both render. Checks that cannot be evaluated should be labelled UNKNOWN rather than treated as secure.
- **Observed result:** The rule listing showed 17/17 rules enabled in the `default` profile. The `grandma` profile scan produced a score of 100/100 and no findings requiring attention, but explicitly reported 4 UNKNOWN checks: `FIREWALL_DEFAULT_ALLOW`, `EMPTY_PASSWORD_ACCOUNT`, `SUDO_NOPASSWD` and `SECURITY_UPDATES_PENDING`. The technical report retained the score breakdown and list of passed checks. Both reports displayed the limitation that the scan was run without root privileges.
- **Measurements:** All 17 rules had non-empty `why`, `do` and `recommendation` fields. The saved outputs were `results/week12/plain-language-scan.txt`, `results/week12/technical-scan.txt` and `results/week12/rule-status.txt`. The complete test suite at this stage contained 72 tests (the Week 13 full-suite run also covers the final combined codebase).
- **Pass/fail:** PASS for implementation and report-generation checks. **Independent non-technical tester validation is pending**, so the user-understanding checkpoint is not yet signed off.
- **Interpretation:** The reports distinguish between findings that require attention and checks that could not be evaluated. The 100/100 score must not be interpreted as proof that every security check passed because four checks were UNKNOWN. The wording changes improve accessibility, but actual comprehension still needs to be checked with an independent non-technical tester.
- **Next action:** Ask a person unfamiliar with Linux to review at least 10 findings without first explaining them. Ask what the problem is and what action they would take; record their own words, whether they understood, and any wording changes in the non-expert explanation table below.
- **Evidence:** `results/week12/plain-language-scan.txt`; `results/week12/technical-scan.txt`; `results/week12/rule-status.txt`; screenshots: [01 - plain-language grandma profile scan](screenshots/w12-01-grandma-profile-plain-language-scan.png), [02 - technical scan with score breakdown](screenshots/w12-02-technical-scan-score-breakdown.png).

## E13 - Robustness and safe handling of unexpected states (Week 13)

- **Experiment ID:** E13
- **Date:** 2026-11-18
- **VM / OS:** VirtualBox 7.2.20, Ubuntu Server 24.04.5 LTS, 2 vCPU, 3 GB RAM
- **Snapshot:** Not recorded
- **Security state:** Tests used mocked command results, temporary files and controlled test fixtures where appropriate. No intentional damage was made to the live Ubuntu system.
- **Hypothesis:** When required commands, files or permissions are unavailable, commands time out, configuration is malformed, or a collector encounters an unexpected state, GrandmaShield should report an explicit error or UNKNOWN/partial result rather than inventing a security conclusion or silently ignoring the problem.
- **Change made:** Strengthened command and file error handling in the runner; made collector failures visible as UNKNOWN observations; preserved unexpected service states; added handling and tests for permission errors during collection, including partial results for optional sudoers inspection and world-writable directory traversal. Added a documented robustness test matrix.
- **Command/configuration:** `python3 -m unittest tests.test_runner tests.test_collector_robustness -v`; `python3 -m unittest discover -s tests -t . -v`; malformed JSON profile test in `tests/test_model_scoring_profiles.py`; matrix documented in `docs/week13-robustness-matrix.md` and copied to `results/week13/robustness-test-matrix.md`.
- **Expected result:** Missing commands, timeouts, permission errors, missing files, malformed configuration/output and unexpected collector/service states should produce explicit, testable outcomes. The full test suite and focused robustness tests should pass.
- **Observed result:** The focused runner and collector robustness tests passed 14/14. The full test suite passed 72/72. The 13-scenario robustness matrix records PASS for the tested scenarios, including missing command, timeout, command/file permission errors, malformed JSON profile, malformed UFW output, unexpected service state, unexpected collector exception and partial directory traversal.
- **Measurements:** Focused robustness tests: 14 passed in 0.116 seconds. Full test suite: 72 passed (latest saved run: 1.897 seconds). Evidence files: `results/week13/focused-robustness-tests.txt`, `results/week13/full-test-suite.txt` and `results/week13/robustness-test-matrix.md`.
- **Pass/fail:** PASS for the automated robustness test matrix and full test suite.
- **Interpretation:** GrandmaShield now has explicit failure paths for the tested error conditions. A failed or incomplete check is surfaced rather than silently treated as secure. The test matrix is based on automated tests and controlled fixtures; it does not claim that every failure mode has been induced on a live system.
- **Next action:** Review the test matrix and evidence files during final project review. The screenshots uploaded with this notebook update show repository setup and Week 12 scan/report evidence; they do not visibly show the Week 13 robustness test execution, so the saved test outputs and matrix remain the primary Week 13 evidence.
- **Evidence:** `results/week13/focused-robustness-tests.txt`; `results/week13/full-test-suite.txt`; `results/week13/robustness-test-matrix.md`; `docs/week13-robustness-matrix.md`.


## E14 - CLI and audit verification (Week 14)

- **Experiment ID:** E14
- **Date:** 2026-11-24
- **VM / OS:** VirtualBox 7.2.20, Ubuntu Server 24.04.5 LTS, 2 vCPU, 3 GB RAM
- **Snapshot:** Not recorded
- **Security state:** CLI and security checks were performed on the original project VM and a separate clean Ubuntu VM. SSH root-login and firewall hardening were verified on the original VM. The clean VM already had its firewall active, so no additional firewall changes were made during its verification.
- **Hypothesis:** GrandmaShield should provide a usable command-line interface for security assessment and hardening, reject invalid commands safely, report incomplete checks when privileges are unavailable, independently verify remediation results, and record security actions in its audit history.
- **Change made:** Verified CLI help and available commands, invalid-command handling, non-root scan behaviour, rule listing, scan and report commands, SSH root-login remediation, firewall configuration, rollback rejection for an already-rolled-back change, and audit history. Repeated the CLI and test-suite checks in a separate clean VM.
- **Command/configuration:** `python3 -m unittest discover -s tests -t . -v`; `sudo python3 -m grandmashield scan --technical --output results/week14/week14-scan.json`; `sudo python3 -m grandmashield report results/week14/week14-scan.json`; `sudo python3 -m grandmashield verify SSH_DISABLE_ROOT_LOGIN`; `sudo python3 -m grandmashield verify FIREWALL_INACTIVE`; `sudo python3 -m grandmashield history --audit 20`.
- **Expected result:** CLI commands should display correct usage, invalid input should be rejected, non-root scans should identify unavailable checks as UNKNOWN, hardening should satisfy its preconditions, independent verification should confirm the effective settings, and audit history should record security actions.
- **Observed result:** The CLI displayed its available commands and rejected an invalid command. The rules command displayed 17 enabled rules. The original VM scan scored 84/100 (Fair), with two medium findings and 15 passed rules. SSH root-login verification reported VERIFIED with `permitrootlogin=no`. Firewall verification confirmed UFW active, default incoming traffic denied, and SSH port 22 allowed. The repeated rollback request returned ABORTED because the selected change had already been rolled back. In the clean VM, all 72 tests passed, the privileged scan scored 92/100 (Good), and the non-root scan reported three incomplete checks. A fresh scan event was confirmed in the clean VM audit history.
- **Measurements:** Original VM scan: 84/100, two medium findings, 15 passed rules. Clean VM scan: 92/100, one medium finding. Clean VM full test suite: 72 tests passed. The previously saved 84/100 report was an original VM report, not a newly generated clean VM report.
- **Pass/fail:** PASS for the documented CLI, hardening verification, audit checks and clean VM test-suite checks. The repeated rollback check safely returned ABORTED; it did not test a fresh rollback of an applied change.
- **Interpretation:** GrandmaShield provides command-line assessment, reporting, hardening, verification and audit capabilities. The clean VM checks demonstrate that the project and its test suite also work in a separate environment. The scan scores describe the respective VM states and should not be treated as directly interchangeable.
- **Next action:** Continue with performance measurement, repeatability analysis and final project evaluation.
- **Evidence:** `docs/week14-cli-audit.md`; `results/week14/week14-scan.json`; `results/week14/audit-log.txt`; `results/week14/cli-help.txt`; `results/week14/invalid-command.txt`; `results/week14/non-root-scan.txt`; `docs/screenshots/w14-01-cli-help-commands.png` through `docs/screenshots/w14-11-clean-vm-fresh-audit-event.png`.

## E15 - Performance measurement and repeatability (Week 15)

- **Experiment ID:** E15
- **Date:** 2026-11-25
- **VM / OS:** Ubuntu Server 24.04.5 LTS, Linux kernel 6.8.0-149-generic, aarch64 architecture, 2 CPUs, 3.8 GiB RAM, 2.1 GiB swap
- **Snapshot:** Not recorded
- **Security state:** Sequential and parallel security scans were measured under idle and moderately loaded conditions. One background CPU worker was used for each moderately loaded condition. No fixed CPU-utilization percentage was calibrated.
- **Hypothesis:** GrandmaShield security assessments should have measurable execution overhead and should produce consistent security scores, rule outcomes and findings across repeated scans under idle and moderately loaded conditions.
- **Change made:** Used and reviewed `scripts/measure.py` to measure wall-clock execution time, CPU time, peak resident memory, security scores, findings and individual collector execution times. Added warm-up handling, recorded VM configuration, collected 10 measured scans for each of four configurations (sequential idle, sequential moderate load, parallel idle and parallel moderate load), and documented the results.
- **Command/configuration:** Sequential idle: `sudo python3 scripts/measure.py --runs 10 --warmup 1`; sequential moderate load: `sudo python3 scripts/measure.py --runs 10 --moderate-load --warmup 1`; parallel idle: `sudo python3 scripts/measure.py --runs 10 --parallel --warmup 1`; parallel moderate load: `sudo python3 scripts/measure.py --runs 10 --parallel --moderate-load --warmup 1`; full test suite: `python3 -m unittest discover -s tests -t . -v`.
- **Expected result:** The measurement process should record scan overhead under both conditions, account for startup noise through a discarded warm-up scan, and allow security findings and rule outcomes to be compared across at least 10 measured runs per condition.
- **Observed result:** All four configurations completed 10 measured scans after one discarded warm-up scan each. Sequential idle recorded 0.3601 ± 0.0052 seconds wall time, 0.193 seconds CPU time and 80.97 MB peak RSS. Sequential moderate load recorded 0.3981 ± 0.0039 seconds wall time, 0.205 seconds CPU time and 80.98 MB peak RSS. Parallel idle recorded 0.2189 ± 0.0051 seconds wall time, 0.210 seconds CPU time and 81.32 MB peak RSS. Parallel moderate load recorded 0.2936 ± 0.0206 seconds wall time, 0.209 seconds CPU time and 81.34 MB peak RSS. Sequential scans retained a score of 89 with findings `REBOOT_REQUIRED` and `SSH_PASSWORD_AUTH`; parallel scans retained a score of 92 with finding `SSH_PASSWORD_AUTH`. Rule outcomes and findings were identical across all 10 runs within each configuration.
- **Measurements:** Within the sequential configuration, wall time increased by approximately 10.55% under moderate load and CPU time increased by approximately 6.07%; peak RSS increased by 0.01 MB. Within the parallel configuration, wall time increased from 0.2189 to 0.2936 seconds under moderate load. Peak RSS changed from 81.32 to 81.34 MB. All four configurations achieved 10/10 repeatability for rule outcomes and findings. The complete project test suite passed 72 tests.
- **Pass/fail:** PASS for all four 10-run measurement sets and their recorded repeatability comparisons. The full unittest suite also passed 72/72.
- **Interpretation:** The measurements show that GrandmaShield has measurable scan overhead under sequential and parallel execution. Security scores, rule outcomes and findings remained stable across the 10 measured runs within each configuration. Moderate load used one background CPU worker and was not a calibrated utilization benchmark.
- **Next action:** Use the measurement results as input to the final project evaluation and release work.
- **Evidence:** `scripts/measure.py`; `results/measure-sequential-idle.csv`; `results/measure-sequential-moderate.csv`; `results/measure-parallel-idle.csv`; `results/measure-parallel-moderate.csv`; `results/week15-vm-config.txt`; `docs/week15-performance-measurement.md`; Week 15 screenshots in `docs/screenshots/`.

## E16 - Integrated improvement: parallel collectors (Week 16)

- **Experiment ID:** E16
- **Date:** 2026-11-25
- **VM / OS:** VirtualBox on macOS (Apple Silicon), Ubuntu Server 24.04.5 LTS, Linux kernel 6.8.0-146-generic, aarch64 architecture, 2 CPUs, 1.9 GiB RAM (2048 MB VM setting), 2.0 GiB swap
- **Snapshot:** Not used. The VM was returned to its clean state with `sudo ./scripts/lab_state.sh restore` before measuring.
- **Security state:** Clean state, score 89/100 with `SSH_PASSWORD_AUTH` (MEDIUM) and `REBOOT_REQUIRED` (LOW), the same findings pattern as the Week 15 measurements.
- **Hypothesis:** Running the collectors in parallel (`--parallel`) will reduce the mean scan wall time by at least 30% without changing the security score, findings or rule outcomes.
- **Change made:** One factor was changed: collector execution mode (sequential vs parallel). `scripts/measure.py` from Week 15 was used without modification. Both conditions were measured back to back on the same VM under idle conditions, so that the baseline and the improvement are directly comparable.
- **Command/configuration:** `sudo python3 scripts/measure.py --runs 10 --warmup 1`; `sudo python3 scripts/measure.py --runs 10 --warmup 1 --parallel`.
- **Expected result:** Parallel mode should reduce wall time because the two slowest collectors (`services` and `updates`) are independent and can overlap, while score, findings and rule outcomes stay identical.
- **Observed result:** Sequential: mean wall time 0.555 s (sd 0.011, min 0.544, max 0.579), mean CPU time 0.304 s, mean peak RSS 80.98 MB, score 89, 10/10 identical outcomes and findings. Slowest collectors: services 255 ms, updates 209 ms, firewall 33 ms, ssh 7 ms. Parallel: mean wall time 0.329 s (sd 0.009, min 0.319, max 0.344), mean CPU time 0.323 s, mean peak RSS 80.94 MB, score 89, 10/10 identical outcomes and findings.
- **Measurements:** Wall time reduced by 0.226 s (40.7%). CPU time increased by 0.019 s (6.3%) because of concurrency overhead. Peak RSS unchanged. The two sets do not overlap: the slowest parallel scan (0.344 s) was faster than the fastest sequential scan (0.544 s).
- **Pass/fail:** PASS. The hypothesis (at least 30% reduction) is supported, and correctness was unchanged in all 20 scans.
- **Interpretation:** Parallel collection overlaps the waiting time of the slow `services` and `updates` collectors. It finishes the scan sooner but does slightly more total CPU work. Per-collector times are not comparable between modes, because in parallel mode the collectors share two CPUs and partly measure time spent waiting for each other; total wall time is the correct metric. The parallel scan cannot be faster than its slowest collector (about 286 ms for `services`). Absolute times differ from Week 15 (0.360 s) because a different VM was used, which is why both conditions were measured on the same VM.
- **Next action:** Consider making parallel collection the default scan mode. Continue with the final evaluation (Week 17).
- **Evidence:** `docs/week16-integrated-improvement.md`; `results/week16/measure-sequential-idle.csv`; `results/week16/measure-parallel-idle.csv`; `results/week16/week16-vm-config.txt`.

## E17 - Final evaluation across security states (Week 17)

- **Experiment ID:** E17
- **Date:** 2026-11-25
- **VM / OS:** VirtualBox on macOS (Apple Silicon), Ubuntu Server 24.04.5 LTS, Linux kernel 6.8.0-151-generic, aarch64 architecture, 2 CPUs, 2 GB RAM
- **Snapshot:** S0-clean (clean baseline, score 92/100), restored before every state
- **Security state:** S0-baseline, S1-firewall-off, S2-ssh-weak, S3-perms, S4-accounts, S5-services, S6-all-weak, S7-false-positive
- **Hypothesis:** GrandmaShield should detect every finding that a lab state adds, should not report findings that the state does not cause (including in the S7 false-positive state), and its safe remediations should remove the targeted findings without breaking SSH access.
- **Change made:** No code changes. For each state the VM was powered off, `S0-clean` was restored, the state was created with `lab_state.sh`, and `evaluate.py` was run with `--remediate`. Results were copied to the host before the next restore. A check of the saved `evaluation.csv` files showed that the first runs of S2, S3 and S4 had been made without a restore; these runs were discarded and repeated after a correct restore. Each final result file contains only the S0-baseline row and its own state's row.
- **Command/configuration:** `sudo python3 scripts/evaluate.py --state S0-baseline`; for each state: `sudo ./scripts/lab_state.sh <state>` then `sudo python3 scripts/evaluate.py --state <state> --remediate`.
- **Expected result:** TP equal to the expected count and FN=0 for every state, FP=0 (especially in S7), and all applicable remediations successful.
- **Observed result:** 23 of 25 expected findings were detected. Both missed findings were `AUTO_UPDATES_DISABLED` in S5 and S6. Investigation showed that `/etc/apt/apt.conf.d/99grandmashield-auto-upgrades` (created earlier by GrandmaShield's own `AUTO_UPDATES_ENABLE` remediation) overrides the lab script's change to `20auto-upgrades`; `apt-config dump` still reported `APT::Periodic::Unattended-Upgrade "1"`, so automatic updates were genuinely enabled and the detector was correct. After temporarily moving the override file aside, a re-scan reported `AUTO_UPDATES_DISABLED`, confirming the rule works. One false positive occurred: `EXPOSED_PORTS` in S1, which disappeared on a re-scan a few minutes later and is attributed to a short-lived system port. S7 produced no findings (score 100). All 6 attempted remediations succeeded. In S7, `PasswordAuthentication no` removed password SSH access for the evaluator until the lab change was reverted.
- **Measurements:** Expected findings 25; TP 23 (92%); FN 2 (lab-script override); FP 1 (short-lived port); remediations 6/6 successful; SSH access preserved after every remediation. See the final evaluation table below.
- **Pass/fail:** PASS for detection on every condition that was actually present, the S7 false-positive check and all remediations. Two FN are attributed to the lab script and one FP to a short-lived system port.
- **Interpretation:** The rules work reliably for the tested states, the critical cap keeps scores low while CRITICAL findings remain (S4, S6), and findings without an automatic fix (accounts, sudo rules, UID 0, services, kernel settings, world-writable files, SSH password authentication) are correctly left as recommendations. The S7 lock-out shows in practice why SSH password authentication is never disabled automatically. Limitations: `EXPOSED_PORTS` is sensitive to short-lived ports; `lab_state.sh` does not handle overriding APT files; `FIREWALL_DEFAULT_ALLOW`, `SSH_EMPTY_PASSWORDS`, `SECURITY_UPDATES_PENDING` and `REBOOT_REQUIRED` were not exercised by these states.
- **Next action:** Week 18 - release, final report and demonstration. Suggested fixes: make `lab_state.sh` verify the effective `apt-config` value, and consider ignoring short-lived ephemeral ports in `EXPOSED_PORTS`.
- **Evidence:** `docs/week17-final-evaluation.md`; `results/week17/S1` to `results/week17/S7` (`evaluation.csv` and before/after scan reports for each state).

## Supplementary repository and evidence-sync screenshots

These screenshots document repository access, cloning and the uploaded evidence folder. They are supplementary project-workflow evidence.

- [01 - initial Git authentication issue](screenshots/w12-03-initial-git-authentication-troubleshooting.png)
- [02 - Git authentication completed](screenshots/w12-04-git-authentication-completed.png)
- [03 - repository cloned and working tree checked](screenshots/w12-05-repository-clone-and-status.png)
- [04 - GitHub repository evidence folders and result files](screenshots/w12-06-github-evidence-files.png)

## Final evaluation table (Week 17) - from results/week17/*/evaluation.csv

| State | Expected | TP | FN | FP | Score before | Remediations | Score after | Notes |
|---|---|---|---|---|---|---|---|---|
| S0-baseline | 0 | 0 | 0 | 0 | 92 | - | - | Clean baseline (SSH_PASSWORD_AUTH only) |
| S1-firewall-off | 1 | 1 | 0 | 1 | 76 | FIREWALL_ENABLE: SUCCESS | 89 | FP = EXPOSED_PORTS (short-lived port, gone on re-scan) |
| S2-ssh-weak | 2 | 2 | 0 | 0 | 77 | SSH_DISABLE_ROOT_LOGIN: SUCCESS | 92 | Back to baseline |
| S3-perms | 2 | 2 | 0 | 0 | 69 | FIX_FILE_PERMS: SUCCESS | 84 | WORLD_WRITABLE_ETC has no auto-fix |
| S4-accounts | 3 | 3 | 0 | 0 | 40 | none available | 40 | Critical cap; accounts never auto-changed |
| S5-services | 4 | 3 | 1 | 0 | 66 | none available | 66 | FN = AUTO_UPDATES_DISABLED (lab-script override; rule validated) |
| S6-all-weak | 13 | 12 | 1 | 0 | 0 | FIX_FILE_PERMS, SSH_DISABLE_ROOT_LOGIN, FIREWALL_ENABLE: SUCCESS | 0 | Same FN as S5; two CRITICAL findings remain |
| S7-false-positive | 0 | 0 | 0 | 0 | 100 | - | 100 | No false alarms |

## Overhead table (Weeks 15-16) - fill from scripts/measure.py output

| Configuration | Runs | Wall mean ± sd (s) | CPU mean (s) | Peak RSS (MB) | Repeatability |
|---|---|---|---|---|---|
| sequential, idle | 10 | 0.3601 ± 0.0052 | 0.193 | 80.97 | 10/10 |
| sequential, load | 10 | 0.3981 ± 0.0039 | 0.205 | 80.98 | 10/10 |
| parallel, idle | 10 | 0.2189 ± 0.0051 | 0.210 | 81.32 | 10/10 |
| parallel, load | 10 | 0.2936 ± 0.0206 | 0.209 | 81.34 | 10/10 |
| sequential, idle (Week 16 VM) | 10 | 0.555 ± 0.011 | 0.304 | 80.98 | 10/10 |
| parallel, idle (Week 16 VM) | 10 | 0.329 ± 0.009 | 0.323 | 80.94 | 10/10 |
| parallel, load | - | not measured | | | |

The sequential and parallel rows without a VM label were measured on the Week 15 VM. The Week 16 VM rows were measured on a different VM, so the parallel result (40.7% faster) is compared only with the sequential baseline measured on that same VM.

## Non-expert explanation test (Week 12)

**Status: Pending tester session.** The finding list below is prepared for the review.

| Finding | Tester's words for "what is wrong" | "What should you do" | Understood? | Wording change |
|---|---|---|---|---|
| 1. SSH password authentication enabled (`SSH_PASSWORD_AUTH`) | Pending tester session | Pending tester session | Pending | Pending |
| 2. Reboot required for updates (`REBOOT_REQUIRED`) | Pending tester session | Pending tester session | Pending | Pending |
| 3. Automatic updates disabled (`AUTO_UPDATES_DISABLED`) | Pending tester session | Pending tester session | Pending | Pending |
| 4. Unexpected/exposed listening ports (`EXPOSED_PORTS`) | Pending tester session | Pending tester session | Pending | Pending |
| 5. World-writable files or directories (`WORLD_WRITABLE_ETC`) | Pending tester session | Pending tester session | Pending | Pending |
| 6. Too many administrator accounts (`TOO_MANY_ADMINS`) | Pending tester session | Pending tester session | Pending | Pending |
| 7. Firewall incoming policy allows traffic (`FIREWALL_DEFAULT_ALLOW`) | Pending tester session | Pending tester session | Pending | Pending |
| 8. Account with empty password (`EMPTY_PASSWORD_ACCOUNT`) | Pending tester session | Pending tester session | Pending | Pending |
| 9. Passwordless sudo rule (`SUDO_NOPASSWD`) | Pending tester session | Pending tester session | Pending | Pending |
| 10. Security updates pending (`SECURITY_UPDATES_PENDING`) | Pending tester session | Pending tester session | Pending | Pending |
