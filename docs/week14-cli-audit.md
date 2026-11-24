
# GrandmaShield – Week 14 CLI and Audit Verification

## Objective

Verify that GrandmaShield provides a usable command-line interface for security assessment and hardening operations, supports verification and rollback commands, and records actions in an audit log.

## CLI verification

The following CLI behaviours were checked:

| Test | Expected behaviour | Actual result |
|---|---|---|
| CLI help | Display available commands and usage | PASS |
| Invalid command | Display an error and available commands | PASS |
| Non-root scan | Report unavailable checks as UNKNOWN where privileges are required | PASS |
| Rules command | Display the available security rules | PASS |
| Report help | Display report usage and options | PASS |
| Scan help | Display scan usage and options | PASS |

The rules command displayed 17 enabled rules.

## Hardening and verification

### SSH root login

Remediation:
`SSH_DISABLE_ROOT_LOGIN`

The dry-run displayed the planned changes and passed all preconditions, including the existence of a non-root administrator account (`gsadmin`).

The remediation was applied successfully.

Independent verification command:

`sudo python3 -m grandmashield verify SSH_DISABLE_ROOT_LOGIN`

Result:

- SSH_DISABLE_ROOT_LOGIN: VERIFIED
- Effective `permitrootlogin = no` (`sshd -T`)

### Firewall

Independent verification command:

`sudo python3 -m grandmashield verify FIREWALL_INACTIVE`

Result:

- FIREWALL_ENABLE: VERIFIED
- UFW active = True
- Default incoming = deny
- SSH port 22 allowed = True

## Scan and report verification

Command:

`sudo python3 -m grandmashield scan --technical --output results/week14/week14-scan.json`

Results:

- Overall score: 84/100
- Rating: Fair
- Medium findings: 2
- Passed rules: 15
- Not applicable rules: 0

The two findings requiring attention were:

1. Important security updates are waiting to be installed.
2. Remote access allows password login.

The scan successfully saved its JSON output to:

`results/week14/week14-scan.json`

The report was then generated using:

`sudo python3 -m grandmashield report results/week14/week14-scan.json`

The report displayed the assessment score, findings, explanations and recommendations.

## Rollback command verification

The rollback command was tested using a firewall change that had already been rolled back.

Result:

`ABORTED`

Message:

`change ... was already rolled back`

This confirms that the tool rejects a repeated rollback request rather than attempting to undo the same change again.

Note: This test did not perform a fresh rollback of an applied change.

## Audit log

The audit log was inspected using:

`sudo python3 -m grandmashield history --audit 20`

The log contained events including:

- Scan
- Dry run
- Plan creation
- Backup creation
- Action applied
- Verification
- Success
- Rollback requested
- Rollback completed

The audit output was saved as:

`results/week14/audit-log.txt`

## Test execution

Command:

`python3 -m unittest discover -s tests -t . -v`

Latest previously recorded result:

- Tests run: 72
- Failures: 0
- Errors: 0
- Overall result: OK

Note: This is the previously recorded project test-suite result, not a new test run performed specifically during Week 14.

## Conclusion

GrandmaShield's CLI commands were exercised for help, invalid input, non-root behaviour, rules, scanning and reporting.

SSH root-login hardening and firewall configuration were independently verified. The scan generated a JSON report with an overall score of 84/100, and the audit history recorded hardening and rollback-related events.

The repeated rollback check was safely rejected because the selected change had already been rolled back.

These checks provide evidence that GrandmaShield offers command-line security assessment, hardening, verification, reporting and audit capabilities.

## Clean VM verification (24 November 2026)

The project was cloned from the `week14-cli-audit` branch into a fresh
GrandmaShield Clean VM to check that the CLI and tests work in a separate
environment.

The following checks were performed:

- The complete unittest suite ran successfully: 72 tests passed.
- The CLI help command displayed the available commands.
- The rules command displayed 17 enabled security rules.
- A privileged security scan completed with a score of 92/100 (Good).
  One medium finding was reported: remote access allows password login.
- A non-root scan completed and correctly reported three incomplete checks
  due to permission limitations.
- An invalid command was rejected with usage information.
- The report command successfully displayed the existing saved report.
  This report showed 84/100; it was an existing report from the original
  project results, not a newly generated Clean VM report.
- The audit history command displayed recorded security and audit events.
- A firewall hardening dry-run was attempted. It was safely rejected
  because the firewall was already active, so no unnecessary changes
  were made.

The firewall was independently checked and found active, with incoming
traffic denied by default and SSH port 22 allowed.

Screenshots of the Clean VM test suite, security scan, saved report output,
and audit history are stored in `docs/screenshots/` as Week 14 evidence.


### Fresh audit event confirmation

A fresh security scan was performed on the Clean VM. The subsequent
audit history check (`sudo python3 -m grandmashield history --audit 5`)
showed a new `scan` event at `2026-11-24T03:39:34+00:00`, confirming
that the Clean VM recorded the scan in its audit log.

Screenshot evidence: `docs/screenshots/w14-11-clean-vm-fresh-audit-event.png`.
