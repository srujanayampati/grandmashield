# GrandmaShield – Week 13 Robustness Test Matrix

## Objective
Verify that GrandmaShield handles missing dependencies, permission
restrictions, malformed inputs and unexpected states safely.

The tests use mocked command results and temporary files where appropriate.
They do not intentionally damage or modify the live Ubuntu system.

| ID | Test scenario | Expected behaviour | Actual tested behaviour | Result |
|---|---|---|---|---|
| R01 | Required command is missing (`ss`) | Return UNKNOWN instead of assuming the system is secure | Port collector returns UNKNOWN and reports the missing command | PASS |
| R02 | Command execution times out | Return an explicit timeout error | Runner reports the timeout | PASS |
| R03 | Command execution is denied | Return a permission error | Runner reports permission denied | PASS |
| R04 | File cannot be read due to permissions | Report the access failure | Runner reports the file permission error | PASS |
| R05 | Required account file cannot be read | Return UNKNOWN rather than drawing an unsupported conclusion | Privilege collector returns UNKNOWN | PASS |
| R06 | Optional sudoers file cannot be read | Preserve available results and report partial information | Collector returns available data and records the permission issue | PASS |
| R07 | Directory traversal encounters permission errors | Report incomplete inspection | World-writable collector records directories that could not be inspected | PASS |
| R08 | Profile contains malformed JSON | Reject the configuration with a clear error | `load_profile()` raises `ProfileError` | PASS |
| R09 | Firewall command returns malformed output | Return UNKNOWN rather than misinterpreting the output | Firewall collector returns UNKNOWN with an unrecognized-output error | PASS |
| R10 | Service reports an unexpected state | Preserve the observed state instead of inventing a normal state | Collector retains the unexpected service state | PASS |
| R11 | Collector raises an unexpected exception | Return UNKNOWN and expose the error | `_timed()` returns UNKNOWN with the collector error | PASS |
| R12 | An unexpected operating-system error occurs | Return an explicit execution error | Runner reports the OS error | PASS |
| R13 | A file does not exist | Report the missing file | Runner returns a missing-file error | PASS |

## Test execution

Command:

`python3 -m unittest discover -s tests -t . -v`

Latest result:

- Tests run: 72
- Failures: 0
- Errors: 0
- Overall result: OK

## Conclusion

GrandmaShield was tested against missing commands, timeouts, permission
restrictions, malformed configuration and command output, unexpected
service states, and unexpected errors.

The tested behaviour demonstrates that the application reports uncertainty
or partial results rather than automatically treating incomplete evidence
as a secure result.

The robustness tests use controlled test conditions; they do not represent
destructive changes to the live Ubuntu system.
