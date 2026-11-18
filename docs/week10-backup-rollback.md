# Week 10 — Backup, Rollback and Failure Handling

## Implementation

Improved GrandmaShield's remediation safety mechanisms:

- Rollback verification checks restored file contents and permissions.
- Backup failures abort remediation before changes are applied.
- Partially completed file actions are included in automatic rollback.
- Commands that definitely never started are excluded from automatic undo.
- Audit logs record remediation failures and rollback outcomes.

## Testing

Four automated tests were added:

1. test_rollback_detects_wrong_permissions
2. test_backup_failure_aborts_without_changes
3. test_partial_action_failure_restores_original
4. test_command_failure_before_execution_skips_undo

The complete test suite previously passed 55 tests.

## Known Limitation

The manifest records an action as attempted before execution.

If GrandmaShield crashes before automatic rollback completes,
the recorded action count may include a command that never started.

A later manual rollback could attempt that command's undo operation
unnecessarily.

Crash-interruption recovery and real firewall command rollback
have not been fully validated.

## Safety

Tests use temporary files and mocked commands.
No live firewall or SSH configuration changes were required.
