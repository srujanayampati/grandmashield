# Week 11 — Configurable Rule Profiles

## Objective

Demonstrate configurable security policies in GrandmaShield without
modifying the Python security rules.

## Existing Implementation

GrandmaShield provides three shipped security profiles:

- default.json
- grandma.json
- strict.json

The profile system supports:

- Enabling and disabling security rules.
- Configurable security thresholds.
- Rule severity overrides.
- Custom scoring penalties.
- Configuration validation.
- Rejection of unknown rules and configuration keys.

## Practical Verification

### 1. Profile Selection

The default profile enables all 17 rules.

The grandma profile disables SSH_PASSWORD_AUTH and enables 16 rules.

The strict profile enables all 17 rules and applies stricter severity
overrides.

### 2. Different Security Assessments

Observed scan results:

| Profile | Score | Findings |
|---------|------:|---------:|
| Default | 84/100 | 2 |
| Strict | 69/100 | 3 |

Three checks were UNKNOWN because the scans were performed without
root privileges.

### 3. Threshold Configuration

A controlled test used five simulated administrator accounts.

| Threshold | Result |
|----------:|--------|
| 2 | FAIL |
| 100 | PASS |

The same observations were used for both tests.

No real system accounts were modified.

### 4. Invalid Configuration Handling

The following invalid configurations were rejected:

- Unknown configuration key.
- Unknown security rule.
- Invalid threshold type.
- Malformed JSON.

### 5. Additional Automated Tests

Three integration tests were added:

1. test_default_and_grandma_select_different_rules
2. test_threshold_changes_security_result
3. test_rejects_negative_threshold

## Final Testing

The complete automated test suite passed:

58 tests — OK.

## Safety

Threshold testing used simulated observations.

No actual administrator accounts, firewall settings or SSH
configuration were modified during these tests.
