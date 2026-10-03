# Final report outline (what to put in each section)

1. **Problem and motivation** - non-experts cannot interpret users/permissions/SSH/firewall state; central question from the guidebook.
2. **Security assumptions and scope** - single Ubuntu host, local admin runs the tool, attacker = remote network attacker or unprivileged local user; out of scope: malware detection, kernel exploits, multi-host.
3. **System architecture** - diagram from README (collectors -> rules -> engine -> scoring -> report; hardening engine; audit). Explain Observation vs Finding vs Remediation vs Verification vs Rollback.
4. **Collectors and OS interfaces** - table: collector, source (file/command), root needed?, failure mode -> UNKNOWN. Stable vs volatile fields from E01.
5. **Rule model and scoring** - docs/RULES.md table; rule outcome states PASS/FAIL/UNKNOWN/N/A; severity criteria; penalties + critical cap; why weights are a policy choice.
6. **Hardening design and safety mechanisms** - dry-run default, preconditions on fresh state, lock-out protections (SSH allow before ufw enable; non-root admin required before disabling root SSH; sshd -t), explicit confirmation, why password-auth is NOT auto-fixed.
7. **Verification and rollback** - independent verification per remediation; backup manifest written before change; automatic rollback on apply/verify failure; manual rollback; what rollback cannot restore.
8. **Testing methodology** - unit tests (count, what they cover), lab states S0-S7, robustness matrix, false-positive state, non-expert test.
9. **Quantitative results** - evaluation table (TP/FN/FP per state, detection rate = TP/(TP+FN), false alarms), remediation success rate, overhead table, repeatability, week-16 experiment result.
10. **Limitations and failure cases** - list from WALKTHROUGH "Known limitations" + anything you discovered.
11. **Lessons learned and future work** - e.g. caching slow collectors, history/change detection, more distributions, GUI on top of CLI.
