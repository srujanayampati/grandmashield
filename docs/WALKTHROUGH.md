# GrandmaShield: Step-by-Step Walkthrough (after VM + Ubuntu are installed)

This guide takes you from "I have an Ubuntu VM" to a finished project. Each part matches a week in the guidebook. Do the parts in order. After each part, write an entry in `docs/EXPERIMENTS.md` and make a git commit.

> **Golden rule:** run everything inside the VM, never on your own laptop, and take a snapshot before every experiment.

---

## Part 0: Prepare the VM (1 hour)

### 0.1 Update and install the tools the project uses
Open a terminal in Ubuntu (Ctrl+Alt+T):
```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y git python3 ufw openssh-server unattended-upgrades iproute2
python3 --version        # must be 3.10 or newer
```
`openssh-server` is installed on purpose. You need an SSH server to test the SSH rules.

### 0.2 Get the project into the VM
Choose one:
* **Easiest:** open Firefox *inside the VM*, log in to claude.ai, open this chat and download `grandmashield.zip`. Then:
  ```bash
  cd ~ && unzip ~/Downloads/grandmashield.zip && cd ~/grandmashield
  ```
* **Shared folder:** VirtualBox → Settings → Shared Folders → add the folder that holds the zip (auto-mount). Then `sudo adduser $USER vboxsf`, reboot, and copy the zip from `/media/sf_<name>/`.

### 0.3 Git
```bash
cd ~/grandmashield
git init && git add . && git commit -m "Initial GrandmaShield code"
```
(Optional) create a **private** GitHub repo and push. Commit after every part below. Your git history is evidence of your progress.

### 0.4 Install and run the tests
```bash
sudo ./scripts/install.sh
grandmashield --version
python3 -m unittest discover -s tests -t . -v
```
All tests must say `OK`. Save the output: `python3 -m unittest discover -s tests -t . -v 2> results/unit-tests.txt` (create the folder first with `mkdir -p results`).

### 0.5 Take the clean snapshot
Shut down the VM. In VirtualBox go to **Snapshots → Take**, and name it **`S0-clean`**. Every experiment later starts by restoring this snapshot.

---

## Part 1 (Week 1): Baseline

```bash
mkdir -p results
grandmashield baseline -o results/baseline-user-1.json          # as normal user
sudo grandmashield baseline -o results/baseline-root-1.json     # as root
sleep 60
sudo grandmashield baseline -o results/baseline-root-2.json
diff <(python3 -m json.tool results/baseline-root-1.json) <(python3 -m json.tool results/baseline-root-2.json)
```
**What to write down:**
* The table printed by `baseline`: which collectors are `OK` or `UNKNOWN`, and how long each takes.
* User run vs. root run: which fields are missing without root? (`/etc/shadow`, sudoers, `ufw status`, `sshd -T`, socket owners.) That is your "commands requiring root" list.
* The diff between the two root runs: these are **volatile** fields (timestamps, durations, sometimes ports and PIDs). Users, permissions and configuration are **stable**.

Checkpoint ✅: snapshot exists, baseline saved, and you can explain every field (read `grandmashield/collectors.py`).

## Part 2 (Week 2): Collectors

```bash
grandmashield collect users ports            # individual collectors, structured JSON
sudo grandmashield collect firewall ssh updates
```
**Tests to run and record:**
* Create a known test user and check that the collector sees it:
  `sudo useradd -m testuser1 && grandmashield collect users | grep testuser1`, then `sudo userdel -r testuser1`.
* Permission error handled explicitly: `grandmashield collect firewall` as a normal user shows `partial` with "used configured state instead". It does not crash.
* Read `parse_*` in `collectors.py` and `tests/test_parsers.py`. The parsers are tested on captured text, separate from the machine.

## Part 3 (Week 3): Finding model
Read `grandmashield/model.py`. Know the difference between Observation, Finding, RuleResult and Report.
```bash
python3 -m unittest tests.test_model_scoring_profiles -v     # rejects findings without evidence or explanation
sudo grandmashield scan --json --no-observations | less      # all findings share one structure
```

## Part 4 (Week 4): Rules, positive and negative tests
```bash
grandmashield rules -v
python3 -m unittest tests.test_rules -v
```
`test_each_rule_triggers_only_on_its_condition` is your automated positive and negative test for all 17 rules.

**Real VM test (do at least 5):** the controlled change makes the finding appear, and undoing it makes it disappear.
```bash
sudo grandmashield scan | grep -c "Firewall is not active"
sudo ufw enable;  sudo grandmashield scan | grep -c "Firewall is not active"   # 0
sudo ufw disable; sudo grandmashield scan | grep -c "Firewall is not active"   # 1
```
Do the same with `sudo chmod 644 /etc/shadow` / `sudo chmod 640 /etc/shadow`, `sudo sysctl -w kernel.randomize_va_space=0` / `=2`, and an extra sudo user.

## Part 5 (Week 5): Full scan report
```bash
sudo grandmashield scan               # simple, for non-experts
sudo grandmashield scan -t            # technical: evidence, score breakdown, passed and N/A rules
sudo grandmashield scan -o results/scan-week5.json
grandmashield report results/scan-week5.json
grandmashield scan                    # as non-root: shows "Could not check" instead of a false "secure"
```

## Part 6 (Week 6): Scoring
Read `scoring.py` and `docs/RULES.md`. Show that the score changes predictably:
```bash
sudo grandmashield scan -t | grep -A20 "Score breakdown"
sudo ufw enable && sudo grandmashield scan -t | grep "Overall score"     # +8 (MEDIUM)
```
Explain the critical cap (40). A machine with an empty-password account can never look "fine".

## Part 7 (Week 7): Dry run
```bash
sudo ufw disable
sudo grandmashield harden FIREWALL_INACTIVE          # dry run is the default
sudo grandmashield harden SSH_ROOT_LOGIN             # preconditions shown
sudo sha256sum /etc/ssh/sshd_config.d/* /etc/shadow > /tmp/before.txt
sudo grandmashield harden SENSITIVE_FILE_PERMS --dry-run
sudo sha256sum /etc/ssh/sshd_config.d/* /etc/shadow | diff /tmp/before.txt -   # no output = nothing changed
```

## Part 8 (Week 8): First safe remediations (snapshot first!)
```bash
sudo ./scripts/lab_state.sh S2-ssh-weak
sudo grandmashield scan | head -20
sudo grandmashield harden SSH_ROOT_LOGIN --apply      # type yes
sudo grandmashield harden FIREWALL_INACTIVE --apply
ssh $USER@localhost                                   # SSH still works, so no lock-out
sudo grandmashield scan                               # the two findings are gone
```
Record before and after states (`sudo sshd -T | grep permitroot`, `sudo ufw status verbose`).

## Part 9 (Week 9): Verification
```bash
sudo grandmashield verify SSH_ROOT_LOGIN              # VERIFIED
sudo rm /etc/ssh/sshd_config.d/00-grandmashield.conf  # break it on purpose
sudo grandmashield verify SSH_ROOT_LOGIN              # NOT VERIFIED + reason
```
Explain in your report that `verify` reads OS state again with collector code (`sshd -T`, `ufw status`, `stat`, `apt-config`). It never trusts the return code of the apply step.

## Part 10 (Week 10): Rollback and failure handling
```bash
sudo grandmashield history
sudo grandmashield rollback last                      # undo the last change
sudo grandmashield harden AUTO_UPDATES_DISABLED --apply --yes --simulate-failure apply
sudo grandmashield harden SENSITIVE_FILE_PERMS --apply --yes --simulate-failure verify
sudo grandmashield history --audit 30                 # audit trail of the full sequence
sudo ls /var/lib/grandmashield/backups/*/             # manifest.json + file copies
```
Document **where rollback is not complete**: firewall rollback restores enabled/disabled and the rule it added, not arbitrary pre-existing rules. An SSH reload cannot "un-drop" a connection that was refused in the meantime.

## Part 11 (Week 11): Profiles
```bash
sudo grandmashield scan -p default  -o results/p-default.json
sudo grandmashield scan -p strict   -o results/p-strict.json
grandmashield diff results/p-default.json results/p-strict.json
echo '{"name":"bad","skip_backups":true}' > /tmp/bad.json
grandmashield scan -p /tmp/bad.json         # rejected: unknown key
```
Make your own profile by copying `profiles/default.json`. Change `max_admins` and show the controlled difference.

## Part 12 (Week 12): Plain-language explanations
Show `sudo grandmashield scan` (simple mode) to a non-technical person (a parent or grandparent is ideal 🙂). For each finding, ask: *"What is the problem? What should you do?"* Record their answers in a table. Improve any wording they misunderstood in `rules.py` (the `why=` / `do=` text), then run `python3 scripts/gen_rules_doc.py`.

## Part 13 (Week 13): Robustness test matrix
| Test | How | Expected |
|---|---|---|
| Missing dependency | `sudo mv /usr/bin/ss /usr/bin/ss.bak; sudo grandmashield scan; sudo mv /usr/bin/ss.bak /usr/bin/ss` | EXPOSED_PORTS = UNKNOWN ("ss missing") |
| No root | `grandmashield scan` | EMPTY_PASSWORD_ACCOUNT, SUDO_NOPASSWD UNKNOWN or partial, note shown |
| Malformed profile | `grandmashield scan -p /tmp/bad.json` | Profile error, exit 64 |
| Malformed JSON | `echo '{' > /tmp/x.json; grandmashield scan -p /tmp/x.json` | "invalid JSON" |
| Broken SSH config | `echo 'Bogus x' \| sudo tee /etc/ssh/sshd_config.d/05-bad.conf; sudo grandmashield harden SSH_ROOT_LOGIN` | precondition "current sshd config invalid", nothing changed. Remove the file after. |
| Unexpected service state | `sudo systemctl stop ssh ssh.socket; sudo grandmashield scan -t` | SSH_PASSWORD_AUTH → NOT_APPLICABLE |
| Stale apt lists | scan on a VM not updated for 7+ days | SECURITY_UPDATES_PENDING UNKNOWN |
| Lock-out protection | `sudo ufw disable` then harden FIREWALL_INACTIVE with SSH running | plan contains `ufw allow 22/tcp` first |

## Part 14 (Week 14): CLI and audit
```bash
grandmashield --help; grandmashield harden --help
grandmashield harden FIREWALL_INACTIVE --apply        # non-root -> refuses, exit 2
grandmashield scan --bogus                            # exit 2 + usage
sudo grandmashield history --audit 50
```

## Part 15 (Week 15): Overhead and repeatability
```bash
sudo ./scripts/measure.py --runs 10
sudo ./scripts/measure.py --runs 10 --load
```
Put the printed summaries in your report (mean and sd of wall time, CPU, RSS, repeatability X/10). Write down the VM's CPU count and RAM.

## Part 16 (Week 16): One improvement experiment
Suggested hypothesis: *"Running collectors in parallel reduces scan wall time by at least 30%."*
```bash
sudo ./scripts/measure.py --runs 10                 # baseline (sequential)
sudo ./scripts/measure.py --runs 10 --parallel      # change one factor
```
Compare the means. During development the `updates` collector (`apt list`) took most of the time, so the gain may be small. If so, that is a valid **negative result**: report it honestly and explain why (the scan is dominated by one slow command). A follow-up hypothesis could be to cache the apt result.

## Part 17 (Week 17): Final evaluation matrix
For **each** state: restore snapshot `S0-clean`, create the state, then evaluate.
```bash
sudo ./scripts/evaluate.py --state S0-baseline                 # once, on clean snapshot
# restore S0-clean, then:
sudo ./scripts/lab_state.sh S1-firewall-off && sudo ./scripts/evaluate.py --state S1-firewall-off --remediate
# restore S0-clean, then S2-ssh-weak, S3-perms, S4-accounts, S5-services, S6-all-weak, S7-false-positive
```
`results/evaluation.csv` becomes your final experiment table: TP, FN, FP, score before and after, and the remediation results per state.

> **Tip:** VirtualBox snapshot restore wipes `results/`. Before restoring, copy `results/` to the shared folder, or `git commit` and push it.

## Part 18 (Week 18): Release
```bash
python3 -m unittest discover -s tests -t . -v
python3 scripts/gen_rules_doc.py
git add . && git commit -m "Release 1.0" && git tag v1.0
```
Fresh-VM test: make a new VM (or restore `S0-clean`), follow only the README, and check that it works. Write the final report using `docs/REPORT_OUTLINE.md`.

---

## Known limitations (put these in your report)
1. Ubuntu/Debian only: apt, dpkg, ufw/nftables, systemd.
2. `sshd -T` shows the configuration on disk. If someone edits the files without reloading, the running daemon may differ.
3. The non-root SSH fallback parser ignores `Match` blocks.
4. Security update counts depend on how fresh `apt update` is (handled: UNKNOWN when older than 7 days).
5. The score weights are a policy choice, not an objective measure.
6. Firewall rollback restores on/off and the SSH rule it added, not complex prior rule sets.
7. EXPOSED_PORTS does not know whether a port is reachable from outside (NAT, cloud firewall).
8. GrandmaShield is not antivirus or malware detection, and not a replacement for an audit.

## Demo script (10 minutes)
1. `sudo ./scripts/lab_state.sh S6-all-weak`, then `sudo grandmashield scan` (low score, plain language).
2. `sudo grandmashield harden SSH_ROOT_LOGIN` (dry run), then `--apply`, then `verify`.
3. `sudo grandmashield harden SENSITIVE_FILE_PERMS --apply --yes --simulate-failure verify` (automatic rollback).
4. `sudo grandmashield history --audit 15`.
5. `sudo grandmashield scan` (higher score; remaining items need a human).
