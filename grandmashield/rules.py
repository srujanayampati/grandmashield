"""Security rules.

Each rule is a small function registered with @rule(...). It receives the
observations dict and the profile thresholds and returns one of:

    None                    -> PASS (nothing wrong)
    Hit(evidence, what)     -> FAIL (a Finding is created)
    NotApplicable(reason)   -> rule does not apply to this machine
    Unknown(reason)         -> data needed for a decision is missing

The static, plain-language explanation of each rule (why / do /
recommendation) lives in the decorator so it can be reviewed in one place
and listed with `grandmashield rules`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from .model import Severity


@dataclass
class Hit:
    evidence: dict
    what: str
    severity: Severity | None = None  # optional dynamic override


@dataclass
class NotApplicable:
    reason: str


@dataclass
class Unknown:
    reason: str


@dataclass
class Rule:
    id: str
    title: str
    category: str
    severity: Severity
    needs: list
    why: str
    do: str
    recommendation: str
    check: Callable
    remediation: str | None = None
    rationale: str = ""  # why this rule exists / why this severity
    default_thresholds: dict = field(default_factory=dict)


REGISTRY: dict = {}


def rule(id, title, category, severity, needs, why, do, recommendation,
         remediation=None, rationale="", thresholds=None):
    def deco(fn):
        if id in REGISTRY:
            raise ValueError(f"duplicate rule id {id}")
        REGISTRY[id] = Rule(id, title, category, Severity(severity), list(needs), why, do,
                            recommendation, fn, remediation, rationale, thresholds or {})
        return fn
    return deco


def _ssh_cfg(obs):
    return obs["ssh"].data.get("config", {})


def _ssh_applicable(obs):
    d = obs["ssh"].data
    if not d.get("installed"):
        return NotApplicable("SSH server (sshd) is not installed")
    return None


# ------------------------------------------------------------------ firewall
@rule("FIREWALL_INACTIVE", 'Firewall is turned off', "network", "MEDIUM", ["firewall"],
      why='A firewall helps block unwanted connections from other computers. Without it, programs on your computer may be easier for others on the network to reach.',
      do='Turn on the firewall. GrandmaShield can enable it while keeping your current remote connection allowed.',
      recommendation="Enable ufw with a default-deny incoming policy; allow required services "
                     "(e.g. 'ufw allow OpenSSH') BEFORE enabling.",
      remediation="FIREWALL_ENABLE",
      rationale="Defence in depth: limits exposure of services the user may not know exist. "
                "MEDIUM because exposure also depends on what is listening.")
def check_firewall_inactive(obs, t):
    d = obs["firewall"].data
    if d.get("active") is False:
        return Hit({"tool": d.get("tool"), "active": False, "method": d.get("method")},
                   "The firewall is switched off." if d.get("tool")
                   else "No firewall software (ufw/nftables) was found.")
    return None


@rule("FIREWALL_DEFAULT_ALLOW", 'Firewall allows all incoming connections', "network",
      "MEDIUM", ["firewall"],
      why='Your firewall is switched on, but it allows incoming connections unless they are specifically blocked. This means it may not protect your computer as well as expected.',
      do='Set the firewall to block incoming connections by default, then allow only the connections you actually need. Ask a technical helper if you are unsure.',
      recommendation="ufw default deny incoming (after adding allow rules for needed services).",
      rationale="A permissive default policy defeats the purpose of an active firewall.")
def check_firewall_default(obs, t):
    d = obs["firewall"].data
    if not d.get("active"):
        return NotApplicable("firewall inactive (covered by FIREWALL_INACTIVE)")
    if d.get("default_incoming") is None:
        return Unknown("default incoming policy not visible (run as root)")
    if d["default_incoming"] in ("allow", "accept"):
        return Hit({"default_incoming": d["default_incoming"], "tool": d.get("tool")},
                   f"The firewall's default for incoming traffic is '{d['default_incoming']}'.")
    return None


# ----------------------------------------------------------------------- ssh
@rule("SSH_ROOT_LOGIN", 'Direct remote login to the main administrator account is allowed', "ssh", "HIGH", ["ssh"],
      why='The main administrator account has full control of the computer. Allowing someone to access it directly from another computer gives an attacker a valuable target.',
      do='Block direct remote login to the main administrator account. Sign in with your regular account and use administrator access only when needed.',
      recommendation="Set 'PermitRootLogin no' (or 'prohibit-password') in sshd configuration "
                     "and reload sshd.",
      remediation="SSH_DISABLE_ROOT_LOGIN",
      rationale="root is a known username, so only the password protects it; full privileges "
                "on success. HIGH.")
def check_ssh_root(obs, t):
    na = _ssh_applicable(obs)
    if na:
        return na
    val = _ssh_cfg(obs).get("permitrootlogin", "prohibit-password")
    if val == "yes":
        return Hit({"permitrootlogin": val, "method": obs["ssh"].data.get("method")},
                   "SSH is configured with 'PermitRootLogin yes'.")
    return None


@rule("SSH_PASSWORD_AUTH", 'Remote access allows password login', "ssh", "MEDIUM", ["ssh"],
      why='Someone trying to access your computer remotely may guess or use a stolen password. A separate digital login key can provide stronger protection.',
      do='Ask a technical helper to set up and test secure login keys before turning off password login. Do not switch it off before the keys work, or you could lose remote access.',
      recommendation="Deploy authorized_keys for every remote user, test key login, then set "
                     "'PasswordAuthentication no'. Not auto-remediated (lock-out risk).",
      rationale="Only relevant when sshd is running. MEDIUM: depends on password strength "
                "and exposure.")
def check_ssh_password(obs, t):
    na = _ssh_applicable(obs)
    if na:
        return na
    if obs["ssh"].data.get("running") is False:
        return NotApplicable("sshd installed but not running")
    val = _ssh_cfg(obs).get("passwordauthentication", "yes")
    if val == "yes":
        return Hit({"passwordauthentication": val, "sshd_running": obs["ssh"].data.get("running")},
                   "The SSH server lets people log in with just a password.")
    return None


@rule("SSH_EMPTY_PASSWORDS", "SSH permits empty passwords", "ssh", "CRITICAL", ["ssh"],
      why="Any account without a password could be logged into remotely by anyone.",
      do="Turn this setting off immediately.",
      recommendation="Set 'PermitEmptyPasswords no' in sshd configuration.",
      rationale="Allows unauthenticated remote access if any account has an empty password.")
def check_ssh_empty(obs, t):
    na = _ssh_applicable(obs)
    if na:
        return na
    val = _ssh_cfg(obs).get("permitemptypasswords", "no")
    if val == "yes":
        return Hit({"permitemptypasswords": val}, "SSH is configured with 'PermitEmptyPasswords yes'.")
    return None


# --------------------------------------------------------------- accounts
@rule("EMPTY_PASSWORD_ACCOUNT", 'A user account has no password', "accounts", "CRITICAL", ["users"],
      why="This account has no password set. Depending on the computer's login settings, someone may be able to access it without entering a password.",
      do='Set a strong password for this account, or lock the account if nobody needs to use it. Ask a technical helper if you do not recognise the account.',
      recommendation="passwd <user>  or  passwd -l <user>",
      rationale="Authentication is completely absent for that account.")
def check_empty_password(obs, t):
    d = obs["users"].data
    if not d.get("shadow_readable"):
        return Unknown("/etc/shadow not readable - run with sudo")
    bad = [u["name"] for u in d["users"] if u.get("password") == "empty"]
    if bad:
        return Hit({"accounts": bad, "source": "/etc/shadow (password field empty)"},
                   f"{len(bad)} account(s) have no password: {', '.join(bad)}.")
    return None


@rule("EXTRA_UID0", 'An extra account has full administrator control', "accounts", "CRITICAL",
      ["privileges"],
      why='This account has the same complete control over the computer as the main administrator account. An unexpected extra account with this level of access could indicate unauthorised access.',
      do='Ask a technical helper to identify this account and confirm why it has full administrator control. Do not remove it until it has been investigated.',
      recommendation="Investigate; remove or change the UID of any non-root account with UID 0.",
      rationale="Hidden full-privilege access; classic persistence technique.")
def check_uid0(obs, t):
    extra = [u for u in obs["privileges"].data["uid0_accounts"] if u != "root"]
    if extra:
        return Hit({"uid0_accounts": obs["privileges"].data["uid0_accounts"]},
                   f"Account(s) other than root have UID 0: {', '.join(extra)}.")
    return None


@rule("TOO_MANY_ADMINS", 'More accounts have administrator access than expected', "accounts", "LOW",
      ["privileges"],
      why='Administrator accounts can make major changes to the computer, including changing security settings. Every unnecessary administrator account creates another way for someone to gain control.',
      do='Check whether each listed person really needs administrator access. Remove access from accounts that do not need it.',
      recommendation="Remove unneeded users from the sudo/admin group: gpasswd -d <user> sudo",
      rationale="Least privilege. LOW: having admins is normal; the threshold is policy.",
      thresholds={"max_admins": 2})
def check_admins(obs, t):
    admins = obs["privileges"].data["admin_users"]
    limit = t.get("max_admins", 2)
    if len(admins) > limit:
        return Hit({"admin_users": admins, "count": len(admins), "threshold": limit},
                   f"{len(admins)} users have administrator rights (policy allows {limit}).")
    return None


@rule("SUDO_NOPASSWD", 'Administrator tasks may not require a password', "accounts", "MEDIUM", ["privileges"],
      why="The setting NOPASSWD means 'No Password Required'. It can allow certain programs or commands to perform administrator tasks without asking for a password first.",
      do='Ask a technical helper to review these password-free administrator permissions and remove any that are not genuinely needed.',
      recommendation="Edit with 'visudo' / remove the file in /etc/sudoers.d containing NOPASSWD.",
      rationale="Turns any compromise of the user into a root compromise.")
def check_nopasswd(obs, t):
    d = obs["privileges"].data
    if d["nopasswd_rules"]:
        return Hit({"rules": d["nopasswd_rules"]},
                   f"{len(d['nopasswd_rules'])} sudo rule(s) use NOPASSWD.")
    if not d.get("sudoers_readable"):
        return Unknown("sudoers files not readable - run with sudo")
    return None


# ------------------------------------------------------------ permissions
@rule("SENSITIVE_FILE_PERMS", 'Important system files are not properly protected', "permissions",
      "HIGH", ["file_permissions"],
      why="Some important files contain password information and security settings. If ordinary users can view or change these files, someone could steal information or weaken your computer's security.",
      do='Restore the correct protection for these files. GrandmaShield can do this and can undo the change if needed.',
      recommendation="chmod/chown to Ubuntu defaults: passwd/group 644 root:root, "
                     "shadow/gshadow 640 root:shadow, sudoers 440 root:root.",
      remediation="FIX_FILE_PERMS",
      rationale="Direct path to credential theft or privilege escalation.")
def check_file_perms(obs, t):
    from .collectors import SENSITIVE_FILES
    bad = {}
    for path, info in obs["file_permissions"].data["files"].items():
        if info is None or path not in SENSITIVE_FILES:
            continue
        maxmode, owners, groups = SENSITIVE_FILES[path]
        mode = int(info["mode"], 8)
        problems = []
        if mode & ~maxmode:
            problems.append(f"mode {info['mode']} is more permissive than {oct(maxmode)}")
        if info["owner"] not in owners:
            problems.append(f"owner {info['owner']} (expected {'/'.join(owners)})")
        if info["group"] not in groups:
            problems.append(f"group {info['group']} (expected {'/'.join(groups)})")
        if problems:
            bad[path] = {"current": info, "problems": problems}
    if bad:
        return Hit({"files": bad}, f"{len(bad)} sensitive file(s) have unsafe permissions: "
                                   f"{', '.join(bad)}.")
    return None


@rule("WORLD_WRITABLE_ETC", 'System settings files can be changed by any user', "permissions", "MEDIUM",
      ["world_writable"],
      why='Your computer stores important settings in system files. Some of these files can currently be changed by any user, even someone without administrator access. This could allow unwanted changes to your computer.',
      do='Ask a technical helper to check the listed files and remove permission for everyone to change them.',
      recommendation="chmod o-w <path> for each listed file (review first).",
      rationale="System configuration should only be writable by root.")
def check_world_writable(obs, t):
    d = obs["world_writable"].data
    if d["count"] > 0:
        return Hit({"count": d["count"], "items": d["items"][:20]},
                   f"{d['count']} file(s)/folder(s) under /etc can be modified by any user.")
    return None


# ---------------------------------------------------------------- services
@rule("RISKY_SERVICE", 'An insecure network service is running', "services", "HIGH",
      ["services"],
      why='Some older ways of connecting to computers send passwords and other information without protecting them. Someone on the same network may be able to read that information.',
      do='Ask a technical helper whether the listed service is needed. If it is not, stop it and prevent it from starting again. Use a secure alternative when necessary.',
      recommendation="systemctl disable --now <service>; apt purge <package>",
      rationale="Clear-text protocols and legacy daemons with poor security history.",
      thresholds={"risky_services": ["telnet", "telnetd", "inetd", "xinetd", "openbsd-inetd",
                                     "inetutils-inetd", "rsh", "rlogin", "rexec", "vsftpd",
                                     "proftpd", "pure-ftpd", "tftpd-hpa", "tftp", "ypbind",
                                     "nis", "rsync"]})
def check_risky_services(obs, t):
    risky = set(t.get("risky_services", []))
    hits = []
    for unit in obs["services"].data["active"]:
        base = unit.rsplit(".", 1)[0].split("@")[0]
        if base in risky:
            hits.append(unit)
    if hits:
        return Hit({"active_units": hits}, f"Insecure service(s) running: {', '.join(hits)}.")
    return None


@rule("EXPOSED_PORTS", 'Programs are accepting connections from other computers', "network", "LOW", ["ports"],
      why='Some programs are waiting for other computers to connect to them. Every unnecessary connection creates another possible way for someone to reach your computer.',
      do='Review the listed programs. Keep only the connections you need, and ask a technical helper to restrict or disable the others.',
      recommendation="Bind services to 127.0.0.1 or disable them; restrict with the firewall.",
      rationale="Attack-surface awareness. LOW (raised to MEDIUM when firewall is off), because "
                "listening is not itself a vulnerability.",
      thresholds={"allowed_listening_ports": [22, 68, 546, 5353]})
def check_exposed(obs, t):
    allowed = set(t.get("allowed_listening_ports", []))
    exposed = [s for s in obs["ports"].data["listening"]
               if s["scope"] != "loopback" and s["port"] not in allowed]
    if not exposed:
        return None
    seen, items = set(), []
    for s in exposed:
        key = (s["protocol"], s["port"])
        if key not in seen:
            seen.add(key)
            items.append({"protocol": s["protocol"], "port": s["port"], "address": s["address"],
                          "process": s["process"]})
    sev = None
    fw = obs.get("firewall")
    if fw is not None and fw.ok and fw.data.get("active") is False:
        sev = Severity.MEDIUM
    return Hit({"exposed": items, "allowed_ports": sorted(allowed)},
               f"{len(items)} program(s) accept connections from other computers: " +
               ", ".join(f"{i['process'] or '?'} ({i['protocol']}/{i['port']})" for i in items) + ".",
               severity=sev)


# ----------------------------------------------------------------- updates
@rule("SECURITY_UPDATES_PENDING", 'Important security updates are waiting to be installed', "updates",
      "MEDIUM", ["updates"],
      why='Software updates often fix security problems that attackers may already know about. Until the updates are installed, your computer may remain exposed to those problems.',
      do="Install the available updates using Ubuntu's Software Updater, or ask a technical helper to update the computer.",
      recommendation="apt update && apt upgrade; consider enabling unattended-upgrades.",
      rationale="Known, published vulnerabilities. Count depends on freshness of apt lists.",
      thresholds={"max_security_updates": 0})
def check_security_updates(obs, t):
    d = obs["updates"].data
    limit = t.get("max_security_updates", 0)
    ev = {"security_updates": d["security"], "all_updates": d["upgradable"],
          "packages": d["security_packages"][:15],
          "package_lists_age_days": d.get("package_lists_age_days")}
    if d["security"] > limit:
        return Hit(ev, f"{d['security']} security update(s) are not installed.")
    age = d.get("package_lists_age_days")
    if age is not None and age > 7 and d["security"] == 0:
        return Unknown(f"package lists are {age} days old - run 'apt update' for a reliable answer")
    return None


@rule("AUTO_UPDATES_DISABLED", 'Automatic security updates are turned off', "updates", "LOW",
      ["updates"],
      why='When automatic security updates are off, important fixes may not be installed until someone updates the computer manually. This can leave known security problems unfixed.',
      do='Turn on automatic security updates so important fixes can be installed regularly. GrandmaShield can help enable this.',
      recommendation="Install unattended-upgrades and set APT::Periodic::Unattended-Upgrade \"1\".",
      remediation="AUTO_UPDATES_ENABLE",
      rationale="Shortens exposure window for non-expert users who do not patch manually.")
def check_auto_updates(obs, t):
    d = obs["updates"].data
    if d.get("periodic_unattended") is None:
        return Unknown("could not read APT periodic configuration")
    if not d.get("unattended_installed") or d.get("periodic_unattended") != "1":
        return Hit({"unattended_upgrades_installed": d.get("unattended_installed"),
                    "APT::Periodic::Unattended-Upgrade": d.get("periodic_unattended"),
                    "APT::Periodic::Update-Package-Lists": d.get("periodic_update_lists")},
                   "Automatic security updates are not enabled.")
    return None


@rule("REBOOT_REQUIRED", 'The computer needs a restart to finish updates', "updates", "LOW", ["updates"],
      why='Some important updates do not take effect until the computer restarts. Until then, the computer may still be using the older version.',
      do='Save your work and restart the computer when convenient so the updates can take effect.',
      recommendation="Reboot; see /var/run/reboot-required.pkgs for the packages involved.",
      rationale="Installed-but-inactive patches.")
def check_reboot(obs, t):
    if obs["updates"].data.get("reboot_required"):
        return Hit({"file": "/var/run/reboot-required", "exists": True},
                   "The system reports that a restart is required.")
    return None


# ------------------------------------------------------------------ kernel
@rule("ASLR_DISABLED", 'A built-in memory protection feature is turned off', "kernel", "MEDIUM", ["kernel"],
      why='Your computer has a protection feature called Address Space Layout Randomization (ASLR). It makes the locations of parts of a program less predictable, which makes some attacks harder. This protection is currently weakened.',
      do="Ask a technical helper to restore the computer's normal memory protection setting.",
      recommendation="sysctl -w kernel.randomize_va_space=2 and remove overrides in "
                     "/etc/sysctl.conf /etc/sysctl.d.",
      rationale="Exploit mitigation; default on Ubuntu is 2 (full).")
def check_aslr(obs, t):
    v = obs["kernel"].data.get("aslr")
    if v is None:
        return Unknown("randomize_va_space not readable")
    if v != "2":
        return Hit({"kernel.randomize_va_space": v, "expected": "2"},
                   f"kernel.randomize_va_space is {v} (expected 2).",
                   severity=Severity.MEDIUM if v == "0" else Severity.LOW)
    return None
