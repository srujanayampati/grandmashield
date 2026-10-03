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
@rule("FIREWALL_INACTIVE", "Firewall is not active", "network", "MEDIUM", ["firewall"],
      why="Without a firewall, any program that opens a network port can be reached by "
          "other computers on the same network.",
      do="Turn on the firewall. GrandmaShield can do this safely and keeps SSH access open.",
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


@rule("FIREWALL_DEFAULT_ALLOW", "Firewall allows all incoming traffic by default", "network",
      "MEDIUM", ["firewall"],
      why="The firewall is on, but it lets every incoming connection through unless told "
          "otherwise, so it gives little protection.",
      do="Change the default for incoming connections to 'deny' and allow only what you need.",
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
@rule("SSH_ROOT_LOGIN", "SSH allows direct root login with a password", "ssh", "HIGH", ["ssh"],
      why="Attackers on the internet constantly try to guess the root password over SSH. "
          "If root can log in directly, one guessed password gives full control.",
      do="Block direct root login over SSH; log in as a normal user and use sudo.",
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


@rule("SSH_PASSWORD_AUTH", "SSH accepts password logins", "ssh", "MEDIUM", ["ssh"],
      why="Passwords can be guessed or reused from other sites. SSH keys are much harder "
          "to steal or guess.",
      do="Ask a technical helper to set up SSH keys, then turn off password logins. "
         "GrandmaShield does not change this automatically, because doing it before keys "
         "are set up would lock you out.",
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
@rule("EMPTY_PASSWORD_ACCOUNT", "Account with no password", "accounts", "CRITICAL", ["users"],
      why="An account with an empty password can be used by anyone who can reach a login "
          "prompt.",
      do="Set a password for the account, or lock it if nobody uses it.",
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


@rule("EXTRA_UID0", "Additional account with root powers (UID 0)", "accounts", "CRITICAL",
      ["privileges"],
      why="Any account with user ID 0 is effectively 'root'. Extra ones are a common sign of "
          "a backdoor.",
      do="Have a technical helper check this account urgently.",
      recommendation="Investigate; remove or change the UID of any non-root account with UID 0.",
      rationale="Hidden full-privilege access; classic persistence technique.")
def check_uid0(obs, t):
    extra = [u for u in obs["privileges"].data["uid0_accounts"] if u != "root"]
    if extra:
        return Hit({"uid0_accounts": obs["privileges"].data["uid0_accounts"]},
                   f"Account(s) other than root have UID 0: {', '.join(extra)}.")
    return None


@rule("TOO_MANY_ADMINS", "More administrator accounts than expected", "accounts", "LOW",
      ["privileges"],
      why="Every administrator account is a way to take full control of the computer. "
          "Fewer is safer.",
      do="Check that every person in the list really needs administrator rights.",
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


@rule("SUDO_NOPASSWD", "sudo allowed without a password", "accounts", "MEDIUM", ["privileges"],
      why="Normally sudo asks for your password before doing admin tasks. With NOPASSWD, any "
          "program running as that user can silently become administrator.",
      do="Remove the NOPASSWD rule unless a specific automated task needs it.",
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
@rule("SENSITIVE_FILE_PERMS", "Sensitive system files have unsafe permissions", "permissions",
      "HIGH", ["file_permissions"],
      why="Files like /etc/shadow hold password hashes. If ordinary users can read or change "
          "them, passwords can be cracked or accounts taken over.",
      do="Restore the standard permissions. GrandmaShield can do this and undo it if needed.",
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


@rule("WORLD_WRITABLE_ETC", "World-writable files in /etc", "permissions", "MEDIUM",
      ["world_writable"],
      why="Files in /etc control how the system behaves. If any user can change them, a normal "
          "user could change system settings or plant malicious code.",
      do="Have a technical helper remove 'write for everyone' from these files.",
      recommendation="chmod o-w <path> for each listed file (review first).",
      rationale="System configuration should only be writable by root.")
def check_world_writable(obs, t):
    d = obs["world_writable"].data
    if d["count"] > 0:
        return Hit({"count": d["count"], "items": d["items"][:20]},
                   f"{d['count']} file(s)/folder(s) under /etc can be modified by any user.")
    return None


# ---------------------------------------------------------------- services
@rule("RISKY_SERVICE", "Outdated / insecure network service running", "services", "HIGH",
      ["services"],
      why="Services like telnet or FTP send passwords over the network unencrypted, so anyone "
          "on the network can read them.",
      do="Stop and disable the service unless you know you need it; use SSH/SFTP instead.",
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


@rule("EXPOSED_PORTS", "Services reachable from the network", "network", "LOW", ["ports"],
      why="Each program that listens on the network is a possible way in. Programs you don't "
          "use should not be listening.",
      do="Check whether you need each listed program; uninstall or restrict the ones you don't.",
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
@rule("SECURITY_UPDATES_PENDING", "Security updates are waiting to be installed", "updates",
      "MEDIUM", ["updates"],
      why="Security updates fix known weaknesses that attackers already know how to use.",
      do="Install updates (Software Updater, or 'sudo apt update && sudo apt upgrade').",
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


@rule("AUTO_UPDATES_DISABLED", "Automatic security updates are off", "updates", "LOW",
      ["updates"],
      why="If updates are not installed automatically, the computer stays vulnerable until "
          "someone remembers to update it.",
      do="Turn on automatic security updates. GrandmaShield can do this for you.",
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


@rule("REBOOT_REQUIRED", "Restart needed to finish updates", "updates", "LOW", ["updates"],
      why="Some updates (like the kernel) only protect you after the computer restarts.",
      do="Restart the computer when convenient.",
      recommendation="Reboot; see /var/run/reboot-required.pkgs for the packages involved.",
      rationale="Installed-but-inactive patches.")
def check_reboot(obs, t):
    if obs["updates"].data.get("reboot_required"):
        return Hit({"file": "/var/run/reboot-required", "exists": True},
                   "The system reports that a restart is required.")
    return None


# ------------------------------------------------------------------ kernel
@rule("ASLR_DISABLED", "Memory protection (ASLR) is weakened", "kernel", "MEDIUM", ["kernel"],
      why="ASLR makes it harder for attackers to exploit bugs in programs. Turning it off makes "
          "attacks more reliable.",
      do="Have a technical helper restore the default setting (2).",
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
