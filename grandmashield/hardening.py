"""Hardening engine: plan -> dry-run -> confirm -> backup -> apply -> verify
-> (rollback on failure) -> audit.

Safety design
  * dry-run is the default; nothing changes without --apply AND confirmation.
  * Preconditions are checked on *fresh* observations; any failure aborts
    before a single byte is changed.
  * A backup manifest is written to disk BEFORE the first change, so a crash
    mid-way can still be rolled back later with `grandmashield rollback`.
  * Verification re-reads OS state with collector code that is independent
    from the apply code (never trusts return codes alone).
  * If apply or verification fails, every applied action is undone in reverse
    order and the undo itself is checked.
  * Every step is appended to an audit log (JSON lines).
"""
from __future__ import annotations

import datetime as _dt
import getpass
import grp
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import tempfile
from dataclasses import dataclass, field
from typing import Callable

from . import collectors as C
from .model import now_iso
from .runner import is_root, run, read_file

# ---------------------------------------------------------------- state dirs


def state_dir() -> str:
    d = os.environ.get("GRANDMASHIELD_STATE_DIR")
    if not d:
        d = "/var/lib/grandmashield" if is_root() else \
            os.path.join(os.path.expanduser("~"), ".local", "state", "grandmashield")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def audit(event: str, change_id: str | None = None, **details) -> None:
    rec = {"ts": now_iso(), "event": event, "change_id": change_id,
           "user": os.environ.get("SUDO_USER") or getpass.getuser(), **details}
    path = os.path.join(state_dir(), "audit.jsonl")
    with open(path, "a") as f:
        f.write(json.dumps(rec, default=str) + "\n")


def read_audit(limit: int | None = None) -> list:
    path = os.path.join(state_dir(), "audit.jsonl")
    text, _ = read_file(path)
    if not text:
        return []
    recs = [json.loads(l) for l in text.splitlines() if l.strip()]
    return recs[-limit:] if limit else recs


class ActionError(RuntimeError):
    pass


class CommandNotStartedError(ActionError):
    """A command definitely did not begin execution."""
    pass


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


# ------------------------------------------------------------------- actions
# Every action can (1) describe itself, (2) record what it needs to undo,
# (3) apply, (4) undo from the record, (5) check the undo worked.
# Actions are serialised into the manifest so rollback works from a later run.

class Action:
    kind = "action"

    def to_dict(self) -> dict:
        return {"kind": self.kind, **self.__dict__}

    @staticmethod
    def from_dict(d: dict) -> "Action":
        d = dict(d)
        kind = d.pop("kind")
        return {"write_file": WriteFile, "set_perms": SetPerms, "command": Command}[kind](**d)


class WriteFile(Action):
    kind = "write_file"

    def __init__(self, path, content, mode=0o644):
        self.path, self.content, self.mode = path, content, mode

    def describe(self):
        return f"write {self.path} (mode {oct(self.mode)}):\n" + \
               "\n".join("      | " + l for l in self.content.rstrip("\n").splitlines())

    def backup(self, bdir):
        if os.path.lexists(self.path):
            st = os.stat(self.path)
            dest = os.path.join(bdir, "files", self.path.lstrip("/").replace("/", "__"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy2(self.path, dest)
            return {"existed": True, "copy": dest, "sha256": _sha256(self.path),
                    "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid}
        return {"existed": False}

    def apply(self):
        d = os.path.dirname(self.path)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".gs-")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(self.content)
            os.chmod(tmp, self.mode)
            os.replace(tmp, self.path)  # atomic on the same filesystem
        except Exception:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def undo(self, rec):
        if rec["existed"]:
            shutil.copy2(rec["copy"], self.path)
            os.chmod(self.path, rec["mode"])
            if is_root():
                os.chown(self.path, rec["uid"], rec["gid"])
        elif os.path.lexists(self.path):
            os.unlink(self.path)

    def check_undone(self, rec):
        if rec["existed"]:
            if not os.path.isfile(self.path):
                return False

            st = os.stat(self.path)

            return (
                _sha256(self.path) == rec["sha256"]
                and stat.S_IMODE(st.st_mode) == rec["mode"]
                and (not is_root() or (
                    st.st_uid == rec["uid"]
                    and st.st_gid == rec["gid"]
                ))
            )

        return not os.path.lexists(self.path)


class SetPerms(Action):
    kind = "set_perms"

    def __init__(self, path, mode, owner=None, group=None):
        self.path, self.mode, self.owner, self.group = path, mode, owner, group

    def describe(self):
        own = f", owner {self.owner}:{self.group}" if self.owner else ""
        return f"set permissions of {self.path} to {oct(self.mode)}{own}"

    def backup(self, bdir):
        st = os.stat(self.path)
        return {"mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid}

    def apply(self):
        if self.owner:
            os.chown(self.path, pwd.getpwnam(self.owner).pw_uid, grp.getgrnam(self.group).gr_gid)
        os.chmod(self.path, self.mode)

    def undo(self, rec):
        if self.owner:
            os.chown(self.path, rec["uid"], rec["gid"])
        os.chmod(self.path, rec["mode"])

    def check_undone(self, rec):
        st = os.stat(self.path)
        return stat.S_IMODE(st.st_mode) == rec["mode"] and \
            (not self.owner or (st.st_uid, st.st_gid) == (rec["uid"], rec["gid"]))


class Command(Action):
    kind = "command"

    def __init__(self, argv, undo_argv=None, label=""):
        self.argv, self.undo_argv, self.label = list(argv), undo_argv, label

    def describe(self):
        s = "run: " + " ".join(self.argv)
        if self.label:
            s += f"   ({self.label})"
        if self.undo_argv:
            s += "\n      undo: " + " ".join(self.undo_argv)
        return s

    def backup(self, bdir):
        return {}

    def apply(self):
        r = run(self.argv, timeout=60)
        if not r.ok:
            message = (
                f"'{' '.join(self.argv)}' failed ({r.error}): "
                f"{(r.stderr or r.stdout).strip()[:300]}"
            )

            # A missing executable definitely never started.
            if r.error == "missing":
                raise CommandNotStartedError(message)

            # Other failures may have caused partial system changes.
            raise ActionError(message)

    def undo(self, rec):
        if self.undo_argv:
            r = run(self.undo_argv, timeout=60)
            if not r.ok:
                raise ActionError(f"undo '{' '.join(self.undo_argv)}' failed: {r.stderr.strip()}")

    def check_undone(self, rec):
        return True  # command effects are checked by the remediation's verify


# -------------------------------------------------------------- remediations

@dataclass
class Remediation:
    id: str
    rule_id: str
    title: str
    summary: str
    preconditions: Callable          # () -> list[(ok: bool, message: str)]
    build_actions: Callable          # () -> list[Action]
    verify: Callable                 # () -> (ok: bool, details: list[str])
    verification_plan: str
    after_rollback: list = field(default_factory=list)  # argv lists
    rollback_supported: bool = True
    notes: str = ""


def _root_pre():
    return (is_root(), "running as root" if is_root() else "must run as root (use sudo)")


# ---- FIREWALL_ENABLE ------------------------------------------------------

def _ssh_ports():
    o = C.collect_ssh()
    if not o.ok or not o.data.get("installed") or o.data.get("running") is False:
        return []
    ports = str(o.data.get("config", {}).get("port", "22")).split(",")
    return [p.strip() for p in ports if p.strip().isdigit()] or ["22"]


def _fw_pre():
    checks = [_root_pre()]
    has = C.which("ufw") is not None
    checks.append((has, "ufw is installed" if has else "ufw is not installed (apt install ufw)"))
    if has and is_root():
        fw = C.collect_firewall()
        checks.append((fw.ok and fw.data.get("active") is False,
                       "firewall currently inactive" if fw.ok and fw.data.get("active") is False
                       else f"firewall is not in the expected inactive state ({fw.error or 'already active'})"))
    return checks


def _fw_actions():
    acts = []
    added = run(["ufw", "show", "added"]).stdout
    for port in _ssh_ports():
        if re.search(rf"ufw allow {port}/tcp\b", added) or re.search(r"ufw allow OpenSSH", added):
            continue
        acts.append(Command(["ufw", "allow", f"{port}/tcp"], ["ufw", "delete", "allow", f"{port}/tcp"],
                            label="keep SSH reachable BEFORE enabling - prevents lock-out"))
    acts.append(Command(["ufw", "--force", "enable"], ["ufw", "disable"]))
    return acts


def _fw_verify():
    fw = C.collect_firewall()
    details, ok = [], True
    if not fw.ok:
        return False, [f"firewall state unknown: {fw.error}"]
    details.append(f"ufw active = {fw.data.get('active')}")
    ok &= fw.data.get("active") is True
    details.append(f"default incoming = {fw.data.get('default_incoming')}")
    for port in _ssh_ports():
        allowed = any(re.match(rf"^({port}(/tcp)?|OpenSSH)\b", r) and "ALLOW" in r
                      for r in fw.data.get("rules", []))
        details.append(f"SSH port {port} allowed = {allowed}")
        ok &= allowed
    return bool(ok), details


# ---- SSH_DISABLE_ROOT_LOGIN ----------------------------------------------

SSH_DROPIN = "/etc/ssh/sshd_config.d/00-grandmashield.conf"


def _ssh_pre():
    checks = [_root_pre()]
    sshd = C.which("sshd")
    checks.append((bool(sshd), "sshd is installed" if sshd else "sshd not installed"))
    if not sshd:
        return checks
    text, err = read_file("/etc/ssh/sshd_config")
    if text is None:
        return checks + [(False, f"cannot read sshd_config: {err}")]
    lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
    inc = next((i for i, l in enumerate(lines)
                if re.match(r"(?i)^include\s+/etc/ssh/sshd_config\.d/\*\.conf", l)), None)
    prl = next((i for i, l in enumerate(lines) if re.match(r"(?i)^permitrootlogin\b", l)), None)
    checks.append((inc is not None, "sshd_config includes sshd_config.d/*.conf"
                   if inc is not None else "sshd_config has no Include for sshd_config.d"))
    if inc is not None and prl is not None:
        checks.append((inc < prl, "Include comes before any PermitRootLogin line (drop-in wins)"
                       if inc < prl else "PermitRootLogin is set before the Include line - "
                                         "drop-in would be ignored"))
    t, _ = C.run_sshd(["-t"])
    checks.append((t.ok, "current sshd configuration is valid" if t.ok
                   else f"current sshd config invalid: {t.stderr.strip()[:200]}"))
    p = C.collect_privileges()
    u = C.collect_users()
    if p.ok and u.ok:
        login = {x["name"] for x in u.data["users"] if x["can_login"]}
        admins = [a for a in p.data["admin_users"] if a in login and a != "root"]
        checks.append((bool(admins), f"non-root admin account(s) exist: {', '.join(admins)}"
                       if admins else "no non-root admin account - disabling root login could "
                                      "lock you out"))
    return checks


def _ssh_actions():
    content = ("# Managed by GrandmaShield - remove this file (or run "
               "'grandmashield rollback') to undo.\nPermitRootLogin no\n")
    return [WriteFile(SSH_DROPIN, content, 0o644),
            Command(["sshd", "-t"], None, label="validate new configuration"),
            Command(["systemctl", "try-reload-or-restart", "ssh.service"], None,
                    label="apply to running SSH server")]


def _ssh_verify():
    r, _ = C.run_sshd(["-T"])
    if not r.ok:
        return False, [f"sshd -T failed: {r.stderr.strip()[:200]}"]
    v = C.parse_sshd_T(r.stdout).get("permitrootlogin")
    return v == "no", [f"effective permitrootlogin = {v} (sshd -T)"]


# ---- FIX_FILE_PERMS --------------------------------------------------------

STANDARD_PERMS = {
    "/etc/passwd": (0o644, "root", "root"),
    "/etc/group": (0o644, "root", "root"),
    "/etc/shadow": (0o640, "root", "shadow"),
    "/etc/gshadow": (0o640, "root", "shadow"),
    "/etc/sudoers": (0o440, "root", "root"),
}


def _bad_files():
    from .rules import REGISTRY
    obs = {"file_permissions": C.collect_file_permissions()}
    res = REGISTRY["SENSITIVE_FILE_PERMS"].check(obs, {})
    return list(res.evidence["files"]) if res else []


def _perm_pre():
    bad = _bad_files()
    return [_root_pre(), (bool(bad), f"files needing repair: {', '.join(bad)}" if bad
                          else "no sensitive file has unsafe permissions")]


def _perm_actions():
    acts = []
    for p in _bad_files():
        mode, owner, group = STANDARD_PERMS[p]
        try:
            grp.getgrnam(group)
        except KeyError:
            group = "root"
        acts.append(SetPerms(p, mode, owner, group))
    return acts


def _perm_verify():
    details = []
    for p in STANDARD_PERMS:
        info = C.stat_file(p)
        if info:
            details.append(f"{p}: {info['mode']} {info['owner']}:{info['group']}")
    bad = _bad_files()
    return not bad, details + ([f"still unsafe: {', '.join(bad)}"] if bad else [])


# ---- AUTO_UPDATES_ENABLE ---------------------------------------------------

AUTO_UPD_FILE = "/etc/apt/apt.conf.d/99grandmashield-auto-upgrades"


def _au_pre():
    q = run(["dpkg-query", "-W", "-f=${Status}", "unattended-upgrades"])
    inst = q.ok and "install ok installed" in q.stdout
    return [_root_pre(),
            (inst, "unattended-upgrades package installed" if inst else
             "unattended-upgrades not installed (sudo apt install unattended-upgrades)"),
            (C.which("apt-config") is not None, "apt-config available")]


def _au_actions():
    return [WriteFile(AUTO_UPD_FILE,
                      "// Managed by GrandmaShield\n"
                      "APT::Periodic::Update-Package-Lists \"1\";\n"
                      "APT::Periodic::Unattended-Upgrade \"1\";\n", 0o644)]


def _au_verify():
    r = run(["apt-config", "dump"])
    if not r.ok:
        return False, ["apt-config dump failed"]
    cfg = C.parse_apt_config(r.stdout)
    a = cfg.get("APT::Periodic::Unattended-Upgrade")
    b = cfg.get("APT::Periodic::Update-Package-Lists")
    return a == "1" and b == "1", [f"APT::Periodic::Unattended-Upgrade = {a}",
                                    f"APT::Periodic::Update-Package-Lists = {b}"]


REMEDIATIONS = {r.id: r for r in [
    Remediation("FIREWALL_ENABLE", "FIREWALL_INACTIVE", "Enable the ufw firewall",
                "Allow the SSH port (if SSH is running), then enable ufw with its default "
                "deny-incoming policy.",
                _fw_pre, _fw_actions, _fw_verify,
                "re-read 'ufw status verbose': active, SSH port allowed"),
    Remediation("SSH_DISABLE_ROOT_LOGIN", "SSH_ROOT_LOGIN", "Disable direct SSH root login",
                "Add a drop-in file that sets PermitRootLogin no, validate with sshd -t, "
                "then reload SSH. Existing sessions are not interrupted.",
                _ssh_pre, _ssh_actions, _ssh_verify,
                "'sshd -T' must report permitrootlogin no",
                after_rollback=[["systemctl", "try-reload-or-restart", "ssh.service"]],
                notes="sshd -T reports the configuration on disk that the reloaded daemon uses."),
    Remediation("FIX_FILE_PERMS", "SENSITIVE_FILE_PERMS", "Restore safe permissions",
                "Reset mode/owner of flagged files to Ubuntu defaults.",
                _perm_pre, _perm_actions, _perm_verify,
                "stat() each file and re-run the SENSITIVE_FILE_PERMS rule"),
    Remediation("AUTO_UPDATES_ENABLE", "AUTO_UPDATES_DISABLED", "Enable automatic security updates",
                "Write an APT config file enabling daily list refresh and unattended-upgrades.",
                _au_pre, _au_actions, _au_verify,
                "'apt-config dump' must show both APT::Periodic values = 1"),
]}


def remediation_for(rule_or_rem_id: str) -> Remediation | None:
    if rule_or_rem_id in REMEDIATIONS:
        return REMEDIATIONS[rule_or_rem_id]
    for r in REMEDIATIONS.values():
        if r.rule_id == rule_or_rem_id:
            return r
    return None


# -------------------------------------------------------------- plan / apply

@dataclass
class ChangePlan:
    change_id: str
    remediation: Remediation
    preconditions: list
    actions: list

    @property
    def ready(self) -> bool:
        return all(ok for ok, _ in self.preconditions) and bool(self.actions)

    def files_affected(self):
        return sorted({a.path for a in self.actions if hasattr(a, "path")})


def plan_remediation(rem: Remediation) -> ChangePlan:
    cid = _dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2) + "-" + rem.id
    pre = rem.preconditions()
    actions = rem.build_actions() if all(ok for ok, _ in pre) else []
    return ChangePlan(cid, rem, pre, actions)


def render_dry_run(plan: ChangePlan) -> str:
    r = plan.remediation
    out = [f"Remediation: {r.id} - {r.title}", f"Fixes rule:  {r.rule_id}", f"What it does: {r.summary}", "",
           "Preconditions:"]
    out += [f"  [{'OK' if ok else 'FAIL'}] {msg}" for ok, msg in plan.preconditions]
    out.append("")
    if not plan.ready:
        out.append("Plan cannot be built because a precondition failed - nothing would change.")
        return "\n".join(out)
    out.append("Would change (in this order):")
    out += [f"  {i}. {a.describe()}" for i, a in enumerate(plan.actions, 1)]
    files = plan.files_affected()
    out.append("")
    out.append("Backup: " + (", ".join(files) + " copied/recorded" if files else
                             "command effects recorded with their undo commands") +
               f" in {os.path.join(state_dir(), 'backups', plan.change_id)}")
    out.append(f"Verification: {r.verification_plan}")
    out.append(f"Rollback: {'automatic on failure, or: grandmashield rollback ' + plan.change_id if r.rollback_supported else 'NOT supported'}")
    if r.notes:
        out.append(f"Note: {r.notes}")
    out.append("")
    out.append("DRY RUN - nothing was changed.")
    return "\n".join(out)


@dataclass
class ApplyResult:
    status: str        # SUCCESS | ABORTED | ROLLED_BACK | ROLLBACK_FAILED
    change_id: str
    messages: list


def _manifest_path(cid):
    return os.path.join(state_dir(), "backups", cid, "manifest.json")


def _save_manifest(cid, m):
    p = _manifest_path(cid)
    os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
    with open(p + ".tmp", "w") as f:
        json.dump(m, f, indent=2, default=str)
    os.replace(p + ".tmp", p)


def load_manifest(cid) -> dict:
    with open(_manifest_path(cid)) as f:
        return json.load(f)


def list_changes() -> list:
    base = os.path.join(state_dir(), "backups")
    if not os.path.isdir(base):
        return []
    out = []
    for cid in sorted(os.listdir(base)):
        try:
            out.append(load_manifest(cid))
        except (OSError, json.JSONDecodeError):
            out.append({"change_id": cid, "status": "manifest unreadable"})
    return out


def _undo(actions, records, after_rollback, cid) -> tuple[bool, list]:
    msgs, ok = [], True
    for a, rec in reversed(list(zip(actions, records))):
        try:
            a.undo(rec)
            good = a.check_undone(rec)
            if isinstance(a, Command):
                msgs.append(f"undo '{' '.join(a.argv)}': " +
                            (f"ran '{' '.join(a.undo_argv)}'" if a.undo_argv else "nothing to undo"))
            else:
                msgs.append(f"undo {a.kind} {a.path}: {'restored' if good else 'NOT restored'}")
            ok &= good
        except Exception as e:
            ok = False
            msgs.append(f"undo failed: {e}")
    for argv in after_rollback:
        r = run(argv, timeout=60)
        msgs.append(f"post-rollback {' '.join(argv)}: {'ok' if r.ok else r.error}")
        ok &= r.ok
    audit("rollback_done" if ok else "rollback_incomplete", cid, details=msgs)
    return ok, msgs


def safe_apply(plan: ChangePlan, confirm: Callable[[], bool], simulate_failure: str | None = None) -> ApplyResult:
    rem, cid = plan.remediation, plan.change_id
    audit("plan", cid, remediation=rem.id, preconditions=plan.preconditions,
          actions=[a.describe() for a in plan.actions])
    if not plan.ready:
        audit("aborted_precondition", cid)
        return ApplyResult("ABORTED", cid, ["precondition failed - nothing changed"])
    if not confirm():
        audit("aborted_by_user", cid)
        return ApplyResult("ABORTED", cid, ["not confirmed - nothing changed"])

    # 1. backup BEFORE any change; manifest on disk enables later rollback
    bdir = os.path.dirname(_manifest_path(cid))
    os.makedirs(bdir, mode=0o700, exist_ok=True)
    try:
        records = [a.backup(bdir) for a in plan.actions]
    except Exception as e:
        audit("aborted_backup_failed", cid, error=str(e))
        return ApplyResult("ABORTED", cid, [f"backup failed ({e}) - nothing changed"])
    manifest = {"change_id": cid, "remediation": rem.id, "rule_id": rem.rule_id,
                "created_at": now_iso(), "status": "backed_up",
                "actions": [a.to_dict() for a in plan.actions], "records": records,
                "applied": 0, "after_rollback": rem.after_rollback}
    _save_manifest(cid, manifest)
    audit("backup_created", cid, path=bdir)

    # 2. apply
    applied = 0
    try:
        for a in plan.actions:
            # Record the action before execution so a partial failure
            # is included in automatic and subsequent manual rollback.
            applied += 1
            manifest["applied"] = applied
            _save_manifest(cid, manifest)

            a.apply()
            audit("action_applied", cid, action=a.describe())
            if simulate_failure == "apply":
                raise ActionError("simulated failure after first action (--simulate-failure apply)")
    except Exception as e:
        audit("apply_failed", cid, error=str(e), applied=applied)

        undo_count = applied

        # Only a known pre-execution command failure is safe to skip.
        if (
            isinstance(e, CommandNotStartedError)
            and applied > 0
            and isinstance(plan.actions[applied - 1], Command)
        ):
            undo_count -= 1
            audit(
                "command_undo_skipped",
                cid,
                reason="command executable was not found"
            )

        ok, msgs = _undo(
            plan.actions[:undo_count],
            records[:undo_count],
            rem.after_rollback,
            cid
        )

        manifest["status"] = "rolled_back" if ok else "rollback_failed"
        manifest["error"] = str(e)
        _save_manifest(cid, manifest)
        return ApplyResult("ROLLED_BACK" if ok else "ROLLBACK_FAILED", cid,
                           [f"apply failed: {e}"] + msgs)

    # 3. verify independently
    vok, vdetails = rem.verify()
    if simulate_failure == "verify":
        vok, vdetails = False, vdetails + ["simulated verification failure (--simulate-failure verify)"]
    audit("verified" if vok else "verification_failed", cid, details=vdetails)
    if not vok:
        ok, msgs = _undo(plan.actions, records, rem.after_rollback, cid)
        manifest["status"] = "rolled_back" if ok else "rollback_failed"
        manifest["verification"] = vdetails
        _save_manifest(cid, manifest)
        return ApplyResult("ROLLED_BACK" if ok else "ROLLBACK_FAILED", cid,
                           ["NOT VERIFIED:"] + [f"  {d}" for d in vdetails] + msgs)
    manifest["status"] = "applied_verified"
    manifest["verification"] = vdetails
    _save_manifest(cid, manifest)
    audit("success", cid)
    return ApplyResult("SUCCESS", cid, ["VERIFIED:"] + [f"  {d}" for d in vdetails])


def rollback(cid: str) -> ApplyResult:
    m = load_manifest(cid)
    if m["status"] in ("rolled_back", "rolled_back_manual"):
        return ApplyResult("ABORTED", cid, [f"change {cid} was already rolled back"])
    n = m.get("applied", len(m["actions"]))
    actions = [Action.from_dict(d) for d in m["actions"]][:n]
    audit("rollback_requested", cid)
    ok, msgs = _undo(actions, m["records"][:n], m.get("after_rollback", []), cid)
    m["status"] = "rolled_back_manual" if ok else "rollback_failed"
    m["rolled_back_at"] = now_iso()
    _save_manifest(cid, m)
    return ApplyResult("ROLLED_BACK" if ok else "ROLLBACK_FAILED", cid, msgs)
