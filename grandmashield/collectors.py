"""Collectors: read security-relevant OS state and return structured Observations.

Rules:
  * A collector never decides whether something is good or bad - that is the
    rule engine's job.
  * A collector never raises for expected failures. If it cannot determine
    the state it returns status=UNKNOWN with an explicit error.
  * Parsing is done by small pure functions (parse_*) so it can be unit
    tested with captured text, independent of the machine.
"""
from __future__ import annotations

import glob
import grp
import os
import platform
import pwd
import re
import stat
import time
from concurrent.futures import ThreadPoolExecutor

from .model import Observation, Status
from .runner import run, read_file, is_root, which

# --------------------------------------------------------------------------
# Pure parsers (unit-tested in tests/test_parsers.py)
# --------------------------------------------------------------------------

NOLOGIN_SHELLS = {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/sync", ""}


def parse_passwd(text: str) -> list:
    users = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, _pw, uid, gid, gecos, home, shell = parts[:7]
        try:
            uid_i, gid_i = int(uid), int(gid)
        except ValueError:
            continue
        users.append({
            "name": name, "uid": uid_i, "gid": gid_i, "home": home, "shell": shell,
            "can_login": shell not in NOLOGIN_SHELLS,
            "kind": "root" if uid_i == 0 and name == "root" else
                    ("human" if 1000 <= uid_i < 60000 else "system"),
        })
    return users


def parse_group(text: str) -> dict:
    groups = {}
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < 4:
            continue
        name, _pw, gid, members = parts[:4]
        try:
            gid_i = int(gid)
        except ValueError:
            continue
        groups[name] = {"gid": gid_i, "members": [m for m in members.split(",") if m]}
    return groups


def parse_shadow(text: str) -> dict:
    """Return {user: state} where state is 'empty', 'locked', 'set' or 'none'."""
    out = {}
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < 2:
            continue
        name, h = parts[0], parts[1]
        if h == "":
            out[name] = "empty"          # no password at all -> anyone can log in
        elif h in ("*", "!", "!!", "!*") or h.startswith("!"):
            out[name] = "locked"
        else:
            out[name] = "set"
    return out


def parse_ss(text: str) -> list:
    """Parse `ss -tulnpH` output into socket dicts."""
    socks = []
    for line in text.splitlines():
        f = line.split()
        if len(f) < 5:
            continue
        netid, state, local = f[0], f[1], f[4]
        proc = " ".join(f[6:]) if len(f) > 6 else ""
        if ":" not in local:
            continue
        addr, port = local.rsplit(":", 1)
        addr = addr.strip("[]").split("%")[0]
        try:
            port_i = int(port)
        except ValueError:
            continue
        m = re.search(r'\(\("([^"]+)",pid=(\d+)', proc)
        if addr in ("0.0.0.0", "::", "*"):
            scope = "all"
        elif addr.startswith("127.") or addr == "::1":
            scope = "loopback"
        else:
            scope = "specific"
        socks.append({
            "protocol": netid, "state": state, "address": addr, "port": port_i,
            "scope": scope,
            "process": m.group(1) if m else None,
            "pid": int(m.group(2)) if m else None,
        })
    return socks


def parse_ufw_status(text: str) -> dict:
    d = {"active": None, "default_incoming": None, "rules": []}
    in_rules = False
    for line in text.splitlines():
        s = line.strip()
        if s.lower().startswith("status:"):
            d["active"] = s.split(":", 1)[1].strip().lower() == "active"
        elif s.lower().startswith("default:"):
            m = re.search(r"(\w+) \(incoming\)", s)
            if m:
                d["default_incoming"] = m.group(1).lower()
        elif s.startswith("--"):
            in_rules = True
        elif in_rules and s:
            d["rules"].append(re.sub(r"\s{2,}", " | ", s))
    return d


def parse_sshd_T(text: str) -> dict:
    """Parse `sshd -T` (effective config, keys already lowercase)."""
    cfg = {}
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            k = parts[0].lower()
            if k == "port":
                cfg.setdefault("port", [])
                cfg["port"].append(parts[1])
            else:
                cfg.setdefault(k, parts[1])
    if "port" in cfg:
        cfg["port"] = ",".join(cfg["port"])
    return cfg


def parse_sshd_config_files(main_path: str = "/etc/ssh/sshd_config") -> tuple[dict, list, list]:
    """Fallback for non-root: emulate sshd's first-value-wins reading of the
    config, following Include directives, ignoring Match blocks.
    Returns (config, files_read, unreadable)."""
    cfg, read, unreadable = {}, [], []

    def _read(path, depth=0):
        if depth > 5:
            return
        text, err = read_file(path)
        if text is None:
            unreadable.append(f"{path}: {err}")
            return
        read.append(path)
        in_match = False
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = re.split(r"\s+|=", line, maxsplit=1)
            if len(parts) != 2:
                continue
            key, val = parts[0].lower(), parts[1].strip()
            if key == "match":
                in_match = True
                continue
            if in_match:
                continue
            if key == "include":
                for pattern in val.split():
                    if not pattern.startswith("/"):
                        pattern = os.path.join("/etc/ssh", pattern)
                    for p in sorted(glob.glob(pattern)):
                        _read(p, depth + 1)
                continue
            cfg.setdefault(key, val.lower() if key != "port" else val)

    _read(main_path)
    return cfg, read, unreadable


def parse_apt_upgradable(text: str) -> dict:
    pkgs, security = [], []
    for line in text.splitlines():
        if "/" not in line or "upgradable" not in line:
            continue
        name = line.split("/", 1)[0]
        pkgs.append(name)
        if "-security" in line:
            security.append(name)
    return {"upgradable": len(pkgs), "security": len(security),
            "security_packages": security[:30]}


def parse_apt_config(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        m = re.match(r'^(APT::Periodic::[\w-]+)\s+"([^"]*)";', line.strip())
        if m:
            out[m.group(1)] = m.group(2)
    return out


def parse_sudoers_nopasswd(text: str) -> list:
    hits = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") and not s.startswith("#include"):
            continue
        if "NOPASSWD" in s and not s.startswith("Defaults"):
            hits.append(s)
    return hits


# --------------------------------------------------------------------------
# Collectors
# --------------------------------------------------------------------------

PRIVSEP_DIR = "/run/sshd"


def run_sshd(args: list):
    """Run sshd in test mode (-t / -T).

    On Ubuntu 24.04 sshd is socket-activated: /run/sshd (its privilege
    separation directory) only exists while ssh.service is running, and
    'sshd -t/-T' refuses to run without it. If that is the only problem and we
    are root, create the empty runtime directory exactly as systemd's
    RuntimeDirectory=sshd would (tmpfs, removed at reboot) and retry.
    Returns (CmdResult, note or None)."""
    r = run(["sshd"] + list(args))
    if not r.ok and "privilege separation directory" in (r.stderr + r.stdout) and is_root():
        try:
            os.makedirs(PRIVSEP_DIR, mode=0o755, exist_ok=True)
        except OSError as e:
            return r, f"could not create {PRIVSEP_DIR}: {e}"
        return run(["sshd"] + list(args)), f"created empty runtime dir {PRIVSEP_DIR} (as systemd does)"
    return r, None

def _obs(name, data=None, source=None, error=None, partial=None, status=None):
    if status is None:
        status = Status.UNKNOWN if (data is None) else Status.OK
    return Observation(name=name, status=status, data=data or {}, source=source or [],
                       error=error, partial=partial or [])


def collect_os() -> Observation:
    text, err = read_file("/etc/os-release")
    data = {"kernel": platform.release(), "hostname": platform.node(), "arch": platform.machine()}
    if text:
        for line in text.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                if k in ("ID", "VERSION_ID", "PRETTY_NAME"):
                    data[k.lower()] = v.strip('"')
    r = run(["systemd-detect-virt"], timeout=5)
    data["virtualization"] = r.stdout.strip() or "none" if r.returncode is not None else "unknown"
    return _obs("os", data, ["/etc/os-release", "uname", "systemd-detect-virt"],
                partial=[] if text else [f"/etc/os-release: {err}"])


def collect_users() -> Observation:
    text, err = read_file("/etc/passwd")
    if text is None:
        return _obs("users", None, ["/etc/passwd"], error=f"cannot read /etc/passwd: {err}")
    users = parse_passwd(text)
    source, partial = ["/etc/passwd"], []
    shadow_text, serr = read_file("/etc/shadow")
    if shadow_text is not None:
        source.append("/etc/shadow")
        states = parse_shadow(shadow_text)
        for u in users:
            u["password"] = states.get(u["name"], "unknown")
    else:
        partial.append(f"/etc/shadow: {serr} (run as root to check empty passwords)")
        for u in users:
            u["password"] = "unknown"
    return _obs("users", {"users": users, "shadow_readable": shadow_text is not None},
                source, partial=partial)


ADMIN_GROUPS = ("sudo", "admin", "wheel")


def collect_privileges() -> Observation:
    gtext, gerr = read_file("/etc/group")
    ptext, perr = read_file("/etc/passwd")
    if gtext is None or ptext is None:
        return _obs("privileges", None, ["/etc/group", "/etc/passwd"],
                    error=f"cannot read group/passwd: {gerr or perr}")
    groups = parse_group(gtext)
    users = parse_passwd(ptext)
    admins = set()
    for g in ADMIN_GROUPS:
        if g in groups:
            admins.update(groups[g]["members"])
            admins.update(u["name"] for u in users if u["gid"] == groups[g]["gid"])
    uid0 = [u["name"] for u in users if u["uid"] == 0]
    data = {"admin_groups_present": [g for g in ADMIN_GROUPS if g in groups],
            "admin_users": sorted(admins), "uid0_accounts": uid0}
    source, partial = ["/etc/group", "/etc/passwd"], []
    nopasswd, readable = [], True
    for path in ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*")):
        base = os.path.basename(path)
        if base.endswith("~") or "." in base:  # sudo skips these files
            continue
        t, e = read_file(path)
        if t is None:
            readable = False
            partial.append(f"{path}: {e}")
            continue
        source.append(path)
        nopasswd += [f"{path}: {line}" for line in parse_sudoers_nopasswd(t)]
    data["sudoers_readable"] = readable
    data["nopasswd_rules"] = nopasswd
    return _obs("privileges", data, source, partial=partial)


def collect_services() -> Observation:
    r1 = run(["systemctl", "list-unit-files", "--type=service", "--type=socket",
              "--no-legend", "--no-pager"])
    r2 = run(["systemctl", "list-units", "--type=service", "--type=socket", "--all",
              "--no-legend", "--no-pager", "--plain"])
    if not r1.ok or not r2.ok:
        bad = r1 if not r1.ok else r2
        return _obs("services", None, ["systemctl"],
                    error=f"systemctl {bad.error}: {bad.stderr.strip()[:200]}")
    services = {}
    for line in r1.stdout.splitlines():
        f = line.split()
        if len(f) >= 2:
            services[f[0]] = {"enabled": f[1], "active": "inactive", "sub": "dead"}
    for line in r2.stdout.splitlines():
        f = line.split()
        if len(f) >= 4:
            s = services.setdefault(f[0], {"enabled": "unknown"})
            s["active"], s["sub"] = f[2], f[3]
    running = sorted(n for n, s in services.items() if s.get("active") == "active")
    return _obs("services", {"services": services, "active": running},
                ["systemctl list-unit-files", "systemctl list-units"])


def collect_ports() -> Observation:
    r = run(["ss", "-tulnpH"])
    if not r.ok:
        return _obs("ports", None, ["ss -tulnpH"], error=f"ss {r.error}: {r.stderr.strip()[:200]}")
    socks = parse_ss(r.stdout)
    partial = []
    if not is_root() and any(s["process"] is None for s in socks):
        partial.append("owning process of some sockets hidden (run as root)")
    return _obs("ports", {"listening": socks}, ["ss -tulnpH"], partial=partial)


def collect_firewall() -> Observation:
    if which("ufw"):
        r = run(["ufw", "status", "verbose"])
        if r.ok:
            d = parse_ufw_status(r.stdout)
            d["tool"] = "ufw"
            d["method"] = "runtime"
            if d["active"] is None:
                return _obs("firewall", None, ["ufw status verbose"],
                            error="unrecognized ufw output")
            return _obs("firewall", d, ["ufw status verbose"])
        # Non-root fallback: configured (not runtime) state
        text, _ = read_file("/etc/ufw/ufw.conf")
        if text is not None:
            m = re.search(r"^ENABLED=(\w+)", text, re.M)
            if m:
                return _obs("firewall", {"tool": "ufw", "active": m.group(1).lower() == "yes",
                                         "default_incoming": None, "rules": [],
                                         "method": "config-file"},
                            ["/etc/ufw/ufw.conf"],
                            partial=[f"ufw status: {r.error} - used configured state instead"])
        return _obs("firewall", None, ["ufw status verbose"],
                    error=f"ufw {r.error}: {r.stderr.strip()[:200]}")
    if which("nft"):
        r = run(["nft", "list", "ruleset"])
        if r.ok:
            active = "hook input" in r.stdout
            policy = re.search(r"hook input.*policy (\w+)", r.stdout)
            return _obs("firewall", {"tool": "nftables", "active": active,
                                     "default_incoming": "deny" if policy and policy.group(1) == "drop"
                                     else ("allow" if active else None), "rules": [],
                                     "method": "runtime"}, ["nft list ruleset"])
        return _obs("firewall", None, ["nft list ruleset"], error=f"nft {r.error}")
    return _obs("firewall", {"tool": None, "active": False, "default_incoming": None,
                             "rules": [], "method": "no firewall tool installed"},
                ["which ufw nft"])


def collect_ssh() -> Observation:
    sshd = which("sshd")
    if not sshd:
        return _obs("ssh", {"installed": False, "running": False, "config": {}}, ["which sshd"])
    act = run(["systemctl", "is-active", "ssh.service", "ssh.socket", "sshd.service"], timeout=5)
    states = act.stdout.split()
    running = "active" in states if act.returncode is not None and states else None
    data = {"installed": True, "running": running}
    r, note = run_sshd(["-T"])
    if r.ok:
        data["config"] = parse_sshd_T(r.stdout)
        data["method"] = "sshd -T (effective)"
        return _obs("ssh", data, ["sshd -T", "systemctl is-active ssh"],
                    partial=[note] if note else [])
    cfg, files, unreadable = parse_sshd_config_files()
    if not files:
        return _obs("ssh", None, ["/etc/ssh/sshd_config"],
                    error=f"cannot read sshd config: {'; '.join(unreadable)}")
    data["config"] = cfg
    data["method"] = "config files (approximate)"
    reason = (r.stderr or r.stdout).strip().splitlines()
    return _obs("ssh", data, files,
                partial=[f"sshd -T: {r.error}" + (f" ({reason[0][:120]})" if reason else "")] + unreadable)


def collect_updates() -> Observation:
    source, partial, data = [], [], {}
    r = run(["apt", "list", "--upgradable"], timeout=60)
    if r.ok:
        data.update(parse_apt_upgradable(r.stdout))
        source.append("apt list --upgradable")
    else:
        return _obs("updates", None, ["apt list --upgradable"], error=f"apt {r.error}")
    stamp = "/var/lib/apt/periodic/update-success-stamp"
    try:
        ref = stamp if os.path.exists(stamp) else "/var/lib/apt/lists"
        data["package_lists_age_days"] = round((time.time() - os.stat(ref).st_mtime) / 86400, 1)
    except OSError:
        data["package_lists_age_days"] = None
    q = run(["dpkg-query", "-W", "-f=${Status}", "unattended-upgrades"], timeout=10)
    data["unattended_installed"] = q.ok and "install ok installed" in q.stdout
    c = run(["apt-config", "dump"], timeout=10)
    if c.ok:
        cfg = parse_apt_config(c.stdout)
        data["periodic_update_lists"] = cfg.get("APT::Periodic::Update-Package-Lists", "0")
        data["periodic_unattended"] = cfg.get("APT::Periodic::Unattended-Upgrade", "0")
        source.append("apt-config dump")
    else:
        partial.append("apt-config dump failed")
        data["periodic_unattended"] = None
    data["reboot_required"] = os.path.exists("/var/run/reboot-required")
    return _obs("updates", data, source, partial=partial)


SENSITIVE_FILES = {
    # path: (max mode, allowed owners, allowed groups)
    "/etc/passwd": (0o644, ("root",), ("root",)),
    "/etc/group": (0o644, ("root",), ("root",)),
    "/etc/shadow": (0o640, ("root",), ("root", "shadow")),
    "/etc/gshadow": (0o640, ("root",), ("root", "shadow")),
    "/etc/sudoers": (0o440, ("root",), ("root",)),
}


def stat_file(path: str) -> dict | None:
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    try:
        owner = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        owner = str(st.st_uid)
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = str(st.st_gid)
    return {"mode": oct(stat.S_IMODE(st.st_mode)), "owner": owner, "group": group}


def collect_file_permissions(paths: dict | None = None) -> Observation:
    paths = paths or SENSITIVE_FILES
    files = {}
    for p in paths:
        files[p] = stat_file(p)
    return _obs("file_permissions", {"files": files}, list(paths))


def collect_world_writable(roots=("/etc",), limit=50) -> Observation:
    found, errors = [], 0

    def record_walk_error(exc):
        nonlocal errors
        errors += 1

    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, onerror=record_walk_error):
            for name in dirnames + filenames:
                p = os.path.join(dirpath, name)
                try:
                    st = os.lstat(p)
                except OSError:
                    errors += 1
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                mode = st.st_mode
                if mode & stat.S_IWOTH and not (stat.S_ISDIR(mode) and mode & stat.S_ISVTX):
                    found.append({"path": p, "mode": oct(stat.S_IMODE(mode))})
    return _obs("world_writable", {"roots": list(roots), "count": len(found),
                                   "items": found[:limit]},
                [f"walk {r}" for r in roots],
                partial=[f"{errors} entries or directories could not be inspected"]
                if errors else [])


def collect_kernel() -> Observation:
    data, partial = {}, []
    for key, path in {"aslr": "/proc/sys/kernel/randomize_va_space",
                      "ip_forward": "/proc/sys/net/ipv4/ip_forward"}.items():
        t, e = read_file(path)
        if t is None:
            partial.append(f"{path}: {e}")
            data[key] = None
        else:
            data[key] = t.strip()
    if all(v is None for v in data.values()):
        return _obs("kernel", None, ["/proc/sys"], error="; ".join(partial))
    return _obs("kernel", data, ["/proc/sys/kernel/randomize_va_space",
                                 "/proc/sys/net/ipv4/ip_forward"], partial=partial)


COLLECTORS = {
    "os": collect_os,
    "users": collect_users,
    "privileges": collect_privileges,
    "services": collect_services,
    "ports": collect_ports,
    "firewall": collect_firewall,
    "ssh": collect_ssh,
    "updates": collect_updates,
    "file_permissions": collect_file_permissions,
    "world_writable": collect_world_writable,
    "kernel": collect_kernel,
}


def _timed(name, fn) -> Observation:
    t0 = time.perf_counter()
    try:
        obs = fn()
    except Exception as e:  # a crashed collector is reported, never hidden
        obs = Observation(name=name, status=Status.UNKNOWN,
                          error=f"collector crashed: {type(e).__name__}: {e}")
    obs.duration_ms = round((time.perf_counter() - t0) * 1000, 1)
    return obs


def collect_all(names=None, parallel: bool = False) -> dict:
    names = list(names or COLLECTORS)
    if parallel:
        with ThreadPoolExecutor(max_workers=min(8, len(names))) as ex:
            futs = {n: ex.submit(_timed, n, COLLECTORS[n]) for n in names}
            return {n: futs[n].result() for n in names}
    return {n: _timed(n, COLLECTORS[n]) for n in names}
