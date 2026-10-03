"""Synthetic observations: a 'hardened' baseline that individual tests weaken."""
import copy

from grandmashield.model import Observation, Status


def ok(name, data):
    return Observation(name=name, status=Status.OK, data=data)


def unknown(name, error="simulated"):
    return Observation(name=name, status=Status.UNKNOWN, error=error)


HARDENED = {
    "os": {"hostname": "test", "pretty_name": "Ubuntu 24.04 LTS"},
    "users": {"shadow_readable": True, "users": [
        {"name": "root", "uid": 0, "gid": 0, "can_login": True, "password": "locked"},
        {"name": "alice", "uid": 1000, "gid": 1000, "can_login": True, "password": "set"}]},
    "privileges": {"admin_users": ["alice"], "uid0_accounts": ["root"], "nopasswd_rules": [],
                   "sudoers_readable": True, "admin_groups_present": ["sudo"]},
    "services": {"services": {}, "active": ["ssh.service", "cron.service"]},
    "ports": {"listening": [
        {"protocol": "tcp", "state": "LISTEN", "address": "0.0.0.0", "port": 22, "scope": "all",
         "process": "sshd", "pid": 1},
        {"protocol": "udp", "state": "UNCONN", "address": "127.0.0.53", "port": 53,
         "scope": "loopback", "process": "systemd-resolve", "pid": 2}]},
    "firewall": {"tool": "ufw", "active": True, "default_incoming": "deny", "rules": [],
                 "method": "runtime"},
    "ssh": {"installed": True, "running": True,
            "config": {"permitrootlogin": "no", "passwordauthentication": "no",
                       "permitemptypasswords": "no", "port": "22"}},
    "updates": {"upgradable": 0, "security": 0, "security_packages": [],
                "package_lists_age_days": 0.5, "unattended_installed": True,
                "periodic_unattended": "1", "periodic_update_lists": "1",
                "reboot_required": False},
    "file_permissions": {"files": {
        "/etc/passwd": {"mode": "0o644", "owner": "root", "group": "root"},
        "/etc/group": {"mode": "0o644", "owner": "root", "group": "root"},
        "/etc/shadow": {"mode": "0o640", "owner": "root", "group": "shadow"},
        "/etc/gshadow": {"mode": "0o640", "owner": "root", "group": "shadow"},
        "/etc/sudoers": {"mode": "0o440", "owner": "root", "group": "root"}}},
    "world_writable": {"roots": ["/etc"], "count": 0, "items": []},
    "kernel": {"aslr": "2", "ip_forward": "0"},
}


def _merge(dst, src):
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict) and k != "files":
            _merge(dst[k], v)
        else:
            dst[k] = v


def make_obs(**changes):
    """make_obs(firewall={'active': False}) -> hardened observations with changes merged.
    Pass a value of None to make that observation UNKNOWN."""
    data = copy.deepcopy(HARDENED)
    obs = {}
    for name, d in data.items():
        if name in changes:
            if changes[name] is None:
                obs[name] = unknown(name)
                continue
            _merge(d, changes[name])
        obs[name] = ok(name, d)
    return obs
