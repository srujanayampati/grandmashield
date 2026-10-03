"""Safe command execution.

Every external command goes through run(). It never raises for the usual
failure modes; instead it returns a CmdResult whose `error` field says what
went wrong ("missing", "timeout", "permission", "failed"). Collectors turn
that into an explicit UNKNOWN observation instead of guessing.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass

DEFAULT_TIMEOUT = 15


@dataclass
class CmdResult:
    argv: list
    returncode: int | None
    stdout: str
    stderr: str
    error: str | None = None  # None means the command ran and exited 0

    @property
    def ok(self) -> bool:
        return self.error is None


def is_root() -> bool:
    return os.geteuid() == 0


def which(name: str) -> str | None:
    # sbin directories are not always in PATH for normal users
    path = os.environ.get("PATH", "") + ":/usr/sbin:/sbin:/usr/local/sbin"
    return shutil.which(name, path=path)


def run(argv: list, timeout: int = DEFAULT_TIMEOUT, env_extra: dict | None = None) -> CmdResult:
    exe = which(argv[0])
    if exe is None:
        return CmdResult(argv, None, "", f"{argv[0]}: command not found", error="missing")
    env = dict(os.environ)
    env.update({"LC_ALL": "C", "LANG": "C"})  # stable, parseable output
    if env_extra:
        env.update(env_extra)
    try:
        p = subprocess.run([exe] + list(argv[1:]), capture_output=True, text=True,
                           timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return CmdResult(argv, None, "", f"timed out after {timeout}s", error="timeout")
    except PermissionError as e:
        return CmdResult(argv, None, "", str(e), error="permission")
    except OSError as e:
        return CmdResult(argv, None, "", str(e), error="failed")
    err = None
    if p.returncode != 0:
        low = (p.stderr or "").lower()
        if "permission denied" in low or "must be root" in low or "need to be root" in low \
                or "operation not permitted" in low:
            err = "permission"
        else:
            err = "failed"
    return CmdResult(argv, p.returncode, p.stdout, p.stderr, error=err)


def read_file(path: str) -> tuple[str | None, str | None]:
    """Return (content, error). error is 'missing', 'permission' or 'failed'."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(), None
    except FileNotFoundError:
        return None, "missing"
    except PermissionError:
        return None, "permission"
    except OSError as e:
        return None, f"failed: {e}"
