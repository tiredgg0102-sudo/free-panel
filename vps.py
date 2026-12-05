"""
Chroot + sshd VPS backend.

This module replaces the LXD/pylxd implementation with a backend that only
needs plain Linux privileges (CAP_SYS_CHROOT, CAP_MKNOD, optional CAP_SYS_ADMIN
for /proc + devpts mounts).  It works inside unprivileged-ish Docker/LXC
containers where cgroup delegation is blocked and LXD cannot start.

How a VPS works here
--------------------
  * One shared, pre-built Ubuntu root filesystem lives in
        /var/lib/deup-vps/base
  * Each VPS is a full copy of that rootfs:
        /var/lib/deup-vps/<container_id>
  * A dedicated sshd runs jailed inside the copy with `chroot` and listens
    on the host's public port assigned by nat.py (10000-10999).
  * Metadata (cpu / ram / disk / password / ssh port) is kept outside the
    jail in /var/lib/deup-vps/meta/<container_id>.json.

Trade-offs (accepted for this host)
-----------------------------------
  * No cgroup limits: CPU/RAM quotas are recorded and displayed but not
    hard-enforced.
  * Networking is shared with the host.  Ports are visible to everyone.
  * Root inside the jail is host root from the kernel's point of view.

Everything else (create / start / stop / suspend / reinstall / destroy,
file manager, exec, logs, stats, sshx, mining detection) keeps the exact
public API that app.py imports.
"""

import base64
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import sqlite3
import stat as statmod
import string
import subprocess
import time
import urllib.request

import node_policy

try:
    from brand import brand_container
except Exception:                                     # pragma: no cover
    def brand_container(inst):
        pass

# ── constants ───────────────────────────────────────────────────────────────

BACKEND      = "chroot"
IMAGE_ALIAS  = os.environ.get("VPS_IMAGE_ALIAS", "ubuntu/24.04")
STORAGE_POOL = os.environ.get("VPS_STORAGE_POOL", "zfs-new")
DB           = "panel.db"

VPS_ROOT  = os.environ.get("VPS_CHROOT_ROOT", "/var/lib/deup-vps")
BASE_ROOT = os.path.join(VPS_ROOT, "base")
META_DIR  = os.path.join(VPS_ROOT, "meta")
LOG_DIR   = os.path.join(VPS_ROOT, "logs")

MAX_VPS_PER_NODE     = 150
TOTAL_DISK_BUDGET_GB = 6 * 1024
try:
    MIN_FREE_DISK_GB = int(os.environ.get("MIN_FREE_DISK_GB", "5"))
except Exception:
    MIN_FREE_DISK_GB = 5

CHROOT_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/root",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TERM": "dumb",
    "DEBIAN_FRONTEND": "noninteractive",
}

UBUNTU_BASE_INDEX = "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/"
UBUNTU_MIRROR     = "http://archive.ubuntu.com/ubuntu/"


# ── tiny result object (mimics pylxd exec result) ───────────────────────────

class _ExecResult:
    def __init__(self, exit_code: int, stdout: str, stderr: str):
        self.exit_code = exit_code
        self.stdout    = stdout
        self.stderr    = stderr

    @property
    def output(self):
        return (self.stdout or "") + (self.stderr or "")


# ── paths / metadata ────────────────────────────────────────────────────────

def _path(name: str) -> str:
    return os.path.join(VPS_ROOT, name)


def _meta_path(name: str) -> str:
    return os.path.join(META_DIR, name + ".json")


def _ensure_dirs():
    for d in (VPS_ROOT, META_DIR, LOG_DIR):
        os.makedirs(d, exist_ok=True)
    try:
        os.chmod(VPS_ROOT, 0o711)
    except Exception:
        pass


def _load_meta(name: str) -> dict | None:
    try:
        with open(_meta_path(name), "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def list_vps_names() -> list[str]:
    """Names of VPSes that have metadata (used by the installer repair path)."""
    _ensure_dirs()
    try:
        return sorted(f[:-5] for f in os.listdir(META_DIR)
                      if f.endswith(".json") and _VPS_NAME_RE.match(f[:-5]))
    except Exception:
        return []


def meta_exists(name: str) -> bool:
    """Public, read-only check used by SSHX authorization."""
    return os.path.isfile(_meta_path(name))


def load_meta(name: str) -> dict | None:
    """Public read-only metadata accessor (returns a copy)."""
    meta = _load_meta(name)
    return dict(meta) if meta else None


def _save_meta(name: str, data: dict):
    _ensure_dirs()
    tmp = _meta_path(name) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, _meta_path(name))


def _iter_metas():
    try:
        names = sorted(os.listdir(META_DIR))
    except Exception:
        return
    for fn in names:
        if not fn.endswith(".json"):
            continue
        try:
            with open(os.path.join(META_DIR, fn), "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get("name"):
                yield data
        except Exception:
            continue


# ── process helpers ─────────────────────────────────────────────────────────

def _pids_in(name: str) -> list[int]:
    """Every PID whose root directory is this VPS' chroot."""
    real = os.path.realpath(_path(name))
    pids = []
    try:
        entries = os.listdir("/proc")
    except Exception:
        return pids
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            root = os.readlink(f"/proc/{entry}/root")
        except OSError:
            continue
        if os.path.realpath(root) == real:
            pids.append(int(entry))
    return pids


def _proc_cmdline(pid: int) -> list:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read()
    except OSError:
        return []
    return [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]


def _pid_is_sshd(pid: int) -> bool:
    argv = _proc_cmdline(pid)
    return bool(argv) and os.path.basename(argv[0]).startswith("sshd")


def _sshd_master_pid(name: str):
    """Return the verified sshd master PID for a VPS, if it is alive.

    ``/proc/<pid>/root`` is the strongest signal, but it is not reliable in
    LXC/PRoot setups: the runtime may hide the namespace root or report the
    container root instead of the chroot.  The sshd pidfile works everywhere,
    so it is checked as well, with the command line (and ``-p`` port when
    present) verified to avoid PID-reuse false positives.
    """
    port = _configured_port(name)
    candidates = []
    pid = _sshd_pid(name)
    if pid:
        candidates.append(pid)
    candidates.extend(_pids_in(name))
    seen = set()
    for pid in candidates:
        if not pid or pid in seen:
            continue
        seen.add(pid)
        try:
            os.kill(pid, 0)
        except OSError:
            continue
        if not _pid_is_sshd(pid):
            continue
        if port:
            argv = _proc_cmdline(pid)
            cmd_port = None
            for i, arg in enumerate(argv):
                if arg == "-p" and i + 1 < len(argv):
                    cmd_port = argv[i + 1]
                    break
                if arg.startswith("-p") and arg[2:].isdigit():
                    cmd_port = arg[2:]
                    break
            if cmd_port and cmd_port.isdigit() and int(cmd_port) != int(port):
                continue
        return pid
    return None


def _child_pids(pid: int) -> list[int]:
    children = []
    try:
        entries = os.listdir("/proc")
    except Exception:
        return children
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/stat", "r", errors="replace") as f:
                data = f.read()
        except OSError:
            continue
        # The comm field can contain spaces and parentheses, so split after
        # the final ')' -> fields: state ppid ...
        try:
            rest = data.rsplit(")", 1)[1].split()
            ppid = int(rest[1])
        except (IndexError, ValueError):
            continue
        if ppid == pid:
            children.append(int(entry))
    return children


def _process_tree(pid: int) -> set:
    tree = set()
    stack = [pid]
    while stack:
        current = stack.pop()
        if current in tree:
            continue
        tree.add(current)
        stack.extend(_child_pids(current))
    return tree


def _vps_pids(name: str) -> list[int]:
    """All processes that belong to this VPS.

    ``/proc/<pid>/root`` is the primary signal, but the sshd pidfile and its
    process tree are used as a fallback so start/stop/status keeps working on
    hosts where the chroot root is not visible through /proc (LXC, PRoot).
    """
    pids = set(_pids_in(name))
    master = _sshd_master_pid(name)
    if master:
        pids.add(master)
        pids.update(_process_tree(master))
    return sorted(pids)


_SIGKILL = getattr(signal, "SIGKILL", signal.SIGTERM)
_SIGSTOP = getattr(signal, "SIGSTOP", signal.SIGTERM)
_SIGCONT = getattr(signal, "SIGCONT", signal.SIGTERM)


def _kill_all(name: str, sig=_SIGKILL):
    for pid in _vps_pids(name):
        try:
            os.kill(pid, sig)
        except OSError:
            pass


def _wait_gone(name: str, timeout: float = 8.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not _vps_pids(name):
            return True
        time.sleep(0.25)
    return not _vps_pids(name)


# ── mount helpers (best effort) ─────────────────────────────────────────────

def _run(cmd: list, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def _is_mounted(target: str) -> bool:
    target = os.path.realpath(target)
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) > 4 and parts[4] == target:
                    return True
    except Exception:
        pass
    return False


def _mount_bind(src: str, dst: str) -> bool:
    if _is_mounted(dst):
        return True
    # The target may be an existing file (e.g. /proc/meminfo).  makedirs()
    # raises FileExistsError on a file even with exist_ok=True, so only create
    # parent directories when the target is genuinely missing.
    if not os.path.exists(dst):
        try:
            os.makedirs(dst, exist_ok=True)
        except Exception:
            return False
    try:
        return _run(["mount", "--bind", src, dst], timeout=15).returncode == 0
    except Exception:
        return False


def _mount_fs(fstype: str, src: str, dst: str, options: str = "") -> bool:
    if _is_mounted(dst):
        return True
    try:
        os.makedirs(dst, exist_ok=True)
    except Exception:
        return False
    cmd = ["mount", "-t", fstype]
    if options:
        cmd += ["-o", options]
    cmd += [src, dst]
    try:
        return _run(cmd, timeout=15).returncode == 0
    except Exception:
        return False


def _umount(target: str):
    if not _is_mounted(target):
        return
    try:
        _run(["umount", "-l", target], timeout=15)
    except Exception:
        pass


def _mkdir_devices(root: str, bind_fallback: bool = False):
    devs = {
        "null":    (1, 3),
        "zero":    (1, 5),
        "full":    (1, 7),
        "random":  (1, 8),
        "urandom": (1, 9),
        "tty":     (5, 0),
    }
    devdir = os.path.join(root, "dev")
    for name, (major, minor) in devs.items():
        p = os.path.join(devdir, name)
        if os.path.exists(p):
            if not bind_fallback:
                continue
            try:
                if statmod.S_ISCHR(os.stat(p).st_mode):
                    continue
            except OSError:
                continue
            # A previous bind left a regular-file placeholder behind after
            # umount (or a partial attempt did).  Re-bind it.
            _bind_device_node(name, p)
            continue
        try:
            os.mknod(p, 0o666 | statmod.S_IFCHR, os.makedev(major, minor))
            os.chmod(p, 0o666)
        except Exception:
            # Unprivileged LXC containers often block mknod even though the
            # host device nodes are available.  Binding the host node gives
            # sshd a working /dev/null, /dev/urandom, ... without extra caps.
            if bind_fallback:
                _bind_device_node(name, p)

    # Optional devices used by Docker/container workloads.  Best effort only;
    # missing nodes must never prevent normal SSH VPS startup.
    # /dev/kvm is intentionally never exposed (QEMU/VM acceleration is blocked).
    if bind_fallback:
        for name in ("net/tun", "fuse"):
            p = os.path.join(devdir, name)
            if os.path.lexists(p):
                continue
            src = os.path.join("/dev", name)
            if not os.path.exists(src):
                continue
            try:
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "a"):
                    pass
            except Exception:
                continue
            _bind_device_node(name, p)

    # Strict no-QEMU/KVM: remove device nodes if they exist in old roots.
    for name in ("kvm",):
        p = os.path.join(devdir, name)
        try:
            if os.path.lexists(p) and not os.path.isdir(p):
                _umount(p)
                os.remove(p)
        except Exception:
            pass

    # /dev/ptmx -- prefer the devpts-provided node, fall back to c 5:2
    ptmx = os.path.join(devdir, "ptmx")
    if not os.path.lexists(ptmx):
        try:
            os.mknod(ptmx, 0o666 | statmod.S_IFCHR, os.makedev(5, 2))
            os.chmod(ptmx, 0o666)
        except Exception:
            pass
    try:
        os.chmod(os.path.join(root, "tmp"), 0o1777)
    except Exception:
        pass

    # /dev/fd, /dev/stdin, /dev/stdout, /dev/stderr -- needed for process
    # substitution (bash <(curl ...)), here-docs and piped installers.
    # These are symlinks into /proc, which must be mounted at runtime.
    fd_links = {
        "fd":     "/proc/self/fd",
        "stdin":  "/proc/self/fd/0",
        "stdout": "/proc/self/fd/1",
        "stderr": "/proc/self/fd/2",
    }
    for name, target in fd_links.items():
        p = os.path.join(devdir, name)
        if os.path.lexists(p):
            continue
        try:
            os.symlink(target, p)
        except Exception:
            pass


def _bind_device_node(name: str, target: str) -> bool:
    """Bind a host device node over an empty file (mknod-less hosts)."""
    source = os.path.join("/dev", name)
    if not os.path.exists(source):
        return False
    created = False
    try:
        if not os.path.exists(target):
            with open(target, "a"):
                pass
            created = True
    except Exception:
        return False
    ok = _mount_bind(source, target)
    if not ok and created:
        try:
            os.remove(target)
        except Exception:
            pass
    return ok


# A chroot shares the host kernel, so guest tools such as neofetch/free read
# the host's global /proc/meminfo.  Project the VPS's recorded RAM limit into a
# per-guest meminfo file and bind-mount it over the guest's /proc/meminfo.
_MEMINFO_SCALED_KEYS = frozenset({
    "MemTotal", "MemFree", "MemAvailable", "Buffers", "Cached",
    "SReclaimable", "Shmem", "SwapTotal", "SwapFree", "SUnreclaim",
    "KernelStack", "PageTables", "CommitLimit", "Committed_AS",
})


def _write_guest_limits(name: str, cpu: int, ram_mb: int, disk_gb: int) -> bool:
    """Write the recorded plan limits where guest tools can read them."""
    path = os.path.join(_path(name), "etc", "vps-limits")
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"CPU_CORES={cpu}\nRAM_MB={ram_mb}\nDISK_GB={disk_gb}\n")
        os.chmod(path, 0o644)
        return True
    except Exception as e:
        print(f"[vps] could not write guest limits for {name}: {e}")
        return False


def _guest_cpuinfo_source(name: str) -> str:
    return os.path.join(_path(name), "etc", "vps-cpuinfo")


def _write_guest_cpuinfo(name: str, cores: int) -> bool:
    """Keep only the customer's allotted CPUs in the guest's cpuinfo."""
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as f:
            blocks = [b for b in re.split(r"\n\s*\n", f.read().strip()) if b.strip()]
        if not blocks:
            return False
        selected = [blocks[i % len(blocks)] for i in range(cores)]
        path = _guest_cpuinfo_source(name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n\n".join(selected) + "\n")
        os.chmod(path, 0o644)
        return True
    except Exception as e:
        print(f"[vps] CPU projection failed for {name}: {e}")
        return False


def _apply_guest_cpuinfo(name: str) -> bool:
    cores = int((_load_meta(name) or {}).get("cpu", 0) or 0)
    if cores <= 0:
        return False
    proc_cpuinfo = os.path.join(_path(name), "proc", "cpuinfo")
    if not os.path.exists(proc_cpuinfo):
        return False
    if not _write_guest_cpuinfo(name, cores):
        return False
    return _mount_bind(_guest_cpuinfo_source(name), proc_cpuinfo)


def _guest_meminfo_source(name: str) -> str:
    return os.path.join(_path(name), "etc", "vps-meminfo")


def _write_guest_meminfo(name: str, ram_mb: int) -> bool:
    """Build a meminfo file scaled to the VPS's recorded RAM allowance."""
    try:
        with open("/proc/meminfo", "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        total_kb = 0
        for line in lines:
            if line.startswith("MemTotal:"):
                total_kb = int(line.split()[1])
                break
        if total_kb <= 0 or ram_mb <= 0:
            return False

        scale = float(ram_mb * 1024) / float(total_kb)
        output = []
        for line in lines:
            parts = line.split(None, 2)
            if (len(parts) >= 2 and parts[0].rstrip(":") in _MEMINFO_SCALED_KEYS
                    and parts[1].isdigit()):
                value = int(int(parts[1]) * scale)
                output.append(f"{parts[0]} {value} kB\n")
            else:
                output.append(line)

        path = _guest_meminfo_source(name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(output)
        os.chmod(path, 0o644)
        return True
    except Exception as e:
        print(f"[vps] meminfo projection failed for {name}: {e}")
        return False


def _apply_guest_meminfo(name: str) -> bool:
    meta = _load_meta(name) or {}
    ram_mb = int(meta.get("ram_mb", 0) or 0)
    if ram_mb <= 0:
        return False
    proc_meminfo = os.path.join(_path(name), "proc", "meminfo")
    if not os.path.exists(proc_meminfo):
        return False                      # /proc is not mounted (VPS stopped)
    if not _write_guest_meminfo(name, ram_mb):
        return False
    return _mount_bind(_guest_meminfo_source(name), proc_meminfo)


def apply_guest_limits(name: str) -> dict:
    """Reapply recorded plan limits to a guest (idempotent).

    The limits file is written even for stopped VPSes so the guest's df/nproc
    shims are ready as soon as it boots; /proc projections need a running VPS.
    """
    meta = _load_meta(name) or {}

    def _int(key: str) -> int:
        try:
            return int(meta.get(key, 0) or 0)
        except (TypeError, ValueError):
            return 0

    cpu, ram_mb, disk_gb = _int("cpu"), _int("ram_mb"), _int("disk_gb")
    limits_ok = _write_guest_limits(name, cpu, ram_mb, disk_gb)
    proc_ok = _is_mounted(os.path.join(_path(name), "proc"))
    meminfo_ok = _apply_guest_meminfo(name) if proc_ok else False
    cpuinfo_ok = _apply_guest_cpuinfo(name) if proc_ok else False
    return {"proc": proc_ok, "meminfo": meminfo_ok,
            "cpuinfo": cpuinfo_ok, "limits": limits_ok}


def apply_guest_limits_to_all() -> int:
    """Reapply plan projections to every VPS in the database. Returns count."""
    try:
        db = sqlite3.connect(DB)
        names = [r[0] for r in db.execute("SELECT container_id FROM vps")]
        db.close()
    except Exception:
        return 0
    applied = 0
    for name in names:
        try:
            meta = _load_meta(name) or {}
            ram_mb = int(meta.get("ram_mb", 0) or 0)
            cpu = int(meta.get("cpu", 0) or 0)
            disk_gb = int(meta.get("disk_gb", 0) or 0)
            result = apply_guest_limits(name)
            ok = result.get("meminfo") or result.get("cpuinfo")
            print(f"[vps] {name}: RAM {ram_mb} MB / CPU {cpu} cores / "
                  f"disk {disk_gb} GB -> guest limits "
                  f"{'projected' if ok else 'not applied (VPS stopped?)'}")
            if ok:
                applied += 1
        except Exception as e:
            print(f"[vps] {name}: guest limit projection error: {e}")
    return applied


def _prepare_runtime(name: str) -> dict:
    """Mount /proc and a PTY-capable /dev/pts inside the jail (best effort)."""
    root = _path(name)
    for sub in ("proc", "dev", "dev/pts", "dev/shm", "sys", "sys/fs/cgroup",
                "run", "run/sshd", "tmp"):
        try:
            os.makedirs(os.path.join(root, sub), exist_ok=True)
        except Exception:
            pass
    _mkdir_devices(root, bind_fallback=True)

    # NEVER bind-mount the host's /dev/pts or /dev/shm into a VPS.  Host PTYs
    # are a well-known chroot escape / session-hijacking path.  Each VPS gets
    # its own devpts instance and its own tmpfs.
    pts_ok = _mount_fs(
        "devpts", "devpts", os.path.join(root, "dev", "pts"),
        "newinstance,ptmxmode=0666,mode=0620",
    )
    if pts_ok:
        ptmx = os.path.join(root, "dev", "ptmx")
        try:
            if os.path.lexists(ptmx):
                os.remove(ptmx)
            os.symlink("pts/ptmx", ptmx)
        except Exception:
            pass

    shm_ok = _mount_fs("tmpfs", "tmpfs", os.path.join(root, "dev", "shm"),
                       "nosuid,nodev,noexec,mode=1777,size=64m")
    proc_ok = _mount_fs("proc", "proc", os.path.join(root, "proc"))
    # /sys and cgroup mounts are best-effort; they improve Docker/systemd
    # tooling inside privileged environments but are not required for SSH.
    sys_ok = _mount_fs("sysfs", "sysfs", os.path.join(root, "sys"))
    cgroup_ok = False
    if os.path.exists("/sys/fs/cgroup/cgroup.controllers"):
        cgroup_ok = _mount_fs("cgroup2", "cgroup2",
                              os.path.join(root, "sys", "fs", "cgroup"))
    elif os.path.isdir("/sys/fs/cgroup"):
        cgroup_ok = _mount_bind("/sys/fs/cgroup",
                                os.path.join(root, "sys", "fs", "cgroup"))

    limits_ok = meminfo_ok = cpuinfo_ok = False
    try:
        meta = _load_meta(name) or {}
        limits_ok = _write_guest_limits(
            name,
            int(meta.get("cpu", 0) or 0),
            int(meta.get("ram_mb", 0) or 0),
            int(meta.get("disk_gb", 0) or 0),
        )
    except Exception as e:
        print(f"[vps] guest limits file failed for {name}: {e}")

    if proc_ok:
        try:
            meminfo_ok = _apply_guest_meminfo(name)
        except Exception as e:
            print(f"[vps] guest RAM projection failed for {name}: {e}")
        try:
            cpuinfo_ok = _apply_guest_cpuinfo(name)
        except Exception as e:
            print(f"[vps] guest CPU projection failed for {name}: {e}")

    return {"proc": proc_ok, "devpts": pts_ok, "shm": shm_ok,
            "meminfo": meminfo_ok, "cpuinfo": cpuinfo_ok,
            "limits": limits_ok}


def _teardown_runtime(name: str):
    root = _path(name)
    _umount(os.path.join(root, "proc", "meminfo"))
    _umount(os.path.join(root, "proc", "cpuinfo"))
    for sub in ("sys/fs/cgroup", "sys", "proc", "dev/shm", "dev/pts"):
        _umount(os.path.join(root, sub))
    # Device nodes that were bind-mounted as an mknod fallback.
    for dev in ("null", "zero", "full", "random", "urandom", "tty",
                "net/tun", "fuse", "kvm"):
        _umount(os.path.join(root, "dev", dev))


# ── chroot exec ─────────────────────────────────────────────────────────────

def _chroot_run(name: str, cmd: str, timeout: int = 300,
                env: dict = None, stdin_data: str = None) -> _ExecResult:
    root = _path(name)
    if not os.path.isdir(root):
        return _ExecResult(127, "", f"VPS root not found: {name}")
    run_env = dict(CHROOT_ENV)
    if env:
        run_env.update({k: str(v) for k, v in env.items()})
    try:
        p = subprocess.run(
            ["chroot", root, "/bin/bash", "-c", cmd],
            capture_output=True, text=True, timeout=timeout,
            env=run_env, input=stdin_data,
            errors="replace",
        )
        return _ExecResult(p.returncode, p.stdout or "", p.stderr or "")
    except subprocess.TimeoutExpired:
        return _ExecResult(124, "", f"command timed out after {timeout}s")
    except Exception as e:
        return _ExecResult(127, "", str(e))


class _ChrootVPS:
    """Minimal object exposing .name and .execute() for brand.py & legacy code."""

    def __init__(self, name: str):
        self.name = name

    @property
    def config(self) -> dict:
        m = _load_meta(self.name) or {}
        return {
            "limits.cpu": str(m.get("cpu", get_free_vps_cpu())),
            "limits.memory": f"{m.get('ram_mb', get_free_vps_ram())}MB",
        }

    @property
    def devices(self) -> dict:
        m = _load_meta(self.name) or {}
        return {"root": {"path": "/", "size": f"{m.get('disk_gb', get_free_vps_disk())}GB"}}

    @property
    def status(self) -> str:
        return get_vps_status(self.name).get("status", "stopped")

    def sync(self):
        return None

    def state(self) -> dict:
        return {}

    def execute(self, cmd_list, environment=None) -> _ExecResult:
        if isinstance(cmd_list, str):
            cmd = cmd_list
        elif len(cmd_list) >= 3 and cmd_list[1] == "-c":
            cmd = cmd_list[2]
        else:
            cmd = " ".join(shlex.quote(str(c)) for c in cmd_list)
        return _chroot_run(self.name, cmd, env=environment)


# ── config helpers ──────────────────────────────────────────────────────────

def _get_config(key: str, default: str) -> str:
    try:
        db = sqlite3.connect(DB)
        row = db.execute("SELECT value FROM panel_config WHERE key=?", (key,)).fetchone()
        db.close()
        return row[0] if row else default
    except Exception:
        return default


def get_local_plan() -> dict:
    """Provisioning plan configured for this node in the admin panel."""
    return node_policy.read_local(DB)


def get_free_vps_cpu()  -> int:  return int(get_local_plan()["cpu_cores"])
def get_free_vps_ram()  -> int:  return int(get_local_plan()["ram_mb"])
def get_free_vps_disk() -> int:  return int(get_local_plan()["disk_gb"])
def get_extra_ports_per_vps() -> int: return int(get_local_plan()["extra_ports"])
def is_provisioning_enabled() -> bool: return bool(get_local_plan()["enabled"])


# ── KVM ─────────────────────────────────────────────────────────────────────

def _probe_kvm() -> bool:
    # A chroot shares the host kernel; nested /dev/kvm is not exposed on this
    # class of host.  Keep the API so the panel keeps working unchanged.
    return False


def kvm_available() -> bool:
    return False


def set_kvm_enabled(container_id: str, enable: bool) -> bool:
    return False


# ── capacity ────────────────────────────────────────────────────────────────

def get_host_capacity() -> dict:
    cpu_cores = os.cpu_count() or 1
    ram_mb = 0
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    ram_mb = int(line.split()[1]) // 1024
                    break
    except Exception:
        pass

    real_disk_gb = None
    real_free_gb = None
    try:
        usage = shutil.disk_usage(VPS_ROOT if os.path.isdir(VPS_ROOT) else "/")
        real_disk_gb = usage.total // (1024 ** 3)
        real_free_gb = usage.free // (1024 ** 3)
    except Exception:
        pass

    policy = get_local_plan()
    return {
        "cpu_cores":         cpu_cores,
        "ram_mb":            ram_mb,
        "disk_budget_gb":    policy["disk_budget_gb"],
        "disk_allocated_gb": get_allocated_disk_gb(),
        "real_disk_gb":      real_disk_gb,
        "real_free_gb":      real_free_gb,
        "backend":           BACKEND,
        "docker_enabled":    bool(policy["docker_enabled"]),
        "plan_name":         policy["plan_name"],
        "max_vps":           policy["max_vps"],
        "extra_ports":       policy["extra_ports"],
    }


def get_allocated_disk_gb() -> int:
    total = 0
    for m in _iter_metas():
        try:
            total += int(m.get("disk_gb", 0))
        except Exception:
            pass
    return total


def can_allocate_disk(additional_gb: int):
    policy = get_local_plan()
    budget = int(policy["disk_budget_gb"])
    reserve = int(policy["min_free_disk_gb"])
    allocated = get_allocated_disk_gb()
    budget_ok = (allocated + additional_gb) <= budget

    real_free_gb = None
    try:
        usage = shutil.disk_usage(VPS_ROOT if os.path.isdir(VPS_ROOT) else "/")
        real_free_gb = usage.free // (1024 ** 3)
    except Exception:
        pass

    safety_ok = real_free_gb is None or real_free_gb >= reserve
    if not safety_ok:
        return False, allocated, budget, (
            f"Only {real_free_gb}GB free on the host disk "
            f"(keeping {reserve}GB reserve). Free up space first."
        )
    if not budget_ok:
        return False, allocated, budget, None
    return True, allocated, budget, None


def count_all_vps() -> int:
    try:
        return sum(
            1 for d in os.listdir(VPS_ROOT)
            if d.startswith("vps-") and os.path.isdir(os.path.join(VPS_ROOT, d))
        )
    except Exception:
        return 0


def get_max_vps_per_node():
    try:
        return int(get_local_plan()["max_vps"])
    except Exception:
        return MAX_VPS_PER_NODE


def can_create_vps():
    if not is_provisioning_enabled():
        return False, count_all_vps()
    current = count_all_vps()
    return current < get_max_vps_per_node(), current


# ── base rootfs ─────────────────────────────────────────────────────────────

def base_rootfs_ready() -> bool:
    ready = (
        os.path.isdir(BASE_ROOT)
        and os.path.isfile(os.path.join(BASE_ROOT, "bin", "bash"))
        and os.path.isfile(os.path.join(BASE_ROOT, "usr", "sbin", "sshd"))
    )
    if not ready:
        return False
    # Ensure the sshd shared library is present (not just the binary).
    for cand in (
        "usr/lib/x86_64-linux-gnu/libcrypto.so.3",
        "usr/lib/aarch64-linux-gnu/libcrypto.so.3",
        "usr/lib/x86_64-linux-gnu/libcrypto.so.1.1",
        "usr/lib/aarch64-linux-gnu/libcrypto.so.1.1",
    ):
        if os.path.isfile(os.path.join(BASE_ROOT, cand)):
            return True
    return False


def _download(url: str, dst: str, timeout: int = 60) -> bool:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "deup-panel/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r, open(dst, "wb") as f:
            shutil.copyfileobj(r, f, length=1024 * 256)
        return os.path.getsize(dst) > 1024 * 1024
    except Exception as e:
        print(f"[base] download failed ({url}): {e}")
        return False


def _ubuntu_base_url() -> str | None:
    try:
        html = urllib.request.urlopen(UBUNTU_BASE_INDEX, timeout=20).read().decode("utf-8", "replace")
        names = sorted(set(re.findall(r"ubuntu-base-24\.04\.\d+-base-amd64\.tar\.gz", html)))
        if names:
            return UBUNTU_BASE_INDEX + names[-1]
    except Exception as e:
        print(f"[base] index lookup failed: {e}")
    return UBUNTU_BASE_INDEX + "ubuntu-base-24.04.1-base-amd64.tar.gz"


def _write_chroot_resolv(root: str):
    """Write a working /etc/resolv.conf into a chroot.

    The host's /etc/resolv.conf is frequently a systemd-resolved stub
    (nameserver 127.0.0.53). Inside a chroot that address is the chroot's own
    loopback with nothing listening, so all DNS fails. Prefer the real upstream
    servers from /run/systemd/resolve/resolv.conf, falling back to public DNS.
    """
    ips = []
    for src in ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"):
        try:
            if not os.path.isfile(src):
                continue
            with open(src, encoding="utf-8", errors="replace") as f:
                for ln in f:
                    s = ln.strip()
                    if s.startswith("nameserver "):
                        ip = s.split(None, 1)[1].strip()
                        if ip not in ("127.0.0.53", "127.0.0.1", "::1") and ip not in ips:
                            ips.append(ip)
        except Exception:
            pass
    for fb in ("1.1.1.1", "8.8.8.8"):
        if fb not in ips:
            ips.append(fb)
    target = os.path.join(root, "etc", "resolv.conf")
    try:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if os.path.lexists(target) and os.path.islink(target):
            os.unlink(target)
    except Exception:
        pass
    with open(target, "w", encoding="utf-8") as f:
        for ip in ips[:3]:
            f.write("nameserver " + ip + "\n")
        f.write("options timeout:2 attempts:3\n")
    return target


def _install_openssh_in_chroot(root: str) -> bool:
    """Install a working sshd inside the chroot.

    Tries three methods in order:
      1. Copy sshd + libs from the host (fastest, works if host has openssh-server)
      2. apt-get install inside the chroot (fallback if host lacks sshd)
    """
    # If sshd is present, verify it actually runs (glibc mismatch can make a
    # copied binary fail with "symbol lookup error" even though the file exists).
    sshd_path = os.path.join(root, "usr", "sbin", "sshd")
    if os.path.isfile(sshd_path):
        try:
            test = subprocess.run(
                ["chroot", root, "/usr/sbin/sshd", "-t"],
                capture_output=True, text=True, timeout=30, env=CHROOT_ENV,
            )
            if test.returncode == 0:
                return True
            print("[base] host sshd present but unusable ({}); falling back to apt-get install".format((test.stderr or "").strip()[:200]))
        except Exception as e:
            print("[base] sshd test failed: {}".format(e))
        # Remove the broken binary so method 2 can install a compatible one.
        try:
            os.remove(sshd_path)
        except Exception:
            pass

    # network config inside the chroot (real DNS, never the 127.0.0.53 stub)
    _write_chroot_resolv(root)

    os.makedirs(os.path.join(root, "usr", "sbin"), exist_ok=True)
    with open(os.path.join(root, "usr", "sbin", "policy-rc.d"), "w") as f:
        f.write("#!/bin/sh\nexit 101\n")
    os.chmod(os.path.join(root, "usr", "sbin", "policy-rc.d"), 0o755)
    _mkdir_devices(root)

    # ── Method 1: copy sshd + libs from the host ─────────────────────────
    sshd = "/usr/sbin/sshd"
    if os.path.isfile(sshd):
        copied: set = set()

        def copy_binary(src: str) -> bool:
            if not os.path.isfile(src) or src in copied:
                return True
            copied.add(src)
            dst = os.path.join(root, src.lstrip("/"))
            try:
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)
                os.chmod(dst, 0o755)
            except Exception as e:
                print(f"[base] could not copy {src}: {e}")
                return False
            # Skip glibc / core system libraries: these must come from the
            # chroot's own base rootfs, never from the host (host glibc is a
            # different version and breaks every binary in the jail).
            _SKIP_LIBS = {
                "libc.so", "libm.so", "libdl.so", "libpthread.so", "librt.so",
                "libresolv.so", "libnss_", "ld-linux", "libcrypt.so",
            }
            try:
                out = subprocess.run(
                    ["ldd", src], capture_output=True, text=True, timeout=15
                ).stdout
            except Exception:
                return True
            for line in out.splitlines():
                line = line.strip()
                if "=>" not in line:
                    continue
                parts = line.split("=>")
                lib_path = parts[1].strip().split(" ")[0]
                if not lib_path or lib_path == "not found" or not os.path.isfile(lib_path):
                    continue
                lib_name = os.path.basename(lib_path).split(".so")[0] + ".so"
                if any(lib_name.startswith(s) for s in _SKIP_LIBS):
                    continue
                copy_binary(lib_path)
            return True

        if copy_binary(sshd):
            copy_binary("/usr/lib/openssh/sftp-server")
            # OpenSSH's privilege separation requires an 'sshd' user/group in
            # /etc/passwd and /etc/group. The minimal Ubuntu base image does not
            # ship one, so create it here (matches what openssh-server's
            # postinst does).
            try:
                passwd = os.path.join(root, "etc", "passwd")
                group = os.path.join(root, "etc", "group")
                shadow = os.path.join(root, "etc", "shadow")
                if os.path.isfile(passwd) and "sshd:" not in open(passwd).read():
                    with open(passwd, "a") as f:
                        f.write("sshd:x:107:65534::/run/sshd:/bin/false\n")
                if os.path.isfile(group) and "sshd:" not in open(group).read():
                    with open(group, "a") as f:
                        f.write("sshd:x:107:\n")
                if os.path.isfile(shadow) and "sshd:" not in open(shadow).read():
                    with open(shadow, "a") as f:
                        f.write("sshd:*:19000:0:99999:7:::\n")
                os.makedirs(os.path.join(root, "run", "sshd"), exist_ok=True)
            except Exception as e:
                print(f"[base] could not create sshd user: {e}")
            # minimal sshd_config
            cfgdir = os.path.join(root, "etc", "ssh")
            os.makedirs(cfgdir, exist_ok=True)
            with open(os.path.join(cfgdir, "sshd_config"), "w", encoding="utf-8") as f:
                f.write(_sshd_config(22))
            os.makedirs(os.path.join(root, "run", "sshd"), exist_ok=True)
            try:
                os.chmod(os.path.join(root, "run"), 0o755)
                os.chmod(os.path.join(root, "run", "sshd"), 0o755)
            except Exception:
                pass
            if os.path.isfile(os.path.join(root, "usr", "sbin", "sshd")):
                return True
            print("[base] host sshd copied but sshd binary missing in chroot")

    # ── Method 2: apt-get install inside the chroot ──────────────────────
    print("[base] installing openssh-server inside chroot via apt-get")
    try:
        # mount proc so apt works
        proc_mounted = _mount_fs("proc", "proc", os.path.join(root, "proc"))
        try:
            steps = [
                "export DEBIAN_FRONTEND=noninteractive",
                "apt-get update -qq",
                "apt-get install -y -qq --no-install-recommends "
                "openssh-server ca-certificates curl iproute2 procps less nano",
            ]
            for step in steps:
                res = subprocess.run(
                    ["chroot", root, "/bin/bash", "-c", step],
                    capture_output=True, text=True, timeout=900, env=CHROOT_ENV,
                )
                if res.returncode != 0:
                    print(f"[base] {step} failed (rc={res.returncode}): "
                          f"{(res.stderr or res.stdout)[-500:]}")
                    return False
        finally:
            if proc_mounted:
                _umount(os.path.join(root, "proc"))
    except Exception as e:
        print(f"[base] apt-get inside chroot failed: {e}")
        return False

    return os.path.isfile(os.path.join(root, "usr", "sbin", "sshd"))


def _extract_tarfile_python(tarball: str, root: str) -> bool:
    """Extract tarball using Python's tarfile module (userspace).

    Python's tarfile opens destination files with 'wb' (O_CREAT|O_TRUNC,
    not O_EXCL), so it avoids GNU tar's EEXIST quirk on this container's
    filesystem where re-creating usr/bin/stat fails with 'File exists'.
    """
    import tarfile
    try:
        with tarfile.open(tarball, "r:gz") as tf:
            # Directories first so file parents exist, then everything else.
            members = sorted(tf.getmembers(), key=lambda m: (not m.isdir(), m.name))
            for m in members:
                try:
                    tf.extract(m, root, set_attrs=True)
                except Exception as e:
                    print(f"[base] tarfile: failed to extract {m.name}: {e}")
                    return False
    except Exception as e:
        print(f"[base] python tarfile open failed: {e}")
        return False
    return True


def _build_from_tarball(root: str) -> bool:
    url = _ubuntu_base_url()
    if not url:
        return False
    tarball = os.path.join("/tmp", f"ubuntu-base-{secrets.token_hex(4)}.tar.gz")
    try:
        print(f"[base] downloading {url}")
        if not _download(url, tarball, timeout=180):
            return False
        # force-clean target so a previous failed extract can't conflict
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(root, exist_ok=True)

        # Try Python tarfile first (avoids GNU tar EEXIST quirk on this host)
        if _extract_tarfile_python(tarball, root):
            print("[base] tarfile extraction succeeded")
        else:
            # Fallback: GNU tar with relaxed ownership/permissions
            print("[base] tarfile failed, trying GNU tar fallback")
            res = _run(
                ["tar", "-xzf", tarball, "-C", root,
                 "--no-same-owner", "--no-same-permissions", "--delay-directory-restore"],
                timeout=600,
            )
            if res.returncode != 0:
                print(f"[base] tar failed: {res.stderr[-400:]}")
                return False
    finally:
        try:
            os.remove(tarball)
        except Exception:
            pass
    return _install_openssh_in_chroot(root)


def _build_from_debootstrap(root: str) -> bool:
    if not shutil.which("debootstrap"):
        return False
    cmd = [
        "debootstrap", "--variant=minbase", "--no-check-gpg",
        "--include=openssh-server,ca-certificates,curl,iproute2,procps,less,nano",
        "noble", root, UBUNTU_MIRROR,
    ]
    try:
        print("[base] running debootstrap (this takes a few minutes)")
        res = _run(cmd, timeout=1800)
        if res.returncode != 0:
            print(f"[base] debootstrap failed: {res.stderr[-600:]}")
            return False
    except Exception as e:
        print(f"[base] debootstrap error: {e}")
        return False
    return _install_openssh_in_chroot(root)


def _run_in_root(root: str, cmd: str, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["chroot", root, "/bin/bash", "-c", cmd],
        capture_output=True, text=True, timeout=timeout, env=CHROOT_ENV,
    )


def _install_docker_in_root(root: str) -> bool:
    """Best-effort Docker install so every VPS is Docker-ready."""
    if os.path.isfile(os.path.join(root, "usr", "bin", "docker")):
        return True
    _write_chroot_resolv(root)
    steps = [
        "apt-get update >/dev/null 2>&1 || true",
        "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends docker.io ca-certificates curl iptables >/dev/null 2>&1 || true",
        "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends docker-cli >/dev/null 2>&1 || true",
    ]
    for step in steps:
        try:
            _run_in_root(root, step, timeout=900)
        except Exception:
            pass
    return os.path.isfile(os.path.join(root, "usr", "bin", "docker"))


_DOCKER_BINARIES = (
    "usr/bin/docker", "usr/bin/dockerd", "usr/bin/containerd",
    "usr/bin/containerd-shim", "usr/bin/containerd-shim-runc-v2",
    "usr/bin/runc", "usr/bin/docker-init", "usr/bin/docker-proxy",
    "usr/sbin/dockerd", "usr/local/bin/docker", "usr/local/bin/dockerd",
)

_DOCKER_DIRS = (
    "etc/docker", "var/lib/docker", "var/lib/containerd",
    "usr/libexec/docker", "run/docker", "run/containerd",
)


def _strip_docker_from_root(root: str) -> int:
    """Remove Docker/containerd from a VPS copy when the plan disables it."""
    removed = 0
    for rel in _DOCKER_BINARIES:
        path = os.path.join(root, rel)
        try:
            if os.path.lexists(path) and not os.path.isdir(path):
                os.remove(path)
                removed += 1
        except OSError:
            pass
    for rel in _DOCKER_DIRS:
        path = os.path.join(root, rel)
        try:
            if os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)
                removed += 1
        except OSError:
            pass
    return removed


def _apply_docker_policy(root: str, enabled: bool) -> bool:
    """Make the new VPS match the node plan's Docker setting."""
    if enabled:
        return _install_docker_in_root(root)
    _strip_docker_from_root(root)
    return False


def _strip_qemu_from_root(root: str) -> int:
    """Remove QEMU/VM binaries from a rootfs image (policy enforcement)."""
    removed = 0
    for rel in _QEMU_BIN_DIRS:
        d = os.path.join(root, rel.lstrip("/"))
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            if not any(sig in name for sig in _QEMU_SIGS):
                continue
            p = os.path.join(d, name)
            try:
                if os.path.islink(p) or os.path.isfile(p):
                    os.remove(p)
                    removed += 1
            except OSError:
                pass
    return removed


def _finalize_base(root: str):
    _mkdir_devices(root)
    for sub in ("run/sshd", "root", "home", "var/log", "var/empty",
                "proc", "sys", "dev/pts", "dev/shm", "sys/fs/cgroup"):
        os.makedirs(os.path.join(root, sub), exist_ok=True)
    try:
        os.chmod(os.path.join(root, "tmp"), 0o1777)
    except Exception:
        pass

    # stop services from trying to start at build/creation time
    prc = os.path.join(root, "usr", "sbin", "policy-rc.d")
    os.makedirs(os.path.dirname(prc), exist_ok=True)
    with open(prc, "w") as f:
        f.write("#!/bin/sh\nexit 101\n")
    os.chmod(prc, 0o755)

    # DNS (real resolvers, not the host's systemd-resolved stub)
    _write_chroot_resolv(root)

    with open(os.path.join(root, "etc", "hostname"), "w") as f:
        f.write("vps-node\n")

    # make sure /etc/mtab is a symlink (some tools insist)
    try:
        mtab = os.path.join(root, "etc", "mtab")
        if os.path.lexists(mtab) and not os.path.islink(mtab):
            os.remove(mtab)
        if not os.path.lexists(mtab):
            os.symlink("/proc/mounts", mtab)
    except Exception:
        pass

    # neutral host keys: regenerated per VPS
    for fn in os.listdir(os.path.join(root, "etc", "ssh")):
        if fn.startswith("ssh_host_") and fn.endswith("_key"):
            try:
                os.remove(os.path.join(root, "etc", "ssh", fn))
            except Exception:
                pass

    # Guest-facing shims: a chroot sees the host's disk/CPU, so df and nproc
    # report the plan limits written to /etc/vps-limits instead.
    try:
        from brand import install_resource_shims
        install_resource_shims(root)
    except Exception as e:
        print(f"[base] resource shims failed: {e}")

    # Every VPS should be Docker-ready; QEMU/VM emulation is forbidden.
    try:
        docker_ok = _install_docker_in_root(root)
        print(f"[base] docker in rootfs: {'yes' if docker_ok else 'no (will still work for SSH VPS)'}")
    except Exception as e:
        print(f"[base] docker install skipped: {e}")
    try:
        removed = _strip_qemu_from_root(root)
        if removed:
            print(f"[base] removed {removed} qemu/virt binaries from base rootfs")
    except Exception as e:
        print(f"[base] qemu strip skipped: {e}")

    # Vendor anti-crypto-mine tool into every VPS (source: IamGunpoint/anti-mine).
    for src_name in ("anti-mine-sentinel.sh", "anti-mine-fedora.sh"):
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)), src_name)
        dst = os.path.join(root, "usr", "local", "sbin", src_name)
        try:
            if os.path.isfile(src):
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)
                os.chmod(dst, 0o755)
        except Exception as e:
            print(f"[base] anti-mine copy skipped ({src_name}): {e}")


def _sshd_config(port: int, root: str = None) -> str:
    host_keys = [
        "/etc/ssh/ssh_host_rsa_key",
        "/etc/ssh/ssh_host_ecdsa_key",
        "/etc/ssh/ssh_host_ed25519_key",
    ]
    if root:
        existing = []
        for key in host_keys:
            path = os.path.join(root, key.lstrip("/"))
            try:
                # Zero-byte/corrupt key files make sshd fail to load them.
                if os.path.isfile(path) and os.path.getsize(path) > 0:
                    existing.append(key)
            except OSError:
                continue
        # If nothing exists yet (fresh base build), keep all entries so the
        # keys can be generated afterwards.  Otherwise only list real keys,
        # which prevents "Unable to load host key" on hosts that cannot create
        # an ECDSA key and avoids pointing sshd at a corrupt file.
        if existing:
            host_keys = existing
    host_key_lines = "\n".join(f"HostKey {key}" for key in host_keys)

    # sftp-server location varies across distros/rootfs builds.  Only enable
    # the subsystem when the binary exists; a missing subsystem should not
    # prevent SSH login.
    sftp_candidates = (
        "/usr/lib/openssh/sftp-server",
        "/usr/lib/ssh/sftp-server",
        "/usr/libexec/sftp-server",
        "/usr/libexec/openssh/sftp-server",
    )
    subsystem = ""
    if root:
        for cand in sftp_candidates:
            if os.path.isfile(os.path.join(root, cand.lstrip("/"))):
                subsystem = f"Subsystem sftp {cand}"
                break
    else:
        subsystem = "Subsystem sftp /usr/lib/openssh/sftp-server"

    return f"""# Managed by DeupGaming panel -- do not edit
Port {port}
ListenAddress 0.0.0.0
Protocol 2
{host_key_lines}
PermitRootLogin yes
PubkeyAuthentication yes
PasswordAuthentication yes
PermitEmptyPasswords no
KbdInteractiveAuthentication no
UsePAM no
PidFile /run/sshd.pid
X11Forwarding yes
PrintMotd no
PrintLastLog yes
TCPKeepAlive yes
ClientAliveInterval 120
ClientAliveCountMax 3
AcceptEnv LANG LC_* TERM
{subsystem}
"""


def ensure_base_rootfs(verbose: bool = True) -> bool:
    """Build the shared base rootfs if it is missing.  Returns True on success."""
    _ensure_dirs()
    if base_rootfs_ready():
        if verbose:
            print(f"[base] ready: {BASE_ROOT}")
        return True

    tmp = BASE_ROOT + ".tmp." + secrets.token_hex(4)
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp, exist_ok=True)

    ok = False
    try:
        ok = _build_from_tarball(tmp)
        if not ok:
            shutil.rmtree(tmp, ignore_errors=True)
            os.makedirs(tmp, exist_ok=True)
            ok = _build_from_debootstrap(tmp)
        if not ok:
            raise RuntimeError(
                "could not build the base rootfs (network problem or missing tools); "
                "run 'apt-get install -y debootstrap' and try again"
            )
        _finalize_base(tmp)
        if base_rootfs_ready_path(tmp):
            # Move any existing BASE_ROOT out of the way (rename works on
            # non-empty dirs even with /proc /dev mount points underneath,
            # which rm -rf / os.replace cannot handle).
            if os.path.isdir(BASE_ROOT):
                old = BASE_ROOT + ".old." + secrets.token_hex(4)
                try:
                    os.rename(BASE_ROOT, old)
                    # best-effort cleanup of the old dir in background
                    for sub in ("proc", "dev/pts", "dev", "sys", "dev/shm"):
                        _umount(os.path.join(old, sub))
                    shutil.rmtree(old, ignore_errors=True)
                except Exception:
                    pass
            os.replace(tmp, BASE_ROOT)
            if verbose:
                print(f"[base] built at {BASE_ROOT}")
            return True
        raise RuntimeError("base rootfs incomplete after build")
    except Exception as e:
        print(f"[base] ERROR: {e}")
        shutil.rmtree(tmp, ignore_errors=True)
        return False


def base_rootfs_ready_path(root: str) -> bool:
    if not (
        os.path.isfile(os.path.join(root, "bin", "bash"))
        and os.path.isfile(os.path.join(root, "usr", "sbin", "sshd"))
    ):
        return False
    for cand in (
        "usr/lib/x86_64-linux-gnu/libcrypto.so.3",
        "usr/lib/aarch64-linux-gnu/libcrypto.so.3",
        "usr/lib/x86_64-linux-gnu/libcrypto.so.1.1",
        "usr/lib/aarch64-linux-gnu/libcrypto.so.1.1",
    ):
        if os.path.isfile(os.path.join(root, cand)):
            return True
    return False


# ── per-VPS SSH credential helpers (used by the SSHX gateway) ───────────────

_VPS_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def _require_vps(name: str) -> str:
    """Validate a VPS name and return its canonical root path."""
    if not isinstance(name, str) or not _VPS_NAME_RE.match(name):
        raise ValueError("Invalid VPS identifier")
    root = os.path.realpath(_path(name))
    base = os.path.realpath(VPS_ROOT) + os.sep
    if not root.startswith(base) or root == os.path.realpath(VPS_ROOT):
        raise ValueError("Invalid VPS path")
    if not os.path.isdir(root) or not os.path.isfile(_meta_path(name)):
        raise RuntimeError("VPS not found")
    return root


def get_host_public_key(name: str, keytype: str = "ed25519") -> str | None:
    """Read the customer's own VPS host public key for SSH pinning."""
    if keytype not in ("ed25519", "rsa", "ecdsa"):
        return None
    try:
        root = _require_vps(name)
        with open(os.path.join(root, "etc", "ssh",
                               f"ssh_host_{keytype}_key.pub"), "r",
                  encoding="utf-8") as f:
            return f.read().strip()
    except Exception:
        return None


def add_authorized_key(name: str, entry: str, marker: str) -> None:
    """Add a restricted key to the customer's VPS.  Caller must own the VPS."""
    root = _require_vps(name)
    if not marker or "\n" in marker or "\r" in marker:
        raise ValueError("Invalid marker")
    if "\n" in entry or "\r" in entry:
        raise ValueError("Invalid key entry")
    sshdir = os.path.join(root, "root", ".ssh")
    path = os.path.join(sshdir, "authorized_keys")
    os.makedirs(sshdir, mode=0o700, exist_ok=True)
    os.chmod(sshdir, 0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, (entry + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def remove_authorized_key_marker(name: str, marker: str) -> None:
    """Remove every authorized_keys line carrying the given session marker."""
    try:
        root = _require_vps(name)
        path = os.path.join(root, "root", ".ssh", "authorized_keys")
        if not os.path.isfile(path):
            return
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        kept = [line for line in lines if marker not in line]
        if len(kept) == len(lines):
            return
        tmp = path + ".sshx.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.writelines(kept)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        pass


# ── per-VPS setup ───────────────────────────────────────────────────────────

def _write_sshd_config(name: str, port: int = 22):
    root = _path(name)
    cfgdir = os.path.join(root, "etc", "ssh")
    os.makedirs(cfgdir, exist_ok=True)
    with open(os.path.join(cfgdir, "sshd_config"), "w", encoding="utf-8") as f:
        f.write(_sshd_config(port, root))
    os.makedirs(os.path.join(root, "run", "sshd"), exist_ok=True)
    os.makedirs(os.path.join(root, "var", "empty"), exist_ok=True)
    try:
        os.chmod(os.path.join(root, "run"), 0o755)
        os.chmod(os.path.join(root, "run", "sshd"), 0o755)
        os.chmod(os.path.join(root, "var", "empty"), 0o755)
    except Exception:
        pass


def _set_password(name: str, password: str) -> bool:
    res = _chroot_run(name, "/usr/sbin/chpasswd", timeout=30,
                      stdin_data=f"root:{password}\n")
    if res.exit_code == 0:
        return True
    # fallback: chpasswd may not be on PATH inside minimal images
    res = _chroot_run(
        name,
        f"echo {shlex.quote('root:' + password)} | /usr/sbin/chpasswd",
        timeout=30,
    )
    if res.exit_code == 0:
        return True
    # last resort: write the shadow entry on the host using openssl
    try:
        out = subprocess.run(["openssl", "passwd", "-6", password],
                             capture_output=True, text=True, timeout=30)
        hashed = (out.stdout or "").strip()
        if not hashed:
            return False
        shadow = os.path.join(_path(name), "etc", "shadow")
        lines = []
        found = False
        with open(shadow, "r", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split(":")
                if parts and parts[0] == "root":
                    parts[1] = hashed
                    if len(parts) > 2:
                        parts[2] = "19000"     # force a password change epoch reset
                    line = ":".join(parts) + "\n"
                    found = True
                lines.append(line)
        if not found:
            lines.insert(0, f"root:{hashed}:19000:0:99999:7:::\n")
        with open(shadow, "w") as f:
            f.writelines(lines)
        os.chmod(shadow, 0o640)
        return True
    except Exception as e:
        print(f"[vps] password fallback failed: {e}")
        return False


_HOST_KEY_TYPES = ("rsa", "ecdsa", "ed25519")


def _valid_host_key(path: str) -> bool:
    try:
        return os.path.isfile(path) and os.path.getsize(path) > 32
    except OSError:
        return False


def _ensure_host_keys(name: str):
    """Create any missing/corrupt SSH host keys without touching valid ones."""
    root = _path(name)
    sshdir = os.path.join(root, "etc", "ssh")
    os.makedirs(sshdir, exist_ok=True)

    # Remove obviously broken key files so sshd does not try to load them.
    for keytype in _HOST_KEY_TYPES:
        path = os.path.join(sshdir, f"ssh_host_{keytype}_key")
        pub = path + ".pub"
        try:
            if os.path.exists(path) and not _valid_host_key(path):
                os.remove(path)
                if os.path.exists(pub):
                    os.remove(pub)
        except Exception:
            pass

    # First try the guest's own ssh-keygen (matches guest OpenSSL/libc).
    _chroot_run(
        name,
        "command -v ssh-keygen >/dev/null 2>&1 && ssh-keygen -A >/dev/null 2>&1 || true",
        timeout=120,
    )

    for keytype in _HOST_KEY_TYPES:
        path = os.path.join(sshdir, f"ssh_host_{keytype}_key")
        if _valid_host_key(path):
            continue
        try:
            if os.path.exists(path):
                os.remove(path)
        except Exception:
            pass
        # Host ssh-keygen fallback (works when guest lacks it or keygen failed).
        try:
            subprocess.run(
                ["ssh-keygen", "-q", "-t", keytype, "-N", "", "-f", path],
                capture_output=True, timeout=60,
            )
        except Exception:
            pass
        if _valid_host_key(path):
            continue
        # Last resort: copy a key from the base rootfs if one exists.
        try:
            base = os.path.join(BASE_ROOT, "etc", "ssh", f"ssh_host_{keytype}_key")
            base_pub = base + ".pub"
            if _valid_host_key(base):
                shutil.copy2(base, path)
                if os.path.isfile(base_pub):
                    shutil.copy2(base_pub, path + ".pub")
        except Exception:
            pass


def _gen_host_keys(name: str):
    _chroot_run(name, "rm -f /etc/ssh/ssh_host_* >/dev/null 2>&1 || true",
                timeout=30)
    _ensure_host_keys(name)


def _ensure_sshd_prereqs(name: str):
    """Create the small runtime pieces sshd needs inside an existing VPS."""
    root = _path(name)
    for rel in ("etc/ssh", "run/sshd", "var/empty"):
        try:
            os.makedirs(os.path.join(root, rel), exist_ok=True)
        except Exception:
            pass
    for rel in ("run", "run/sshd", "var/empty", "etc/ssh"):
        try:
            os.chmod(os.path.join(root, rel), 0o755)
        except Exception:
            pass

    # Old/minimal rootfs copies sometimes lack the privilege-separation user.
    etc = os.path.join(root, "etc")
    entries = {
        "passwd": "sshd:x:107:65534::/run/sshd:/usr/sbin/nologin\n",
        "group": "sshd:x:107:\n",
        "shadow": "sshd:*:19000:0:99999:7:::\n",
    }
    for filename, line in entries.items():
        path = os.path.join(etc, filename)
        try:
            if not os.path.exists(path):
                with open(path, "w", encoding="utf-8"):
                    pass
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
            if not any(l.startswith("sshd:") for l in lines):
                with open(path, "a", encoding="utf-8") as f:
                    f.write(line)
            os.chmod(path, 0o640 if filename == "shadow" else 0o644)
        except Exception:
            pass


def _port_has_listener(port: int | str) -> bool:
    """True when something is listening on the host's TCP port.

    Returns False only when the port state could be inspected and no listener
    was found.  If /proc/net/tcp* cannot be read (restricted container), return
    True so callers fall back to process-liveness instead of a false negative.
    """
    try:
        port = int(port)
    except (TypeError, ValueError):
        return False
    if not 0 < port < 65536:
        return False
    target = f"{port:04X}"
    saw_table = False
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                saw_table = True
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) < 4 or parts[3] != "0A":
                        continue
                    local_port = parts[1].rsplit(":", 1)[-1].upper()
                    if local_port == target:
                        return True
        except Exception:
            continue
    return False if saw_table else True


def _sshd_test(name: str, port: int) -> tuple[bool, str]:
    """Run sshd -t inside the VPS root and return a short, useful error."""
    root = _path(name)
    try:
        res = subprocess.run(
            ["chroot", root, "/usr/sbin/sshd", "-t",
             "-o", f"Port={int(port)}", "-o", "PidFile=/run/sshd.pid"],
            capture_output=True, text=True, timeout=30, env=CHROOT_ENV,
        )
    except FileNotFoundError:
        return False, "the host is missing the 'chroot' command"
    except Exception as e:
        return False, str(e)
    if res.returncode == 0:
        return True, ""
    lines = [
        line.strip() for line in (res.stderr or res.stdout or "").splitlines()
        if line.strip() and not line.strip().startswith("debug")
    ]
    return False, lines[-1] if lines else f"sshd configuration check exited {res.returncode}"


def _friendly_ssh_error(detail: str, logpath: str) -> str:
    """Plain-language Start error; technical output stays in the VPS log."""
    text = (detail or "").lower()
    if "unable to load host key" in text:
        return ("The VPS SSH keys were damaged and could not be loaded. "
                "The panel tried to repair them; please press Start again. "
                f"Details: {logpath}")
    if "missing privilege separation directory" in text or "bad owner" in text:
        return ("The VPS runtime was incomplete. The panel repaired it; "
                "please press Start again. "
                f"Details: {logpath}")
    if "address already in use" in text:
        return ("This VPS's SSH port is already in use on the host, so SSH "
                "cannot start. Ask the panel operator to assign a new port. "
                f"Details: {logpath}")
    if "bad configuration option" in text or "bad line" in text:
        return ("The VPS SSH configuration was invalid. The panel rewrote it; "
                "please press Start again. "
                f"Details: {logpath}")
    if "permission denied" in text:
        return ("The VPS root filesystem has incorrect permissions. Run "
                "'panel --repair' on the host, then press Start again. "
                f"Details: {logpath}")
    return f"sshd could not start ({detail or 'unknown error'}). Details: {logpath}"


def _setup_guest_identity(name: str):
    hostname = "vps-" + "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(6))
    root = _path(name)
    try:
        with open(os.path.join(root, "etc", "hostname"), "w") as f:
            f.write(hostname + "\n")
        with open(os.path.join(root, "etc", "hosts"), "w") as f:
            f.write("127.0.0.1\tlocalhost\n")
            f.write(f"127.0.1.1\t{hostname}\n")
            f.write("::1\tlocalhost ip6-localhost ip6-loopback\n")
    except Exception:
        pass
    try:
        with open(os.path.join(root, "etc", "machine-id"), "w") as f:
            f.write(secrets.token_hex(16) + "\n")
    except Exception:
        pass


def _sshd_pid(name: str) -> int | None:
    pidfile = os.path.join(_path(name), "run", "sshd.pid")
    try:
        with open(pidfile) as f:
            return int(f.read().strip())
    except Exception:
        return None


def _sshd_running(name: str) -> bool:
    return _sshd_master_pid(name) is not None


def _configured_port(name: str) -> int | None:
    try:
        with open(os.path.join(_path(name), "etc", "ssh", "sshd_config"), "r",
                  errors="replace") as f:
            for line in f:
                line = line.strip()
                if line.startswith("Port "):
                    return int(line.split()[1])
    except Exception:
        pass
    return None


def _log_tail(path: str, lines: int = 8) -> str:
    try:
        with open(path, "r", errors="replace") as f:
            return "".join(f.readlines()[-lines:]).strip()
    except Exception:
        return ""


def _start_sshd(name: str, port: int) -> tuple[bool, str]:
    root = _path(name)
    meta = _load_meta(name) or {}
    port = int(port)
    if meta.get("port") != port:
        meta["port"] = port
        _save_meta(name, meta)

    logpath = os.path.join(LOG_DIR, name + ".log")
    os.makedirs(LOG_DIR, exist_ok=True)

    def logline(text: str):
        try:
            with open(logpath, "a", encoding="utf-8", errors="replace") as f:
                f.write(text.rstrip() + "\n")
        except Exception:
            pass

    logline(f"\n--- start {time.strftime('%Y-%m-%d %H:%M:%S')} port {port} ---")

    # Already healthy on the right port -> nothing to do (keeps live sessions).
    # A process without a real listener is not healthy.
    if (_sshd_running(name) and _configured_port(name) == port
            and _port_has_listener(port)):
        meta["state"] = "running"
        _save_meta(name, meta)
        return True, ""
    if _sshd_running(name) and not _port_has_listener(port):
        logline("existing sshd process has no listener on the assigned port; restarting")

    # Repair every prerequisite that differs between old rootfs copies.
    _ensure_host_keys(name)
    _ensure_sshd_prereqs(name)
    _write_sshd_config(name, port)
    _prepare_runtime(name)

    sshd = os.path.join(root, "usr", "sbin", "sshd")
    if not os.path.isfile(sshd):
        # Repair old/broken rootfs copies from the shared base image when possible.
        base_sshd = os.path.join(BASE_ROOT, "usr", "sbin", "sshd")
        if os.path.isfile(base_sshd):
            try:
                shutil.copy2(base_sshd, sshd)
                os.chmod(sshd, 0o755)
                logline("repaired missing /usr/sbin/sshd from base rootfs")
            except Exception as e:
                logline(f"could not copy sshd from base rootfs: {e}")
    if not os.path.isfile(sshd):
        return False, (
            "sshd is missing from the VPS rootfs (base image incomplete). "
            "Run 'panel --repair' on the host, then press Start again."
        )

    # Stop a stale daemon first.
    _kill_all(name)
    if not _wait_gone(name, 5):
        return False, ("The previous SSH process did not stop. Press Stop, wait "
                       "a few seconds, then press Start again.")
    try:
        os.remove(os.path.join(root, "run", "sshd.pid"))
    except OSError:
        pass

    # Validate the rewritten config before daemonising.  This catches bad/incomplete
    # host keys and missing privilege-separation dirs with a useful message.
    test_ok, test_detail = _sshd_test(name, port)
    if not test_ok:
        logline(f"sshd -t failed: {test_detail}")
        return False, _friendly_ssh_error(test_detail, logpath)

    try:
        with open(logpath, "ab") as log:
            log.write(f"launching sshd with -p {port}\n".encode())
            log.flush()
            res = subprocess.run(
                ["chroot", root, "/usr/sbin/sshd", "-p", str(port),
                 "-o", "PidFile=/run/sshd.pid",
                 "-o", "LogLevel=DEBUG3"],
                stdout=log, stderr=log, timeout=60, env=CHROOT_ENV,
            )
    except FileNotFoundError:
        return False, "the host is missing the 'chroot' command; run 'panel --repair'"
    except Exception as e:
        return False, f"sshd launch failed: {e}"

    if res.returncode != 0:
        tail = _log_tail(logpath)
        detail = f"sshd exited with {res.returncode}: {tail}"
        return False, _friendly_ssh_error(detail, logpath)

    # Wait for both the daemon and a real listening socket.
    for _ in range(40):
        time.sleep(0.25)
        pid = _sshd_master_pid(name)
        if pid and _port_has_listener(port):
            meta = _load_meta(name) or {}
            meta["state"] = "running"
            meta["sshd_pid"] = pid
            _save_meta(name, meta)
            return True, ""
    tail = _log_tail(logpath, 10)
    return False, _friendly_ssh_error(
        f"sshd did not stay up or did not listen on port {port}: {tail}", logpath
    )


# ── create / destroy ────────────────────────────────────────────────────────

def generate_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def get_root_password(container_id: str) -> str:
    meta = _load_meta(container_id)
    if not meta:
        raise RuntimeError("VPS not found")
    return meta.get("password", "")


def reset_root_password(container_id: str) -> str:
    meta = _load_meta(container_id)
    if not meta:
        raise RuntimeError("VPS not found")
    password = generate_password()
    meta["password"] = password
    _save_meta(container_id, meta)
    _set_password(container_id, password)
    return password


def _create_raw(username: str, cpu: int, ram_mb: int, disk_gb: int,
                image: str = IMAGE_ALIAS,
                docker_enabled: bool = None,
                plan_name: str = None) -> dict:
    if not base_rootfs_ready():
        if not ensure_base_rootfs():
            return {"error": "Base rootfs is not ready and could not be built. "
                             "Check internet access, then retry."}

    policy = get_local_plan()
    if docker_enabled is None:
        docker_enabled = bool(policy["docker_enabled"])
    if plan_name is None:
        plan_name = policy["plan_name"]

    password = generate_password()
    name = f"vps-{username}-{secrets.token_hex(3)}"
    final = _path(name)
    tmp = final + ".tmp"

    try:
        shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(tmp, exist_ok=True)
        # copy the base rootfs (reflink where the filesystem supports it)
        res = _run(["cp", "-a", "--reflink=auto", BASE_ROOT + "/.", tmp], timeout=900)
        if res.returncode != 0:
            shutil.copytree(BASE_ROOT, tmp, symlinks=True, dirs_exist_ok=True)

        # The plan decides whether this VPS ships with Docker.  Existing VPSes
        # are never touched by a later policy change.
        try:
            _apply_docker_policy(tmp, bool(docker_enabled))
        except Exception as e:
            print(f"[vps] docker policy failed for {name}: {e}")

        tmpname = os.path.basename(tmp)
        _setup_guest_identity(tmpname)
        _write_sshd_config(tmpname, 22)
        _mkdir_devices(tmp)

        # password inside the copy (uses the temp path)
        if not _set_password(tmpname, password):
            raise RuntimeError("could not set the root password in the new VPS")

        _gen_host_keys(tmpname)
        _teardown_runtime(tmpname)

        if os.path.isdir(final):
            shutil.rmtree(final, ignore_errors=True)
        os.replace(tmp, final)

        _save_meta(name, {
            "name": name,
            "cpu": int(cpu),
            "ram_mb": int(ram_mb),
            "disk_gb": int(disk_gb),
            "password": password,
            "port": None,
            "state": "stopped",
            "created": int(time.time()),
            "docker_enabled": 1 if docker_enabled else 0,
            "plan_name": plan_name,
            "backend": BACKEND,
        })
        return {"container_id": name, "password": password, "status": "stopped"}
    except Exception as e:
        shutil.rmtree(tmp, ignore_errors=True)
        return {"error": str(e)}


def get_vps_plan(container_id: str) -> dict:
    """Plan metadata recorded when the VPS was created.

    Old VPSes have no plan fields; they default to Docker-ready, which is what
    the panel shipped before per-node plans existed.
    """
    meta = _load_meta(container_id) or {}
    return {
        "plan_name": meta.get("plan_name") or "Docker VPS",
        "docker_enabled": bool(meta.get("docker_enabled", 1)),
        "backend": meta.get("backend") or BACKEND,
        "cpu_cores": int(meta.get("cpu", get_free_vps_cpu())),
        "ram_mb": int(meta.get("ram_mb", get_free_vps_ram())),
        "disk_gb": int(meta.get("disk_gb", get_free_vps_disk())),
    }


def create_vps_container(
    username: str,
    cpu_limit: int = None,
    ram_limit_mb: int = None,
    disk_limit_gb: int = None,
    image: str = IMAGE_ALIAS,
    kvm_enabled: bool = False,
    docker_enabled: bool = None,
    plan_name: str = None,
):
    """Create a chroot VPS.  Returns ``(container_id, None)``.

    SSHX links are no longer created at provision time.  They are issued as
    short-lived, authorized sessions by ``sshx_manager`` on demand.
    """
    policy = get_local_plan()
    cpu  = cpu_limit    if cpu_limit    is not None else policy["cpu_cores"]
    ram  = ram_limit_mb if ram_limit_mb is not None else policy["ram_mb"]
    disk = disk_limit_gb if disk_limit_gb is not None else policy["disk_gb"]
    if docker_enabled is None:
        docker_enabled = bool(policy["docker_enabled"])
    if plan_name is None:
        plan_name = policy["plan_name"]

    allowed, current = can_create_vps()
    if not allowed:
        if not policy["enabled"]:
            raise RuntimeError(
                "New VPS provisioning is disabled on this node by the admin plan."
            )
        raise RuntimeError(
            f"Node VPS limit reached ({current}/{get_max_vps_per_node()}). "
            "No new VPS can be created until existing ones are deleted."
        )

    ok, allocated, budget, why = can_allocate_disk(disk)
    if not ok:
        raise RuntimeError(why or f"Not enough disk budget ({allocated}/{budget} GB used).")

    result = _create_raw(username, cpu, ram, disk, image,
                         docker_enabled=docker_enabled, plan_name=plan_name)
    if "error" in result:
        raise RuntimeError(result["error"])

    cid = result["container_id"]
    inst = _ChrootVPS(cid)

    try:
        brand_container(inst)
    except Exception as e:
        print(f"[BRAND] {e}")

    # Prepare a private PTY/proc runtime for the jailed sshd.  SSHX itself is
    # never started inside the jail (that was the host-access vulnerability).
    try:
        _prepare_runtime(cid)
    except Exception as e:
        print(f"[vps] runtime mount failed on {cid}: {e}")

    return cid, None


def attach_ssh_port(container_id: str, port: int) -> dict:
    """Called by nat.py once a public SSH port has been allocated."""
    meta = _load_meta(container_id)
    if not meta:
        return {"ok": False, "error": "VPS not found"}
    if not os.path.isdir(_path(container_id)):
        return {"ok": False, "error": "VPS rootfs not found"}
    ok, err = _start_sshd(container_id, int(port))
    if not ok:
        print(f"[sshd] {container_id}: {err}")
    return {"ok": ok, "error": err, "port": int(port)}


def get_vps_specs(container_id: str) -> dict | None:
    meta = _load_meta(container_id)
    if not meta:
        return None
    return {
        "cpu_cores": int(meta.get("cpu", get_free_vps_cpu())),
        "ram_mb":    int(meta.get("ram_mb", get_free_vps_ram())),
        "disk_gb":   int(meta.get("disk_gb", get_free_vps_disk())),
    }


def reinstall_vps(container_id: str, username: str, kvm_enabled: bool = False):
    plan = get_vps_plan(container_id)
    specs = get_vps_specs(container_id) or {
        "cpu_cores": get_free_vps_cpu(),
        "ram_mb":    get_free_vps_ram(),
        "disk_gb":   get_free_vps_disk(),
    }
    try:
        destroy_vps(container_id)
    except Exception:
        pass
    return create_vps_container(
        username,
        cpu_limit=specs["cpu_cores"],
        ram_limit_mb=specs["ram_mb"],
        disk_limit_gb=specs["disk_gb"],
        kvm_enabled=kvm_enabled,
        docker_enabled=plan["docker_enabled"],
        plan_name=plan["plan_name"],
    )


def destroy_vps(container_id: str) -> dict:
    if not _load_meta(container_id) and not os.path.isdir(_path(container_id)):
        return {"error": "not found"}
    _kill_all(container_id, _SIGKILL)
    _wait_gone(container_id, 8)
    _kill_all(container_id, _SIGKILL)
    _teardown_runtime(container_id)
    shutil.rmtree(_path(container_id), ignore_errors=True)
    try:
        os.remove(_meta_path(container_id))
    except Exception:
        pass
    try:
        os.remove(os.path.join(LOG_DIR, container_id + ".log"))
    except Exception:
        pass
    return {"status": "deleted"}


# ── lifecycle ───────────────────────────────────────────────────────────────

def start_vps(container_id: str) -> dict:
    meta = _load_meta(container_id)
    if not meta:
        return {"error": "not found"}
    # Strict policy: QEMU/VM emulation is never allowed in customer VPSes.
    try:
        enforce_no_qemu(container_id)
    except Exception as e:
        print(f"[POLICY] qemu cleanup failed for {container_id}: {e}")
    port = meta.get("port")
    if not port:
        return {"error": "No SSH port assigned yet — reopen the VPS from the panel "
                         "or restart the panel service."}
    ok, err = _start_sshd(container_id, int(port))
    if not ok:
        return {"error": err}
    # Trust the backend, not the launch exit code: sshd can fork and die, or
    # run without a usable listener.  The caller must not mark the VPS running
    # unless it is actually running.
    state = get_vps_status(container_id).get("status")
    if state != "running":
        meta["state"] = "stopped"
        _save_meta(container_id, meta)
        return {"error": "sshd did not stay running — open the VPS logs "
                         f"({os.path.join(LOG_DIR, container_id + '.log')}) for details."}
    try:
        enforce_no_qemu(container_id)
    except Exception:
        pass
    meta["state"] = "running"
    _save_meta(container_id, meta)
    return {"status": "started"}


def stop_vps(container_id: str) -> dict:
    meta = _load_meta(container_id)
    if not meta:
        return {"error": "not found"}
    _kill_all(container_id, _SIGKILL)
    _wait_gone(container_id, 8)
    _teardown_runtime(container_id)
    meta["state"] = "stopped"
    _save_meta(container_id, meta)
    return {"status": "stopped"}


def suspend_vps(container_id: str) -> dict:
    meta = _load_meta(container_id)
    if not meta:
        return {"error": "not found"}
    pids = _vps_pids(container_id)
    if not pids:
        stop_vps(container_id)
        return {"status": "suspended"}
    for pid in pids:
        try:
            os.kill(pid, _SIGSTOP)
        except OSError:
            pass
    meta["state"] = "suspended"
    _save_meta(container_id, meta)
    return {"status": "suspended"}


def unsuspend_vps(container_id: str) -> dict:
    meta = _load_meta(container_id)
    if not meta:
        return {"error": "not found"}
    pids = _vps_pids(container_id)
    if not pids:
        return start_vps(container_id)
    for pid in pids:
        try:
            os.kill(pid, _SIGCONT)
        except OSError:
            pass
    meta["state"] = "running"
    _save_meta(container_id, meta)
    return {"status": "running"}


def get_vps_status(container_id: str) -> dict:
    meta = _load_meta(container_id)
    if not meta and not os.path.isdir(_path(container_id)):
        return {"status": "not_found"}
    if meta and meta.get("state") == "suspended" and _vps_pids(container_id):
        return {"status": "frozen", "name": container_id}

    port = meta.get("port") if meta else None
    pid = _sshd_master_pid(container_id)
    if pid:
        # A live daemon that is not listening is not a usable "running" VPS.
        if port and not _port_has_listener(port):
            return {"status": "stopped", "name": container_id}
        return {"status": "running", "name": container_id}

    # Fallback for unusual roots: any live process in the VPS still means it
    # is not cleanly stopped (used by stop/kill logic and legacy states).
    if _vps_pids(container_id):
        if port and not _port_has_listener(port):
            return {"status": "stopped", "name": container_id}
        return {"status": "running", "name": container_id}
    return {"status": "stopped", "name": container_id}


def sync_status(container_id: str, db_status: str) -> str:
    if db_status not in ("running", "stopped"):
        return db_status
    real = get_vps_status(container_id).get("status", db_status)
    return real if real in ("running", "stopped") else db_status


# ── sshx ────────────────────────────────────────────────────────────────────
# SSHX is deliberately NOT started here any more.  The legacy code ran the
# sshx binary as root inside the chroot and handed out a permanent link,
# which exposed the main VPS.  See sshx_manager.py / sshx_gateway.py for the
# isolated, per-session gateway implementation.

# ── stats ───────────────────────────────────────────────────────────────────

_cpu_sample_cache: dict = {}
_HZ = None


def _clock_ticks() -> int:
    global _HZ
    if _HZ is None:
        try:
            _HZ = int(os.sysconf("SC_CLK_TCK"))
        except Exception:
            _HZ = 100
    return _HZ


def _proc_stat(pid: int) -> tuple[int, int, int] | None:
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            data = f.read().decode("utf-8", "replace")
        # comm may contain spaces/parens -> split after the last ')'
        rest = data[data.rfind(")") + 2:].split()
        utime = int(rest[11])
        stime = int(rest[12])
        with open(f"/proc/{pid}/statm", "rb") as f:
            statm = f.read().split()
        rss_pages = int(statm[1])
        return utime + stime, rss_pages, 0
    except Exception:
        return None


def get_container_stats(container_id: str, created_at: int = None) -> dict:
    if not _load_meta(container_id) and not os.path.isdir(_path(container_id)):
        raise RuntimeError("VPS not found")

    meta = _load_meta(container_id) or {}
    pids = _vps_pids(container_id)

    ticks = 0
    rss_pages = 0
    for pid in pids:
        st = _proc_stat(pid)
        if st:
            ticks += st[0]
            rss_pages += st[1]

    hz = _clock_ticks()
    cpu_sec = ticks / float(hz)
    mem_bytes = rss_pages * (os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096)

    num_cpus = int(meta.get("cpu", 1) or 1)
    mem_limit_bytes = int(meta.get("ram_mb", 0) or 0) * 1024 * 1024

    t_now = time.time()
    cpu_pct = 0.0
    prev = _cpu_sample_cache.get(container_id)
    if prev:
        cpu_prev, t_prev = prev
        elapsed = t_now - t_prev
        delta = cpu_sec - cpu_prev
        if elapsed > 0 and delta >= 0:
            cpu_pct = (delta / (elapsed * num_cpus)) * 100.0
    _cpu_sample_cache[container_id] = (cpu_sec, t_now)

    mem_pct = (mem_bytes / mem_limit_bytes * 100.0) if mem_limit_bytes else 0.0
    uptime_sec = int(time.time() - created_at) if created_at else None

    return {
        "cpu_percent": round(cpu_pct, 2),
        "mem_usage_mb": round(mem_bytes / (1024 * 1024), 1),
        "mem_limit_mb": round(mem_limit_bytes / (1024 * 1024), 1),
        "mem_percent": round(mem_pct, 2),
        "uptime_seconds": uptime_sec,
    }


# ── mining detection ────────────────────────────────────────────────────────

_SAFE_PROCS = [
    "sshx", "sshd", "systemd", "systemd-journald", "systemd-logind",
    "apt", "apt-get", "dpkg", "unattended-upgrade", "cron", "bash",
    "python3", "app.py", "monitor.py", "vps.py", "gunicorn", "flask",
    "init", "dbus-daemon", "rsyslogd", "networkd-dispatcher",
]

_MINER_SIGS = [
    "xmrig", "xmr-stak", "cpuminer", "minerd", "cryptonight",
    "nicehash", "ethminer", "t-rex", "lolminer", "phoenixminer",
    "srbminer", "teamredminer", "unmineable", "kdevtmpfsi", "kinsing",
    # vendored from IamGunpoint/anti-mine sentinel.sh
    "xmrig2", "xmrig-nightly", "xmrig64", "xmrig32", "xmrigd", "xmrig-miner",
    "kawpowminer", "xmr-stak-cpu", "xmr-stak-amd", "xmr-stak-nvidia",
    "xmrminer", "xmrigcc", "xmrig-mo", "xmrig-proxy", "moneroocean",
    "claymore", "ethash", "ccminer", "cgminer", "sgminer", "bfgminer",
    "nheqminer", "nanominer", "gminer", "rigel", "miniz", "wildrig",
    "nbminer", "honey-miner", "kryptex", "zombieminer", "verus-solver",
    "hellminer", "pwnrig", "astrominer", "dero-miner", "tnn-miner",
    "stratum", "miningproxy", "minerstat", "minergate",
]

_MINER_PORTS = ["3333", "4444", "5555", "7777", "8080", "9999", "14444", "45700"]

_MINER_CMDS = [
    "--donate-level", "--cpu-priority", "-o stratum+tcp", "stratum+tcp://",
    "stratum+ssl://", "--algo=", "-a randomx", "-a rx/0", "--coin=monero",
    "--pool=", "-o pool.", "xmrig -o", "xmrig --url",
    # vendored from IamGunpoint/anti-mine sentinel.sh
    "stratum+tls", "stratum2", "stratum://", "nicehash", "nanopool",
    "minergate", "minexmr", "supportxmr", "moneroocean", "dwarfpool",
    "ethermine", "ethpool", "f2pool", "pool.mine", "--randomx", "--api-bind",
    "--nicehash", "--opencl", "--cuda", "--cpu-affinity", "cryptonight",
    "cn_slow_hash", "equihash", "lyra2", "x16r", "x16s", "sha256d", "keccak",
    "blake2b", "kdevtmpfsi", "kinsing", "/tmp/.*miner",
]

# QEMU/VM emulation is forbidden in customer VPSes.
_QEMU_SIGS = (
    "qemu-system", "qemu-kvm", "qemu-x86", "qemu-aarch64", "qemu-arm",
    "qemu-user", "qemu-img", "qemu-nbd", "qemu-io", "qemu-storage-daemon",
    "virt-manager", "libvirtd", "virt-install",
)
_QEMU_BIN_DIRS = (
    "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
    "/bin", "/sbin",
)


def _ps_text(container_id: str) -> str:
    lines = []
    for pid in _pids_in(container_id):
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        except Exception:
            continue
        lines.append(f"{pid} {cmd}")
    return "\n".join(lines)


def _looks_like_qemu(cmd: str) -> bool:
    """Return True when a command line is an actual QEMU/VM launch."""
    if not cmd:
        return False
    base = os.path.basename(cmd.split()[0]) if cmd.split() else ""
    for sig in _QEMU_SIGS:
        if sig in base or any(part.startswith(sig) for part in cmd.split()):
            return True
    return False


def _remove_qemu_binaries(container_id: str) -> int:
    """Remove QEMU/virt binaries inside a VPS root; returns removal count."""
    root = _path(container_id)
    removed = 0
    for rel in _QEMU_BIN_DIRS:
        d = os.path.join(root, rel.lstrip("/"))
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            if not any(sig in name for sig in _QEMU_SIGS):
                continue
            p = os.path.join(d, name)
            try:
                if os.path.islink(p) or os.path.isfile(p):
                    os.remove(p)
                    removed += 1
            except OSError:
                pass
    return removed


def enforce_no_qemu(container_id: str) -> dict:
    """Kill any QEMU/VM processes in a VPS and remove their executables.

    This is defense in depth with /dev/kvm being withheld: even TCG-only QEMU
    is killed by the background monitor and on every VPS start.
    """
    if not _load_meta(container_id) and not os.path.isdir(_path(container_id)):
        return {"killed": [], "removed": 0, "violation": False}
    killed = []
    for pid in _vps_pids(container_id):
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                own = f.read().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        except OSError:
            continue
        if not _looks_like_qemu(own):
            continue
        try:
            os.kill(pid, _SIGKILL)
            killed.append(pid)
        except OSError:
            pass
    removed = _remove_qemu_binaries(container_id)
    if killed or removed:
        print(f"[POLICY] {container_id}: killed QEMU pids {killed}, removed {removed} binaries")
    return {"killed": killed, "removed": removed, "violation": bool(killed or removed)}


def _connections_text(container_id: str) -> str:
    pids = set(_pids_in(container_id))
    if not pids:
        return ""
    try:
        out = _run(["ss", "-tnp"], timeout=10).stdout or ""
    except Exception:
        return ""
    keep = []
    for line in out.splitlines():
        for pid in pids:
            if f"pid={pid}," in line:
                keep.append(line)
                break
    return "\n".join(keep)


def _kill_miner_processes(container_id: str) -> list[int]:
    """Kill obvious miner processes inside a VPS (best effort)."""
    killed = []
    for pid in _vps_pids(container_id):
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\x00", b" ").decode("utf-8", "replace").strip().lower()
        except OSError:
            continue
        if not cmd:
            continue
        hit = any(sig in cmd for sig in _MINER_SIGS) or any(p.lower() in cmd for p in _MINER_CMDS)
        if not hit:
            continue
        # Only spare clearly trusted system processes; user processes that
        # match miner signatures are killed even if named python3 etc.
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            exe = cmd.split()[0] if cmd.split() else ""
        trusted = any(exe.startswith(p) for p in (
            "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/",
            "/usr/lib/", "/usr/libexec/", "/lib/"
        ))
        first = os.path.basename(cmd.split()[0]) if cmd.split() else ""
        if trusted and first in _SAFE_PROCS and not ("miner" in cmd or "stratum" in cmd):
            continue
        try:
            os.kill(pid, _SIGKILL)
            killed.append(pid)
        except OSError:
            pass
    if killed:
        print(f"[ANTI-MINE] {container_id}: killed miner pids {killed}")
    return killed


def check_for_mining(container_id: str) -> dict:
    if not _load_meta(container_id) and not os.path.isdir(_path(container_id)):
        return {"suspected": False, "confidence": "low", "reasons": ["not found"], "raw": {}}

    weak, raw = [], {}

    try:
        ps = _ps_text(container_id)
        raw["ps"] = ps[:2000]
        for line in ps.lower().splitlines():
            if any(s in line for s in _SAFE_PROCS):
                continue
            for sig in _MINER_SIGS:
                if sig in line:
                    weak.append(f"process: '{sig}'")
    except Exception as e:
        raw["ps_error"] = str(e)

    try:
        conns = _connections_text(container_id)
        raw["conns"] = conns[:2000]
        for port in _MINER_PORTS:
            if f":{port}" in conns:
                weak.append(f"connection on mining port {port}")
    except Exception as e:
        raw["conns_error"] = str(e)

    strong = []
    try:
        hist_path = os.path.join(_path(container_id), "root", ".bash_history")
        try:
            with open(hist_path, "r", errors="replace") as f:
                history = f.read().lower()
        except Exception:
            history = ""
        history += "\n" + _ps_text(container_id).lower()
        for pattern in _MINER_CMDS:
            if pattern.lower() in history:
                strong.append(f"activation command: '{pattern}'")
    except Exception:
        pass

    if strong:
        killed = _kill_miner_processes(container_id)
        return {"suspected": True, "confidence": "high", "reasons": strong,
                "raw": raw, "killed_pids": killed}
    if len(weak) >= 2:
        killed = _kill_miner_processes(container_id)
        return {"suspected": True, "confidence": "low", "reasons": weak,
                "raw": raw, "killed_pids": killed}
    return {"suspected": False, "confidence": "low", "reasons": weak, "raw": raw}


def handle_high_cpu(container_id: str, threshold: float = 90.0) -> dict:
    # Policy enforcement: QEMU/VM emulation is never allowed.
    try:
        qemu = enforce_no_qemu(container_id)
    except Exception as e:
        qemu = {"killed": [], "removed": 0, "violation": False, "error": str(e)}

    try:
        stats = get_container_stats(container_id)
    except Exception:
        if qemu.get("violation"):
            return {"action": "policy_enforced", "cpu_percent": 0.0,
                    "reasons": ["qemu/VM emulation blocked"], "qemu": qemu}
        return {"action": "none", "cpu_percent": 0.0}

    if qemu.get("violation"):
        return {
            "action": "policy_enforced",
            "cpu_percent": stats["cpu_percent"],
            "confidence": "high",
            "reasons": ["qemu/VM emulation blocked"],
            "qemu": qemu,
        }

    mining = check_for_mining(container_id)
    if mining["suspected"]:
        return {
            "action": "miner_killed",
            "cpu_percent": stats["cpu_percent"],
            "confidence": mining.get("confidence", "high"),
            "reasons": mining["reasons"],
            "killed_pids": mining.get("killed_pids", []),
            "note": "Miner processes were killed.",
        }

    if stats["cpu_percent"] < threshold:
        return {"action": "none", "cpu_percent": stats["cpu_percent"]}
    return {
        "action": "none",
        "cpu_percent": stats["cpu_percent"],
        "note": "high CPU, no mining evidence",
    }


# ── file manager ────────────────────────────────────────────────────────────

def _safe_path(path: str) -> str:
    if not path:
        return path
    parts = path.replace("\\", "/").split("/")
    if ".." in parts:
        raise ValueError("Path traversal not allowed")
    return path


def _host_path(container_id: str, path: str) -> str:
    _safe_path(path)
    base = os.path.realpath(_path(container_id))
    if not os.path.isdir(base):
        raise RuntimeError("VPS not found")
    return _resolve_in_root(base, str(path))


def _resolve_in_root(base: str, path: str, depth: int = 0) -> str:
    """Resolve a VPS-internal path without ever escaping the jail.

    Absolute symlinks are interpreted as if the jail were `/` (real chroot
    semantics), which the naive os.path.realpath() gets wrong on the host.
    """
    if depth > 32:
        raise ValueError("Too many levels of symbolic links")
    parts = [p for p in path.replace("\\", "/").split("/") if p not in ("", ".")]
    cur = base
    for i, part in enumerate(parts):
        if part == "..":
            cur = os.path.dirname(cur)
            if cur != base and not cur.startswith(base + os.sep):
                raise ValueError("Path escapes the VPS filesystem")
            continue
        nxt = os.path.join(cur, part)
        if os.path.islink(nxt):
            try:
                target = os.readlink(nxt)
            except OSError:
                raise ValueError("Cannot read symbolic link")
            if target.startswith("/"):
                joined = os.path.join(base, target.lstrip("/"))
            else:
                joined = os.path.join(cur, target)
            rest = "/".join(parts[i + 1:])
            rel = os.path.relpath(joined, base)
            if rel == ".":
                rel = ""
            return _resolve_in_root(base, (rel + "/" + rest) if rest else rel, depth + 1)
        cur = nxt
    if cur != base and not cur.startswith(base + os.sep):
        raise ValueError("Path escapes the VPS filesystem")
    return cur


def list_files(container_id: str, path: str = "/root") -> list[dict]:
    target = _host_path(container_id, path)
    if not os.path.isdir(target):
        raise RuntimeError("Not a directory")
    entries = []
    with os.scandir(target) as it:
        for e in it:
            try:
                is_link = e.is_symlink()
                is_dir = e.is_dir(follow_symlinks=False)
                st = e.stat(follow_symlinks=False)
                size = st.st_size
                perms = statmod.filemode(st.st_mode)
            except OSError:
                is_link = False
                is_dir = False
                size = 0
                perms = "??????????"
            entries.append({
                "name":  e.name,
                "type":  "dir" if is_dir else ("link" if is_link else "file"),
                "size":  size,
                "perms": perms,
            })
    entries.sort(key=lambda x: (x["type"] != "dir", x["name"].lower()))
    return entries


def read_file_b64(container_id: str, path: str) -> str:
    target = _host_path(container_id, path)
    with open(target, "rb") as f:
        return base64.b64encode(f.read()).decode("ascii")


def write_file_b64(container_id: str, path: str, b64_content: str):
    _safe_path(path)
    target = _host_path(container_id, path)
    data = base64.b64decode(b64_content or "")
    parent = os.path.dirname(target)
    if not os.path.isdir(parent):
        raise RuntimeError("Parent directory does not exist")
    with open(target, "wb") as f:
        f.write(data)


def delete_file(container_id: str, path: str):
    _safe_path(path)
    dangerous = {"/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64",
                 "/proc", "/sys", "/dev", "/boot", "/run", "/var"}
    if path.rstrip("/") in dangerous:
        raise RuntimeError("Refusing to delete protected path")
    target = _host_path(container_id, path)
    base = os.path.realpath(_path(container_id))
    if target == base:
        raise RuntimeError("Refusing to delete protected path")
    if os.path.isdir(target) and not os.path.islink(target):
        shutil.rmtree(target)
    else:
        os.remove(target)


def create_directory(container_id: str, path: str):
    _safe_path(path)
    target = _host_path(container_id, path)
    os.makedirs(target, exist_ok=True)


def exec_command(container_id: str, cmd: str) -> dict:
    if not _load_meta(container_id) and not os.path.isdir(_path(container_id)):
        return {"error": "not found"}
    result = _chroot_run(container_id, cmd, timeout=600)
    out = (result.stdout or "") + (result.stderr or "")
    if len(out) > 1024 * 1024:
        out = out[: 1024 * 1024] + "\n...[truncated]"
    return {"exit_code": result.exit_code, "output": out}


# ── logs ────────────────────────────────────────────────────────────────────

def build_logs_stream(container_id: str):
    if not _load_meta(container_id):
        yield "VPS not found"
        return
    logpath = os.path.join(LOG_DIR, container_id + ".log")
    if os.path.isfile(logpath):
        try:
            with open(logpath, "r", errors="replace") as f:
                for line in f.readlines()[-120:]:
                    yield line.rstrip("\n")
            return
        except Exception as e:
            yield f"Could not read logs: {e}"
            return
    result = _chroot_run(container_id, "tail -n 100 /var/log/syslog 2>/dev/null || echo 'no logs yet'",
                         timeout=30)
    for line in (result.stdout or "").splitlines():
        yield line


# ── resources ───────────────────────────────────────────────────────────────

def update_vps_resources(container_id, cpu=None, ram_mb=None, disk_gb=None):
    meta = _load_meta(container_id)
    if not meta:
        return False, "vps not found"
    try:
        if cpu is not None:
            meta["cpu"] = max(1, int(cpu))
        if ram_mb is not None:
            meta["ram_mb"] = max(128, int(ram_mb))
        if disk_gb is not None:
            meta["disk_gb"] = max(1, int(disk_gb))
        _save_meta(container_id, meta)
        return True, "updated (quotas are not hard-enforced by the chroot backend)"
    except Exception as e:
        return False, str(e)
