"""Per-node provisioning policy.

Every node owns one policy row that decides what a *new* VPS looks like on
that node: how much CPU/RAM/disk it gets, how many extra ports are allocated,
whether Docker is pre-installed, how many VPSes the node accepts, and whether
the node accepts overflow work from peers.

The policy is deliberately separate from security configuration and from
existing VPS metadata.  Reading a policy never changes a running VPS, so
legacy chroot/LXC-backed instances keep working exactly as before.  Changes
apply to the next VPS created on the node.

`nodes` rows on the primary keep a copy of each peer's last-known policy so
the admin UI can show and edit the whole fleet from one place.
"""

import os
import sqlite3
import time

DB = "panel.db"

BOOL_FIELDS = ("enabled", "accept_overflow", "docker_enabled")

POLICY_FIELDS = (
    "enabled",
    "accept_overflow",
    "docker_enabled",
    "plan_name",
    "cpu_cores",
    "ram_mb",
    "disk_gb",
    "max_vps",
    "disk_budget_gb",
    "extra_ports",
    "min_free_disk_gb",
    "notes",
)

DEFAULTS = {
    "enabled": 1,
    "accept_overflow": 1,
    "docker_enabled": 1,
    "plan_name": "Docker VPS",
    "cpu_cores": 4,
    "ram_mb": 4096,
    "disk_gb": 80,
    "max_vps": 150,
    "disk_budget_gb": 6 * 1024,
    "extra_ports": 5,
    "min_free_disk_gb": 5,
    "notes": "",
}

LIMITS = {
    "cpu_cores": (1, 256),
    "ram_mb": (256, 1024 * 1024),
    "disk_gb": (1, 100_000),
    "max_vps": (1, 100_000),
    "disk_budget_gb": (1, 1_000_000),
    "extra_ports": (0, 20),
    "min_free_disk_gb": (0, 100_000),
}


def _safe_int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return int(default)


def _clamp(name, value):
    low, high = LIMITS[name]
    return max(low, min(high, _safe_int(value, DEFAULTS[name])))


def _clean_text(value, limit):
    text = str(value or "").strip()
    return text[:limit]


def sanitize(data, base=None):
    """Return a validated policy dict.

    Unknown keys are ignored, numbers are clamped to safe ranges, and text is
    length-limited.  The function never raises for bad input; it falls back to
    the previous/default value instead.
    """
    policy = dict(DEFAULTS)
    if base:
        policy.update(base)
    data = data or {}
    for field in BOOL_FIELDS:
        if field in data:
            policy[field] = 1 if str(data[field]).lower() in (
                "1", "true", "on", "yes") else 0
    for field in LIMITS:
        if field in data:
            policy[field] = _clamp(field, data[field])
    if "plan_name" in data:
        policy["plan_name"] = _clean_text(data["plan_name"], 60) or DEFAULTS["plan_name"]
    if "notes" in data:
        policy["notes"] = _clean_text(data["notes"], 500)
    return {field: policy[field] for field in POLICY_FIELDS}


def init_table(db):
    db.execute("""
        CREATE TABLE IF NOT EXISTS node_policy (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            enabled INTEGER NOT NULL DEFAULT 1,
            accept_overflow INTEGER NOT NULL DEFAULT 1,
            docker_enabled INTEGER NOT NULL DEFAULT 1,
            plan_name TEXT NOT NULL DEFAULT 'Docker VPS',
            cpu_cores INTEGER NOT NULL DEFAULT 4,
            ram_mb INTEGER NOT NULL DEFAULT 4096,
            disk_gb INTEGER NOT NULL DEFAULT 80,
            max_vps INTEGER NOT NULL DEFAULT 150,
            disk_budget_gb INTEGER NOT NULL DEFAULT 6144,
            extra_ports INTEGER NOT NULL DEFAULT 5,
            min_free_disk_gb INTEGER NOT NULL DEFAULT 5,
            notes TEXT NOT NULL DEFAULT '',
            updated_at INTEGER NOT NULL DEFAULT 0
        )
    """)
    db.commit()


def _legacy_defaults(db):
    """Seed defaults from the old panel_config keys when present."""
    policy = dict(DEFAULTS)
    try:
        rows = db.execute(
            "SELECT key, value FROM panel_config WHERE key IN "
            "('vps_cpu_cores','vps_ram_gb','vps_disk_gb','vps_max_per_node')"
        ).fetchall()
        cfg = {r["key"]: r["value"] for r in rows}
        if "vps_cpu_cores" in cfg:
            policy["cpu_cores"] = _clamp("cpu_cores", cfg["vps_cpu_cores"])
        if "vps_ram_gb" in cfg:
            policy["ram_mb"] = _clamp("ram_mb", _safe_int(cfg["vps_ram_gb"], 4) * 1024)
        if "vps_disk_gb" in cfg:
            policy["disk_gb"] = _clamp("disk_gb", cfg["vps_disk_gb"])
        if "vps_max_per_node" in cfg:
            policy["max_vps"] = _clamp("max_vps", cfg["vps_max_per_node"])
    except sqlite3.Error:
        pass
    # The old host-reserve environment variable still seeds the first plan.
    if os.environ.get("MIN_FREE_DISK_GB") is not None:
        policy["min_free_disk_gb"] = _clamp(
            "min_free_disk_gb", os.environ.get("MIN_FREE_DISK_GB"))
    return policy


def read_local(db_path=None):
    """Read this node's policy, falling back to legacy config/defaults."""
    path = db_path or DB
    try:
        conn = sqlite3.connect(path, timeout=10)
        conn.row_factory = sqlite3.Row
        base = _legacy_defaults(conn)
        try:
            row = conn.execute("SELECT * FROM node_policy WHERE id=1").fetchone()
        except sqlite3.Error:
            row = None
        conn.close()
        updated_at = 0
        if row:
            for field in POLICY_FIELDS:
                try:
                    base[field] = row[field]
                except (KeyError, IndexError, TypeError):
                    pass
            try:
                updated_at = int(row["updated_at"])
            except (KeyError, IndexError, TypeError, ValueError):
                updated_at = 0
        policy = sanitize({}, base=base)
        policy["updated_at"] = updated_at
        return policy
    except Exception:
        return dict(DEFAULTS, updated_at=0)


def save_local(data, db_path=None):
    """Validate and persist this node's policy.  Returns the stored dict."""
    path = db_path or DB
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        init_table(conn)
        current = read_local(path)
        policy = sanitize(data, base=current)
        policy["updated_at"] = int(time.time())
        columns = ", ".join(POLICY_FIELDS + ("updated_at",))
        placeholders = ", ".join("?" for _ in POLICY_FIELDS + ("updated_at",))
        conn.execute(
            f"INSERT INTO node_policy(id, {columns}) VALUES(1, {placeholders}) "
            f"ON CONFLICT(id) DO UPDATE SET "
            + ", ".join(f"{f}=excluded.{f}" for f in POLICY_FIELDS + ("updated_at",)),
            [policy[f] for f in POLICY_FIELDS] + [policy["updated_at"]],
        )
        conn.commit()
        return policy
    finally:
        conn.close()


def from_row(row):
    """Extract a policy dict from a sqlite row (e.g. a peer node row)."""
    if row is None:
        return dict(DEFAULTS)
    data = {}
    for field in POLICY_FIELDS:
        try:
            data[field] = row[field]
        except (KeyError, IndexError, TypeError):
            continue
    return sanitize({}, base=dict(DEFAULTS, **data))
