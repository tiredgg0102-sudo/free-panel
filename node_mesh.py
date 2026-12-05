"""
Multi-node mesh — with LXD bootstrap on pair.

When node B pairs with node A:
  1. POST /api/node/pair  (Authorization: <8-digit code>, body: {"my_url": "..."})
  2. Node A validates code, stores node B, returns shared_secret
  3. Node A immediately fires a bootstrap sequence ON NODE B via SSH-less subprocess:
       lxd init --auto
       lxc image copy ubuntu:22.04 local: --alias ubuntu/22.04
       lxc storage create zfs-new zfs size=6144GB
  3b. The bootstrap runs as a background thread — pairing response returns
      instantly, bootstrap logs are streamed to /api/node/bootstrap_status.

Overflow routing:
  - When this node hits MAX_VPS_PER_NODE the queue picks the least-loaded
    online peer and POSTs a VPS creation request to it via
    POST /api/node/create_vps  (Authorization: <shared_secret>)
  - The peer handles it locally and returns {container_id, ssh_url}.

Auth model:
  - 8-digit NODE_CODE: one-time pairing handshake, regenerates on restart.
  - shared_secret (32-byte hex): all ongoing mesh API calls.
  - Fail-open per peer.
"""

import os
import sqlite3
import time
import secrets
import threading
import subprocess
import requests

import node_policy

MAX_VPS_PER_NODE = 150

def get_max_vps_per_node():
    try:
        import sqlite3
        db = sqlite3.connect("panel.db")
        row = db.execute("SELECT value FROM panel_config WHERE key='vps_max_per_node'").fetchone()
        db.close()
        return int(row[0]) if row else MAX_VPS_PER_NODE
    except Exception:
        return MAX_VPS_PER_NODE


def get_node_limits(node_id: int) -> dict:
    """Return per-node limit overrides from the nodes table."""
    try:
        import sqlite3
        db = sqlite3.connect("panel.db")
        db.row_factory = sqlite3.Row
        row = db.execute(
            "SELECT max_vps, cpu_limit_cores, ram_limit_mb, disk_limit_gb "
            "FROM nodes WHERE id=?", (node_id,)
        ).fetchone()
        db.close()
        if row:
            return {
                "max_vps": row["max_vps"] or 10,
                "cpu_limit_cores": row["cpu_limit_cores"] or 4,
                "ram_limit_mb": row["ram_limit_mb"] or 4096,
                "disk_limit_gb": row["disk_limit_gb"] or 80,
            }
    except Exception:
        pass
    return {"max_vps": 10, "cpu_limit_cores": 4, "ram_limit_mb": 4096, "disk_limit_gb": 80}


def set_node_limits(node_id: int, max_vps: int = None, cpu_limit_cores: int = None,
                    ram_limit_mb: int = None, disk_limit_gb: int = None) -> bool:
    """Update per-node limits on a node."""
    try:
        import sqlite3
        db = sqlite3.connect("panel.db")
        fields, vals = [], []
        if max_vps is not None:
            fields.append("max_vps=?"); vals.append(max_vps)
        if cpu_limit_cores is not None:
            fields.append("cpu_limit_cores=?"); vals.append(cpu_limit_cores)
        if ram_limit_mb is not None:
            fields.append("ram_limit_mb=?"); vals.append(ram_limit_mb)
        if disk_limit_gb is not None:
            fields.append("disk_limit_gb=?"); vals.append(disk_limit_gb)
        if fields:
            vals.append(node_id)
            db.execute(
                f"UPDATE nodes SET {', '.join(fields)} WHERE id=?",
                vals
            )
            db.commit()
        db.close()
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Per-node provisioning policy
# ---------------------------------------------------------------------------


def _db_path(db):
    """Best-effort path of the connection's main database."""
    try:
        row = db.execute("PRAGMA database_list").fetchone()
        return row[2] if row and row[2] else None
    except Exception:
        return None


def get_local_policy(db=None):
    """This node's own provisioning plan."""
    return node_policy.read_local(_db_path(db) if db is not None else None)


def save_local_policy(db, data):
    """Persist this node's plan and return it."""
    path = _db_path(db)
    return node_policy.save_local(data, path)


def _row_get(row, field, default=None):
    """Read a column from a sqlite row without assuming the migration ran."""
    try:
        value = row[field]
    except (KeyError, IndexError, TypeError):
        return default
    return default if value is None else value


def peer_policy(row):
    """Translate a nodes row into the same shape as a local policy."""
    if row is None:
        return dict(node_policy.DEFAULTS)
    data = {
        "enabled": _row_get(row, "enabled", 1),
        "accept_overflow": _row_get(row, "accept_overflow", 1),
        "docker_enabled": _row_get(row, "docker_enabled", 1),
        "plan_name": _row_get(row, "plan_name", node_policy.DEFAULTS["plan_name"]),
        # Older panels stored the same values under the *_limit_* names.
        "cpu_cores": _row_get(row, "default_cpu",
                              _row_get(row, "cpu_limit_cores", 4)),
        "ram_mb": _row_get(row, "default_ram_mb",
                           _row_get(row, "ram_limit_mb", 4096)),
        "disk_gb": _row_get(row, "default_disk_gb",
                            _row_get(row, "disk_limit_gb", 80)),
        "max_vps": _row_get(row, "max_vps", 10),
        "disk_budget_gb": _row_get(row, "disk_budget_gb", 6144),
        "extra_ports": _row_get(row, "extra_ports", 5),
        "min_free_disk_gb": _row_get(row, "min_free_disk_gb", 5),
        "notes": _row_get(row, "notes", ""),
    }
    return node_policy.sanitize({}, base=data)


def update_peer_policy(db, node_id: int, data, synced: bool = False):
    """Store a peer's plan (desired or reported) on this node."""
    current = peer_policy(db.execute(
        "SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone())
    policy = node_policy.sanitize(data, base=current)
    try:
        db.execute(
            "UPDATE nodes SET enabled=?, accept_overflow=?, docker_enabled=?, "
            "plan_name=?, default_cpu=?, default_ram_mb=?, default_disk_gb=?, "
            "max_vps=?, disk_budget_gb=?, extra_ports=?, min_free_disk_gb=?, "
            "notes=?, cpu_limit_cores=?, ram_limit_mb=?, disk_limit_gb=?, "
            "policy_synced=?, policy_updated_at=? WHERE id=?",
            (policy["enabled"], policy["accept_overflow"],
             policy["docker_enabled"], policy["plan_name"],
             policy["cpu_cores"], policy["ram_mb"], policy["disk_gb"],
             policy["max_vps"], policy["disk_budget_gb"], policy["extra_ports"],
             policy["min_free_disk_gb"], policy["notes"],
             policy["cpu_cores"], policy["ram_mb"], policy["disk_gb"],
             1 if synced else 0, int(time.time()), node_id),
        )
    except sqlite3.Error:
        # A database that predates the policy columns still gets the legacy
        # limits, so the old UI keeps working.
        try:
            db.execute(
                "UPDATE nodes SET max_vps=?, cpu_limit_cores=?, "
                "ram_limit_mb=?, disk_limit_gb=? WHERE id=?",
                (policy["max_vps"], policy["cpu_cores"], policy["ram_mb"],
                 policy["disk_gb"], node_id),
            )
        except sqlite3.Error:
            pass
    db.commit()
    return policy


def fetch_peer_policy(peer_url: str, shared_secret: str):
    """Read the policy from a peer node.  Returns (ok, policy-or-error)."""
    try:
        resp = requests.get(
            f"{peer_url.rstrip('/')}/api/node/policy",
            headers={
                "X-Node-Url": node_mesh_url(),
                "Authorization": shared_secret,
            },
            timeout=_MESH_TIMEOUT,
        )
        if resp.status_code != 200:
            return False, f"HTTP {resp.status_code}"
        data = resp.json().get("policy")
        if not isinstance(data, dict):
            return False, "Peer returned no policy."
        return True, data
    except Exception as e:
        return False, str(e)


def push_peer_policy(peer_url: str, shared_secret: str, policy: dict):
    """Apply a policy to a peer node.  Returns (ok, message)."""
    try:
        resp = requests.post(
            f"{peer_url.rstrip('/')}/api/node/policy",
            json={"policy": policy},
            headers={
                "X-Node-Url": node_mesh_url(),
                "Authorization": shared_secret,
            },
            timeout=_MESH_TIMEOUT,
        )
        if resp.status_code == 200:
            return True, "Applied"
        try:
            return False, resp.json().get("error", resp.text[:200])
        except Exception:
            return False, resp.text[:200]
    except Exception as e:
        return False, str(e)


def node_mesh_url():
    """Alias kept small so policy calls read clearly."""
    return get_node_url()

NODE_CODE = f"{secrets.randbelow(100_000_000):08d}"

_detected_url: str = ""
_url_lock = threading.Lock()
NODE_PUBLIC_URL_OVERRIDE = os.environ.get("NODE_PUBLIC_URL", "").rstrip("/")
_MESH_TIMEOUT = 10  # seconds for cross-node VPS creation calls

# Bootstrap log buffer per peer URL
_bootstrap_logs: dict = {}
_bootstrap_lock = threading.Lock()


def get_node_url() -> str:
    if NODE_PUBLIC_URL_OVERRIDE:
        return NODE_PUBLIC_URL_OVERRIDE
    with _url_lock:
        return _detected_url


def set_detected_url(url: str):
    global _detected_url
    if NODE_PUBLIC_URL_OVERRIDE:
        return
    with _url_lock:
        if not _detected_url and url:
            _detected_url = url.rstrip("/")


# ---------------------------------------------------------------------------
# DB schema
# ---------------------------------------------------------------------------

def init_mesh_tables(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS nodes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT UNIQUE NOT NULL,
        shared_secret TEXT NOT NULL,
        label TEXT,
        connected_at INTEGER NOT NULL,
        last_seen INTEGER DEFAULT 0,
        vps_count INTEGER DEFAULT 0,
        cpu_cores INTEGER DEFAULT 0,
        ram_mb INTEGER DEFAULT 0,
        disk_gb INTEGER DEFAULT 0,
        bootstrapped INTEGER DEFAULT 0,
        max_vps INTEGER DEFAULT 10,
        cpu_limit_cores INTEGER DEFAULT 4,
        ram_limit_mb INTEGER DEFAULT 4096,
        disk_limit_gb INTEGER DEFAULT 80,
        enabled INTEGER DEFAULT 1,
        accept_overflow INTEGER DEFAULT 1,
        docker_enabled INTEGER DEFAULT 1,
        plan_name TEXT DEFAULT 'Docker VPS',
        default_cpu INTEGER DEFAULT 4,
        default_ram_mb INTEGER DEFAULT 4096,
        default_disk_gb INTEGER DEFAULT 80,
        disk_budget_gb INTEGER DEFAULT 6144,
        extra_ports INTEGER DEFAULT 5,
        min_free_disk_gb INTEGER DEFAULT 5,
        notes TEXT DEFAULT '',
        policy_synced INTEGER DEFAULT 1,
        policy_updated_at INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        message TEXT NOT NULL,
        created_at INTEGER NOT NULL
    );
    """)
    node_policy.init_table(db)
    # migration for old DBs
    try:
        db.execute("ALTER TABLE nodes ADD COLUMN bootstrapped INTEGER DEFAULT 0")
    except Exception:
        pass
    try:
        db.execute("ALTER TABLE nodes ADD COLUMN max_vps INTEGER DEFAULT 10")
    except Exception:
        pass
    try:
        db.execute("ALTER TABLE nodes ADD COLUMN cpu_limit_cores INTEGER DEFAULT 4")
    except Exception:
        pass
    try:
        db.execute("ALTER TABLE nodes ADD COLUMN ram_limit_mb INTEGER DEFAULT 4096")
    except Exception:
        pass
    try:
        db.execute("ALTER TABLE nodes ADD COLUMN disk_limit_gb INTEGER DEFAULT 80")
    except Exception:
        pass
    for column, ddl in (
        ("enabled", "INTEGER DEFAULT 1"),
        ("accept_overflow", "INTEGER DEFAULT 1"),
        ("docker_enabled", "INTEGER DEFAULT 1"),
        ("plan_name", "TEXT DEFAULT 'Docker VPS'"),
        ("default_cpu", "INTEGER DEFAULT 4"),
        ("default_ram_mb", "INTEGER DEFAULT 4096"),
        ("default_disk_gb", "INTEGER DEFAULT 80"),
        ("disk_budget_gb", "INTEGER DEFAULT 6144"),
        ("extra_ports", "INTEGER DEFAULT 5"),
        ("min_free_disk_gb", "INTEGER DEFAULT 5"),
        ("notes", "TEXT DEFAULT ''"),
        ("policy_synced", "INTEGER DEFAULT 1"),
        ("policy_updated_at", "INTEGER DEFAULT 0"),
    ):
        try:
            db.execute(f"ALTER TABLE nodes ADD COLUMN {column} {ddl}")
        except Exception:
            pass
    db.commit()


def add_notification(db, message: str):
    db.execute(
        "INSERT INTO notifications(message, created_at) VALUES(?,?)",
        (message, int(time.time()))
    )
    db.commit()


# ---------------------------------------------------------------------------
# Bootstrap (runs on THIS machine after pairing to prepare it as a peer)
# ---------------------------------------------------------------------------

def _append_log(peer_url: str, line: str):
    with _bootstrap_lock:
        if peer_url not in _bootstrap_logs:
            _bootstrap_logs[peer_url] = []
        _bootstrap_logs[peer_url].append(line)


def get_bootstrap_logs(peer_url: str) -> list:
    with _bootstrap_lock:
        return list(_bootstrap_logs.get(peer_url, []))


def _run_bootstrap(peer_url: str, db_path: str):
    """
    Runs the three LXD setup commands needed to make this node ready to
    provision VPS containers.  Called as a daemon thread after pairing
    so the /api/node/pair response returns immediately.

    Commands (in order, matching what the user specified):
      1. lxd init --auto
      2. lxc image copy ubuntu:22.04 local: --alias ubuntu/22.04
      3. lxc storage create zfs-new zfs size=6144GB
    """
    steps = [
        ("lxd init --auto",
         ["lxd", "init", "--auto"]),
        ("lxc image copy ubuntu:22.04 local: --alias ubuntu/22.04",
         ["lxc", "image", "copy", "ubuntu:22.04", "local:",
          "--alias", "ubuntu/22.04"]),
        ("lxc storage create zfs-new zfs size=6144GB",
         ["lxc", "storage", "create", "zfs-new", "zfs", "size=6144GB"]),
    ]

    _append_log(peer_url, "[BOOTSTRAP] Starting LXD setup on this node...")

    for label, cmd in steps:
        _append_log(peer_url, f"[BOOTSTRAP] $ {label}")
        try:
            result = subprocess.run(
                cmd,
                capture_output=True, text=True, timeout=600
            )
            if result.stdout.strip():
                for line in result.stdout.strip().splitlines():
                    _append_log(peer_url, f"  {line}")
            if result.returncode != 0:
                err = result.stderr.strip() or "non-zero exit"
                _append_log(peer_url, f"[BOOTSTRAP] ERROR: {err}")
                # Continue anyway — storage pool may already exist etc.
            else:
                _append_log(peer_url, f"[BOOTSTRAP] ✓ Done.")
        except FileNotFoundError:
            _append_log(peer_url, f"[BOOTSTRAP] ERROR: command not found — is LXD installed?")
        except subprocess.TimeoutExpired:
            _append_log(peer_url, f"[BOOTSTRAP] ERROR: timed out after 600s")
        except Exception as e:
            _append_log(peer_url, f"[BOOTSTRAP] ERROR: {e}")

    _append_log(peer_url, "[BOOTSTRAP] Setup complete. Node is ready to provision VPSes.")

    # Mark bootstrapped in DB
    import sqlite3
    try:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute(
            "UPDATE nodes SET bootstrapped=1 WHERE url=?", (peer_url.rstrip("/"),)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        _append_log(peer_url, f"[BOOTSTRAP] DB update failed: {e}")


def trigger_bootstrap(peer_url: str, db_path: str = "panel.db"):
    """Kicks off the LXD bootstrap in a daemon thread."""
    t = threading.Thread(
        target=_run_bootstrap, args=(peer_url, db_path), daemon=True
    )
    t.start()


# ---------------------------------------------------------------------------
# Pairing
# ---------------------------------------------------------------------------

def pair_with_node(db, remote_url: str, remote_code: str):
    """
    This node initiates pairing with remote_url.
    POST /api/node/pair  Authorization: <remote_code>  body: {"my_url": "..."}

    On success:
      - Stores remote_url + shared_secret locally.
      - Fires bootstrap thread to prepare THIS node as a mesh peer.
    """
    remote_url = remote_url.rstrip("/")
    my_url = get_node_url()

    if not my_url:
        return False, (
            "This node's public URL hasn't been detected yet. "
            "Make sure the panel is receiving real HTTP traffic, "
            "or set NODE_PUBLIC_URL environment variable."
        )

    try:
        resp = requests.post(
            f"{remote_url}/api/node/pair",
            json={"my_url": my_url},
            headers={"Authorization": remote_code},
            timeout=_MESH_TIMEOUT,
        )
    except Exception as e:
        return False, f"Could not reach {remote_url}: {e}"

    if resp.status_code != 200:
        try:
            err = resp.json().get("error", resp.text[:200])
        except Exception:
            err = resp.text[:200]
        return False, f"Pairing rejected: {err}"

    data = resp.json()
    shared_secret = data.get("shared_secret")
    if not shared_secret:
        return False, "Remote node accepted pairing but returned no shared secret."

    db.execute(
        "INSERT INTO nodes(url, shared_secret, connected_at, bootstrapped) VALUES(?,?,?,0) "
        "ON CONFLICT(url) DO UPDATE SET shared_secret=excluded.shared_secret, "
        "connected_at=excluded.connected_at, bootstrapped=0",
        (remote_url, shared_secret, int(time.time()))
    )
    add_notification(db, f"Node paired: {remote_url}")
    db.commit()

    # Pull the peer's plan so the fleet view is accurate immediately.
    ok, policy = fetch_peer_policy(remote_url, shared_secret)
    if ok:
        row = db.execute("SELECT id FROM nodes WHERE url=?", (remote_url,)).fetchone()
        if row:
            update_peer_policy(db, row["id"], policy, synced=True)

    # Bootstrap THIS node in background so it's ready to receive overflow VPSes
    trigger_bootstrap(remote_url)

    return True, f"Connected to {remote_url}. LXD bootstrap running in background."


def accept_pairing(db, submitted_code: str, requester_url: str):
    """
    Called when another node POSTs /api/node/pair to US.
    Validates 8-digit code, stores peer, returns shared_secret.
    Also triggers bootstrap on the requester (they handle it themselves after this).
    """
    if submitted_code != NODE_CODE:
        return False, "Incorrect node code."
    if not requester_url:
        return False, "Missing my_url in request body."

    shared_secret = secrets.token_hex(32)
    db.execute(
        "INSERT INTO nodes(url, shared_secret, connected_at, bootstrapped) VALUES(?,?,?,0) "
        "ON CONFLICT(url) DO UPDATE SET shared_secret=excluded.shared_secret, "
        "connected_at=excluded.connected_at",
        (requester_url.rstrip("/"), shared_secret, int(time.time()))
    )
    add_notification(db, f"Node paired: {requester_url.rstrip('/')}")
    db.commit()
    return True, shared_secret


def verify_peer_secret(db, peer_url: str, secret: str) -> bool:
    if not peer_url or not secret:
        return False
    row = db.execute(
        "SELECT shared_secret FROM nodes WHERE url=?", (peer_url.rstrip("/"),)
    ).fetchone()
    return bool(row and row["shared_secret"] == secret)


# ---------------------------------------------------------------------------
# Overflow VPS creation on peer node
# ---------------------------------------------------------------------------

def create_vps_on_peer(peer_url: str, shared_secret: str, my_url: str,
                        username: str, cpu: int, ram_mb: int, disk_gb: int) -> dict:
    """
    Asks a peer node to create a VPS on our behalf (overflow routing).
    POST /api/node/create_vps   Authorization: <shared_secret>
    Returns {"container_id": "...", "ssh_url": "..."} or {"error": "..."}.
    """
    try:
        resp = requests.post(
            f"{peer_url}/api/node/create_vps",
            json={
                "username":   username,
                "cpu":        cpu,
                "ram_mb":     ram_mb,
                "disk_gb":    disk_gb,
                "origin_url": my_url,
            },
            headers={
                "X-Node-Url":    my_url,
                "Authorization": shared_secret,
            },
            timeout=300,  # VPS creation can take a while
        )
        if resp.status_code == 200:
            return resp.json()
        try:
            return {"error": resp.json().get("error", resp.text[:200])}
        except Exception:
            return {"error": resp.text[:200]}
    except Exception as e:
        return {"error": str(e)}


def get_peer_for_overflow(db) -> tuple:
    """
    Returns (url, shared_secret) of the least-loaded online peer that accepts
    new work.  Each node advertises its own capacity and opt-in flag, so one
    node can be full or disabled without affecting the rest of the fleet.
    """
    cutoff = int(time.time()) - 120
    try:
        row = db.execute(
            "SELECT url, shared_secret FROM nodes "
            "WHERE last_seen > ? AND COALESCE(enabled,1)=1 "
            "AND COALESCE(accept_overflow,1)=1 AND vps_count < COALESCE(max_vps, ?) "
            "ORDER BY vps_count ASC LIMIT 1",
            (cutoff, get_max_vps_per_node())
        ).fetchone()
    except sqlite3.Error:
        # Database predates the policy columns; fall back to the old query.
        try:
            row = db.execute(
                "SELECT url, shared_secret FROM nodes "
                "WHERE last_seen > ? AND vps_count < ? "
                "ORDER BY vps_count ASC LIMIT 1",
                (cutoff, get_max_vps_per_node())
            ).fetchone()
        except sqlite3.Error:
            row = None
    if row:
        return row["url"], row["shared_secret"]
    return None, None


# ---------------------------------------------------------------------------
# IP dedup across mesh
# ---------------------------------------------------------------------------

def check_ip_across_mesh(db, ip: str):
    my_url = get_node_url()
    for node in list_nodes(db):
        try:
            resp = requests.post(
                f"{node['url']}/api/node/check_ip",
                json={"ip": ip},
                headers={
                    "X-Node-Url":    my_url,
                    "Authorization": node["shared_secret"],
                },
                timeout=5,
            )
            if resp.status_code == 200 and resp.json().get("has_vps"):
                return True, node["url"]
        except Exception as e:
            print(f"[MESH] check_ip → {node['url']} failed (fail-open): {e}")
    return False, None


# ---------------------------------------------------------------------------
# Node listing + stats
# ---------------------------------------------------------------------------

def list_nodes(db):
    try:
        return db.execute("SELECT * FROM nodes ORDER BY vps_count ASC").fetchall()
    except sqlite3.Error:
        return []


def push_stats_to_peers(db, vps_count: int, cpu_cores: int, ram_mb: int, disk_gb: int):
    my_url = get_node_url()
    if not my_url:
        return
    payload = {
        "vps_count": vps_count,
        "cpu_cores": cpu_cores,
        "ram_mb":    ram_mb,
        "disk_gb":   disk_gb,
        "policy":    get_local_policy(db),
    }
    for node in list_nodes(db):
        try:
            requests.post(
                f"{node['url']}/api/node/stats",
                json=payload,
                headers={
                    "X-Node-Url":    my_url,
                    "Authorization": node["shared_secret"],
                },
                timeout=5,
            )
        except Exception:
            pass


def update_peer_stats(db, peer_url: str, vps_count: int,
                      cpu_cores: int, ram_mb: int, disk_gb: int,
                      policy: dict = None):
    db.execute(
        "UPDATE nodes SET last_seen=?, vps_count=?, cpu_cores=?, ram_mb=?, disk_gb=? "
        "WHERE url=?",
        (int(time.time()), vps_count, cpu_cores, ram_mb, disk_gb, peer_url.rstrip("/"))
    )
    if isinstance(policy, dict):
        row = db.execute("SELECT * FROM nodes WHERE url=?",
                         (peer_url.rstrip("/"),)).fetchone()
        if row:
            reported = node_policy.sanitize(policy)
            desired = peer_policy(row)
            # If the admin pushed a plan that the peer has not acknowledged
            # yet, keep the desired copy until the peer reports the same
            # values.  This prevents a stats poll from silently discarding an
            # offline edit.
            if _row_get(row, "policy_synced", 1) or reported == desired:
                update_peer_policy(db, row["id"], reported, synced=True)
    db.commit()
