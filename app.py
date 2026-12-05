"""
DeupGaming Free Panel — app.py
Shared-IP VPS hosting: each container gets a dedicated SSH port + 5 extra
ports via iptables DNAT. sshx still runs as the browser terminal.
Users can self-register and create one VPS. No port forwarding UI needed —
ports are assigned automatically and shown on the dashboard.
"""

import os, sqlite3, time, secrets, threading, base64, datetime, hmac, json
from datetime import timedelta
from flask import (Flask, request, render_template, redirect, url_for,
                   jsonify, session, Response, stream_with_context, flash, abort)
from flask_login import (LoginManager, UserMixin, login_user, logout_user,
                         login_required, current_user)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

from vps import (
    create_vps_container, destroy_vps, suspend_vps, unsuspend_vps,
    get_container_stats, build_logs_stream,
    can_create_vps, can_allocate_disk,
    get_host_capacity, start_vps, stop_vps, reinstall_vps,
    sync_status, get_vps_status, list_files, read_file_b64, write_file_b64,
    delete_file, create_directory, exec_command,
    get_free_vps_cpu, get_free_vps_ram, get_free_vps_disk,
    kvm_available, set_kvm_enabled,
    get_root_password, reset_root_password,
    get_max_vps_per_node, generate_password, get_vps_specs,
    update_vps_resources, is_provisioning_enabled, get_local_plan,
    get_vps_plan,
)
from monitor import start_monitor
import queue_manager as queue
import node_mesh
import ip_intel
import nat
import sshx_manager as sshx
import discord_integration as discord_mod
import youtube_integration as youtube_mod
import themes as theme_engine

DB = "panel.db"

app = Flask(__name__)
# Only trust X-Forwarded-* when the operator explicitly says the panel sits
# behind a proxy.  Trusting it by default lets any client spoof its IP and
# bypass IP-based checks / poison audit logs.
if os.environ.get("TRUST_PROXY", "0") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

SECRET_KEY_FILE = "secret.key"
if os.environ.get("FLASK_SECRET_KEY"):
    app.secret_key = os.environ["FLASK_SECRET_KEY"]
elif os.path.exists(SECRET_KEY_FILE):
    app.secret_key = open(SECRET_KEY_FILE).read().strip()
else:
    _key = secrets.token_hex(32)
    open(SECRET_KEY_FILE, "w").write(_key)
    app.secret_key = _key

app.config["REMEMBER_COOKIE_DURATION"] = timedelta(days=30)
login_manager = LoginManager(app)
login_manager.login_view = "login"

# ── CSRF protection ──────────────────────────────────────────────────────────
_CSRF_TOKEN_KEY = "_csrf_token"
_CSRF_EXEMPT_PATHS = {"/api/node/pair", "/api/node/stats",
                      "/api/node/policy", "/api/node/create_vps"}

def _generate_csrf_token() -> str:
    if _CSRF_TOKEN_KEY not in session:
        session[_CSRF_TOKEN_KEY] = secrets.token_hex(32)
    return session[_CSRF_TOKEN_KEY]

def _validate_csrf_token() -> bool:
    path = request.path
    if path in _CSRF_EXEMPT_PATHS:
        return True
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return True
    token = session.get(_CSRF_TOKEN_KEY)
    if not token:
        return False
    submitted = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRF-Token")
        or request.headers.get("X-XSRF-Token")
    )
    if not submitted:
        return False
    return hmac.compare_digest(submitted, token)

@app.before_request
def _csrf_protect():
    if not _validate_csrf_token():
        if request.is_json or request.headers.get("Accept", "").startswith("application/json"):
            return jsonify({"error": "CSRF token missing or invalid"}), 403
        abort(403, description="CSRF token missing or invalid")

app.jinja_env.globals["csrf_token"] = _generate_csrf_token

# ── Rate limiting (in-memory) ────────────────────────────────────────────────
_RATE_LIMIT_WINDOW = 60
_RATE_LIMIT_MAX = 20
_rate_limit_store: dict = {}

def _is_rate_limited(identifier: str) -> bool:
    now = time.time()
    window_start = now - _RATE_LIMIT_WINDOW
    timestamps = _rate_limit_store.get(identifier, [])
    timestamps = [t for t in timestamps if t > window_start]
    if len(timestamps) >= _RATE_LIMIT_MAX:
        _rate_limit_store[identifier] = timestamps
        return True
    timestamps.append(now)
    _rate_limit_store[identifier] = timestamps
    return False

@app.before_request
def _rate_limit_protect():
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    if request.path in ("/login", "/register"):
        identifier = f"auth:{request.remote_addr}"
    else:
        identifier = f"api:{request.remote_addr}:{request.path}"
    if _is_rate_limited(identifier):
        if request.is_json or request.headers.get("Accept", "").startswith("application/json"):
            return jsonify({"error": "Rate limit exceeded. Try again later."}), 429
        abort(429, description="Rate limit exceeded. Try again later.")

# ── Audit logging ────────────────────────────────────────────────────────────
def _policy_form_data(form):
    """Normalise an HTML plan form.

    Unchecked checkboxes are absent from ``request.form``; without this helper
    unchecking a toggle would leave the previous value in place.
    """
    data = dict(form)
    try:
        fields = node_mesh.node_policy.BOOL_FIELDS
    except Exception:
        fields = ("enabled", "accept_overflow", "docker_enabled")
    for field in fields:
        data[field] = 1 if form.get(field) else 0
    return data


def _audit_log(action: str, target: str = "", detail: str = ""):
    if not current_user.is_authenticated:
        return
    db = None
    try:
        db = get_db()
        db.execute(
            "INSERT INTO admin_audit(admin_id, action, target, created_at) VALUES(?,?,?,?)",
            (current_user.id, action, target, int(time.time())),
        )
        db.commit()
    except Exception:
        pass
    finally:
        if db is not None:
            try:
                db.close()
            except Exception:
                pass

# ── Constants ────────────────────────────────────────────────────────────────
ADMIN_MAX_RAM_GB    = 160
ADMIN_MAX_CPU_CORES = 32
ADMIN_MAX_DISK_GB   = 2000
_last_create_click: dict  = {}
_last_power_action: dict  = {}
CREATE_DEBOUNCE_SECONDS   = 10
POWER_DEBOUNCE_SECONDS    = 10
REINSTALL_DEBOUNCE_SECONDS = 60


# ── DB ────────────────────────────────────────────────────────────────────────

def _delete_user_link_rows(db, uid):
    """Remove social-link rows for a user being deleted.

    SQLite foreign_keys is OFF in this app, so the ON DELETE CASCADE on the
    discord_*/youtube_* tables does not fire. Delete them explicitly, otherwise
    orphaned discord_links rows block the same Discord ID from being re-linked.
    """
    for t in ("discord_links", "discord_membership", "discord_verification_history",
              "youtube_links", "youtube_subscription_status",
              "youtube_verification_history", "youtube_subscription_suspensions"):
        try:
            exists = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)
            ).fetchone()
            if not exists:
                continue
            cols = [c[1] for c in db.execute(f"PRAGMA table_info({t})").fetchall()]
            if "user_id" in cols:
                db.execute(f"DELETE FROM {t} WHERE user_id=?", (uid,))
        except Exception as e:
            print(f"[delete_user_links] {t}: {e}")


def get_db():
    # Keep helper modules pointed at the same database (tests and deployments
    # may override ``app.DB``).
    try:
        import vps as _vps_mod
        import node_policy as _policy_mod
        _vps_mod.DB = DB
        _policy_mod.DB = DB
        nat.DB = DB
    except Exception:
        pass
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    db = get_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        signup_ip TEXT NOT NULL,
        is_admin INTEGER DEFAULT 0,
        created_at INTEGER NOT NULL,
        recovery_code_hash TEXT,
        recovery_code_shown INTEGER DEFAULT 0,
        youtube_verified INTEGER DEFAULT 0,
        is_vpn_signup INTEGER DEFAULT 0,
        vpn_provider TEXT,
        is_suspended INTEGER DEFAULT 0,
        suspended_reason TEXT,
        suspended_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS banned_ips (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT UNIQUE NOT NULL,
        reason TEXT,
        created_at INTEGER NOT NULL,
        banned_by INTEGER
    );
    CREATE TABLE IF NOT EXISTS admin_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        admin_id INTEGER,
        action TEXT NOT NULL,
        target TEXT,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS vps (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        container_id TEXT NOT NULL,
        ssh_command TEXT,
        status TEXT DEFAULT 'creating',
        creator_ip TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        last_regen INTEGER DEFAULT 0,
        kvm_enabled INTEGER DEFAULT 0,
        node_id INTEGER DEFAULT 0,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS feedback (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        stars INTEGER NOT NULL,
        comment TEXT,
        created_at INTEGER NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS broadcast (
        id INTEGER PRIMARY KEY CHECK (id=1),
        message TEXT, active INTEGER DEFAULT 0, updated_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS panel_config (
        key TEXT PRIMARY KEY, value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS admin_prefs (
        user_id INTEGER PRIMARY KEY,
        theme_id TEXT DEFAULT 'midnight',
        density TEXT DEFAULT 'comfortable',
        sidebar_collapsed INTEGER DEFAULT 0,
        landing_section TEXT DEFAULT 'overview',
        dashboard_layout TEXT,
        updated_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS custom_themes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        config TEXT NOT NULL,
        created_at INTEGER NOT NULL
    );
    """)
    db.execute("INSERT OR IGNORE INTO broadcast(id,message,active,updated_at) VALUES(1,'',0,0)")
    for stmt in [
        "ALTER TABLE users ADD COLUMN is_vpn_signup INTEGER DEFAULT 0",
        "ALTER TABLE users ADD COLUMN vpn_provider TEXT",
        "ALTER TABLE users ADD COLUMN youtube_verified INTEGER DEFAULT 0",
        "ALTER TABLE vps ADD COLUMN node_id INTEGER DEFAULT 0",
        "ALTER TABLE vps ADD COLUMN kvm_enabled INTEGER DEFAULT 0",
        "ALTER TABLE users ADD COLUMN is_suspended INTEGER DEFAULT 0",
        "ALTER TABLE users ADD COLUMN suspended_reason TEXT",
        "ALTER TABLE users ADD COLUMN suspended_at INTEGER",
    ]:
        try: db.execute(stmt)
        except: pass
    db.commit()
    node_mesh.init_mesh_tables(db)
    nat.init_nat_tables(db)
    sshx.init_sshx_tables(db)
    discord_mod.init_discord_tables(db)
    import youtube_integration as youtube_mod
    youtube_mod.init_youtube_tables(db)
    db.close()


# ── Initial (owner) account ──────────────────────────────────────────────────

INITIAL_ADMIN_KEY = "initial_admin_id"

def get_initial_admin_id(db=None):
    """Return the id of the account created by first-run setup.

    Fresh installs record the id in panel_config.  Installs upgraded from an
    older version fall back to the oldest admin, which is the setup account.
    """
    close_db = db is None
    db = db or get_db()
    try:
        row = db.execute(
            "SELECT value FROM panel_config WHERE key=?", (INITIAL_ADMIN_KEY,)
        ).fetchone()
        if row:
            try:
                configured = int(row["value"])
            except (TypeError, ValueError):
                configured = None
            if configured is not None and db.execute(
                "SELECT 1 FROM users WHERE id=? AND is_admin=1", (configured,)
            ).fetchone():
                return configured
        row = db.execute(
            "SELECT id FROM users WHERE is_admin=1 ORDER BY id LIMIT 1"
        ).fetchone()
        return int(row["id"]) if row else None
    except sqlite3.Error:
        return None
    finally:
        if close_db:
            db.close()


def is_initial_admin():
    """True only for the original setup account (never for promoted admins)."""
    if not current_user.is_authenticated or not current_user.is_admin:
        return False
    return get_initial_admin_id() == current_user.id


# ── Auth ──────────────────────────────────────────────────────────────────────

class User(UserMixin):
    def __init__(self, row):
        self.id               = row["id"]
        self.username         = row["username"]
        self.is_admin         = bool(row["is_admin"])
        self.youtube_verified = bool(row["youtube_verified"] or 0)

@login_manager.user_loader
def load_user(uid):
    row = get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    return User(row) if row else None

def generate_recovery_code():
    return "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(6))


# ── UI preferences & themes ──────────────────────────────────────────────────

ADMIN_SECTIONS = [
    ("overview", "Overview"),
    ("vpses", "VPS Instances"),
    ("users", "Users"),
    ("bans", "IP Bans"),
    ("nat", "NAT / Ports"),
    ("grant", "Grant VPS"),
    ("config", "Panel Config"),
    ("broadcast", "Broadcast"),
]

DEFAULT_PREFS = {
    "theme_id": theme_engine.DEFAULT_THEME_ID,
    "density": "comfortable",
    "sidebar_collapsed": 0,
    "landing_section": "overview",
    "dashboard_layout": "",
}


def json_dumps_compact(value, pretty=False):
    return json.dumps(value, indent=2 if pretty else None,
                      separators=None if pretty else (",", ":"),
                      sort_keys=True)


def json_loads_safe(raw):
    try:
        return json.loads(raw) if raw else None
    except (TypeError, ValueError):
        return None


def _default_prefs(uid=None):
    prefs = dict(DEFAULT_PREFS)
    prefs["user_id"] = uid
    return prefs


def get_admin_prefs(uid=None):
    """Return this administrator's UI preferences, tolerating a missing table.

    Tests and older databases may not have ``admin_prefs`` yet; callers always
    get a complete, safe default so rendering never depends on migration order.
    """
    uid = uid if uid is not None else getattr(current_user, "id", None)
    prefs = _default_prefs(uid)
    if uid is None:
        return prefs
    try:
        db = get_db()
        row = db.execute("SELECT * FROM admin_prefs WHERE user_id=?", (uid,)).fetchone()
        db.close()
    except sqlite3.Error:
        return prefs
    if row:
        prefs.update({k: row[k] for k in row.keys() if k in prefs})
    if prefs.get("density") not in ("comfortable", "compact"):
        prefs["density"] = "comfortable"
    if prefs.get("landing_section") not in dict(ADMIN_SECTIONS):
        prefs["landing_section"] = "overview"
    return prefs


def save_admin_prefs(uid, **changes):
    uid = int(uid)
    prefs = get_admin_prefs(uid)
    prefs.update({k: v for k, v in changes.items() if k in DEFAULT_PREFS})
    if prefs.get("density") not in ("comfortable", "compact"):
        prefs["density"] = "comfortable"
    if prefs.get("landing_section") not in dict(ADMIN_SECTIONS):
        prefs["landing_section"] = "overview"
    try:
        db = get_db()
        db.execute(
            """INSERT INTO admin_prefs
                 (user_id, theme_id, density, sidebar_collapsed,
                  landing_section, dashboard_layout, updated_at)
               VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(user_id) DO UPDATE SET
                 theme_id=excluded.theme_id,
                 density=excluded.density,
                 sidebar_collapsed=excluded.sidebar_collapsed,
                 landing_section=excluded.landing_section,
                 dashboard_layout=excluded.dashboard_layout,
                 updated_at=excluded.updated_at""",
            (uid, prefs["theme_id"], prefs["density"],
             int(prefs["sidebar_collapsed"] or 0), prefs["landing_section"],
             prefs.get("dashboard_layout") or "", int(time.time())),
        )
        db.commit()
        db.close()
    except sqlite3.Error:
        return None
    return prefs


def list_custom_themes(uid=None):
    uid = uid if uid is not None else getattr(current_user, "id", None)
    if uid is None:
        return []
    try:
        db = get_db()
        rows = db.execute(
            "SELECT * FROM custom_themes WHERE owner_id=? ORDER BY name COLLATE NOCASE",
            (uid,),
        ).fetchall()
        db.close()
    except sqlite3.Error:
        return []
    return [dict(r) for r in rows]


def get_admin_theme(uid=None):
    """Resolve the administrator's saved theme, falling back to Midnight Dark."""
    prefs = get_admin_prefs(uid)
    return theme_engine.resolve_theme(prefs["theme_id"], list_custom_themes(uid))


def _require_admin():
    if not current_user.is_authenticated:
        abort(401)
    if not current_user.is_admin:
        abort(403)


# ── Template helpers ──────────────────────────────────────────────────────────

@app.template_filter("strftime")
def strftime_filter(ts):
    try: return datetime.datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M")
    except: return str(ts)


@app.template_filter("human_size")
def human_size_filter(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


@app.template_filter("status_class")
def status_class_filter(status):
    status = str(status or "").lower()
    if status in ("running", "active", "online", "ok"):
        return "badge-green"
    if status in ("failed", "suspended", "error", "offline", "banned"):
        return "badge-red"
    if status in ("creating", "queued", "pending", "starting"):
        return "badge-yellow"
    return "badge-grey"

@app.template_filter("parse_ssh_command")
def parse_ssh_command_filter(ssh_command):
    """Parse the stored SSH string.

    Legacy rows may still contain ``|||https://sshx.io/...``.  Those old links
    are bearer credentials for a permanent root shell and must NEVER be shown
    again.  SSHX is now issued only as a short-lived, authorized session.
    """
    if not ssh_command or ssh_command == "__terminal_only__":
        return (None, None)
    ssh_str = ssh_command.split("|||", 1)[0].strip()
    if ssh_str.startswith("ssh "):
        return (ssh_str, None)
    return (None, None)

@app.before_request
def detect_node_url():
    node_mesh.set_detected_url(f"{request.scheme}://{request.host}")

@app.context_processor
def inject_globals():
    try:
        db  = get_db()
        row = db.execute("SELECT message,active FROM broadcast WHERE id=1").fetchone()
        db.close()
    except sqlite3.Error:
        row = None
    is_authed = current_user.is_authenticated
    is_admin = getattr(current_user, "is_admin", False) if is_authed else False
    prefs = get_admin_prefs() if is_authed else _default_prefs()
    ui_theme = get_admin_theme() if is_authed else theme_engine.THEMES_BY_ID[theme_engine.DEFAULT_THEME_ID]
    customs = list_custom_themes() if is_authed else []
    choices = []
    for t in theme_engine.BUILTIN_THEMES:
        v = t["vars"]
        choices.append({
            "id": t["id"], "name": t["name"], "dark": t["dark"],
            "accent": v["accent"], "bg": v["bg"], "card": v["bg-1"],
        })
    for ct in customs:
        cfg = json_loads_safe(ct.get("config")) or {}
        v = cfg.get("vars") or {}
        choices.append({
            "id": f"custom-{ct['id']}", "name": ct["name"],
            "dark": bool(cfg.get("dark", True)),
            "accent": v.get("accent", "#888888"),
            "bg": v.get("bg", "#0a0e17"),
            "card": v.get("bg-1", "#0f1520"),
        })
    return dict(
        broadcast_message=(row["message"] if row and row["active"] and row["message"] else None),
        node_url=node_mesh.get_node_url(),
        node_code=(node_mesh.NODE_CODE if is_admin else None),
        kvm_available=kvm_available(),
        public_ip=nat.get_public_ip(),
        ui_prefs=prefs,
        ui_theme=ui_theme,
        current_theme_id=prefs.get("theme_id"),
        theme_css=theme_engine.theme_css(ui_theme),
        theme_is_dark=bool(ui_theme.get("dark", True)),
        admin_sections=ADMIN_SECTIONS,
        builtin_themes=theme_engine.BUILTIN_THEMES,
        custom_themes=customs,
        theme_choices=choices,
    )


# ── Public routes ─────────────────────────────────────────────────────────────

@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("admin" if current_user.is_admin else "dashboard"))
    return render_template("landing.html")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        u  = request.form.get("username","").strip()
        p  = request.form.get("password","")
        ip = request.remote_addr
        if not u or not p:
            return render_template("register.html", error="Fill both fields.")
        if len(p) < 6:
            return render_template("register.html", error="Password must be ≥6 characters.")
        db = get_db()
        if db.execute("SELECT 1 FROM banned_ips WHERE ip=?", (ip,)).fetchone():
            return render_template("register.html", error="This IP is banned.")
        if db.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
            return render_template("register.html", error="Username already taken.")
        is_vpn, vpn_label = ip_intel.is_vpn_or_proxy(ip)
        db.execute(
            "INSERT INTO users(username,password,signup_ip,created_at,is_vpn_signup,vpn_provider)"
            " VALUES(?,?,?,?,?,?)",
            (u, generate_password_hash(p), ip, int(time.time()), int(is_vpn), vpn_label)
        )
        db.commit()
        return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        u   = request.form.get("username","").strip()
        p   = request.form.get("password","")
        db  = get_db()
        ip  = request.remote_addr
        if db.execute("SELECT 1 FROM banned_ips WHERE ip=?", (ip,)).fetchone():
            return render_template("login.html", error="This IP is banned.")
        row = db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        if row and row["is_suspended"]:
            return render_template("login.html", error="Account suspended.")
        if row and check_password_hash(row["password"], p):
            login_user(User(row), remember=True)
            if not row["recovery_code_shown"]:
                code = generate_recovery_code()
                db.execute(
                    "UPDATE users SET recovery_code_hash=?, recovery_code_shown=1 WHERE id=?",
                    (generate_password_hash(code), row["id"])
                )
                db.commit()
                session["show_recovery_code"] = code
                return redirect(url_for("recovery_code_display"))
            return redirect(url_for("admin" if row["is_admin"] else "dashboard"))
        return render_template("login.html", error="Incorrect credentials.")
    return render_template("login.html")

@app.route("/recovery-code")
@login_required
def recovery_code_display():
    code = session.pop("show_recovery_code", None)
    if not code: return redirect(url_for("dashboard"))
    return render_template("recovery_code.html", code=code)

@app.route("/forgot-password", methods=["GET","POST"])
def forgot_password():
    if request.method == "POST":
        u    = request.form.get("username","").strip()
        code = request.form.get("code","").strip().upper()
        db   = get_db()
        row  = db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        if not row or not row["recovery_code_hash"] or \
                not check_password_hash(row["recovery_code_hash"], code):
            return render_template("forgot_password.html", error="No match.")
        session["reset_user_id"] = row["id"]
        return redirect(url_for("reset_password"))
    return render_template("forgot_password.html")

@app.route("/reset-password", methods=["GET","POST"])
def reset_password():
    uid = session.get("reset_user_id")
    if not uid: return redirect(url_for("forgot_password"))
    if request.method == "POST":
        pw = request.form.get("password","")
        if len(pw) < 6:
            return render_template("reset_password.html", error="Min 6 characters.")
        db = get_db()
        db.execute("UPDATE users SET password=? WHERE id=?", (generate_password_hash(pw), uid))
        db.commit(); session.pop("reset_user_id", None)
        return redirect(url_for("login"))
    return render_template("reset_password.html")

@app.route("/logout", methods=["GET","POST"])
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))

@app.route("/account/delete", methods=["GET","POST"])
@login_required
def delete_account():
    if request.method == "POST":
        code = request.form.get("code","").strip().upper()
        db   = get_db()
        row  = db.execute("SELECT * FROM users WHERE id=?", (current_user.id,)).fetchone()
        if not row or not row["recovery_code_hash"] or \
                not check_password_hash(row["recovery_code_hash"], code):
            return render_template("delete_account.html", error="Incorrect recovery code.")
        for v in db.execute("SELECT * FROM vps WHERE user_id=?", (current_user.id,)).fetchall():
            try:
                nat.deprovision_nat(db, v["id"])
                destroy_vps(v["container_id"])
            except Exception as e:
                print(f"[DELETE ACCOUNT] {e}")
        db.execute("DELETE FROM vps WHERE user_id=?",      (current_user.id,))
        db.execute("DELETE FROM feedback WHERE user_id=?",  (current_user.id,))
        _delete_user_link_rows(db, current_user.id)
        db.execute("DELETE FROM users WHERE id=?",          (current_user.id,))
        db.commit()
        logout_user()
        return redirect(url_for("login"))
    return render_template("delete_account.html")


# ── Dashboard ─────────────────────────────────────────────────────────────────

@app.route("/dashboard")
@login_required
def dashboard():
    db      = get_db()
    all_vps = db.execute(
        "SELECT * FROM vps WHERE user_id=? ORDER BY created_at ASC", (current_user.id,)
    ).fetchall()
    selected_id = request.args.get("vps_id", type=int)
    vps = None
    if selected_id:
        vps = next((v for v in all_vps if v["id"] == selected_id), None)
        if not vps and current_user.is_admin:
            vps = db.execute("SELECT * FROM vps WHERE id=?", (selected_id,)).fetchone()
            if vps:
                all_vps = [vps] + [x for x in all_vps if x["id"] != selected_id]
    if selected_id and not vps and not current_user.is_admin:
        flash("VPS not found"); return redirect(url_for("dashboard"))
    if not vps and all_vps:
        vps = all_vps[0]

    if vps and vps["status"] in ("running","stopped"):
        real = sync_status(vps["container_id"], vps["status"])
        if real != vps["status"]:
            db.execute("UPDATE vps SET status=? WHERE id=?", (real, vps["id"]))
            db.commit()
            vps = db.execute("SELECT * FROM vps WHERE id=?", (vps["id"],)).fetchone()
            # The sidebar renders all_vps, not just the selected row.  Refresh
            # it too, otherwise the header and the list can disagree.
            all_vps = db.execute(
                "SELECT * FROM vps WHERE user_id=? ORDER BY created_at ASC",
                (current_user.id,)
            ).fetchall()
            if current_user.is_admin and all(
                v["id"] != vps["id"] for v in all_vps
            ):
                all_vps = [vps] + list(all_vps)

    nat_info = nat.get_nat_rule(db, vps["id"]) if vps else None
    queue_pos = queue.get_position(vps["id"]) if vps and vps["status"] in ("queued","creating") else 0

    feedback_rows = db.execute(
        "SELECT feedback.*,users.username FROM feedback "
        "JOIN users ON users.id=feedback.user_id "
        "ORDER BY feedback.created_at DESC LIMIT 20"
    ).fetchall()

    # Show the selected VPS's recorded resources, not the global defaults for
    # newly created VPSes. Fall back to defaults before any VPS exists.
    specs = get_vps_specs(vps["container_id"]) if vps else None
    if specs:
        limits = {
            "cpu":  specs["cpu_cores"],
            "ram":  specs["ram_mb"] // 1024,
            "disk": specs["disk_gb"],
        }
    else:
        limits = {
            "cpu":  get_free_vps_cpu(),
            "ram":  get_free_vps_ram() // 1024,
            "disk": get_free_vps_disk(),
        }
    can_feedback = bool(vps and vps["status"] == "running" and vps["ssh_command"])

    root_password = None
    if vps and vps["status"] == "running" and vps["container_id"] not in ("pending", "pending-overflow", "overflow-failed"):
        root_password = get_root_password(vps["container_id"])

    sshx_sessions = [s for s in sshx.list_sessions(user_id=current_user.id)
                     if s.get("status") in ("starting", "active")]
    return render_template("dashboard.html",
        root_password=root_password,
        vps=vps, all_vps=all_vps,
        plan=(get_vps_plan(vps["container_id"]) if vps else get_local_plan()),
        node_plan=get_local_plan(),
        nat_info=nat_info,
        feedback_rows=feedback_rows,
        queue_pos=queue_pos, slot_seconds=queue.SLOT_SECONDS,
        can_feedback=can_feedback, limits=limits,
        public_ip=nat.get_public_ip(),
        sshx_enabled=sshx.is_globally_enabled(),
        sshx_contained=sshx.is_contained(),
        sshx_active_session=(next((s for s in sshx_sessions
                                   if vps and s.get("vps_id") == vps["id"]), None)),
    )


# ── VPS creation ──────────────────────────────────────────────────────────────

@app.route("/vps/create", methods=["POST"])
@login_required
def vps_create():
    db = get_db()
    ip = request.remote_addr

    user_row = db.execute("SELECT is_suspended, signup_ip FROM users WHERE id=?", (current_user.id,)).fetchone()
    if user_row and user_row["is_suspended"]:
        flash("Account suspended."); return redirect(url_for("dashboard"))
    if db.execute("SELECT 1 FROM banned_ips WHERE ip=?", (ip,)).fetchone() or \
       (user_row and db.execute("SELECT 1 FROM banned_ips WHERE ip=?", (user_row["signup_ip"],)).fetchone()):
        flash("This IP is banned."); return redirect(url_for("dashboard"))
    if db.execute("SELECT 1 FROM vps WHERE user_id=?", (current_user.id,)).fetchone():
        flash("You already have a VPS."); return redirect(url_for("dashboard"))
    # IP-based anti-abuse is optional: behind a NAT (shared hosting, Cloudflare
    # tunnel, corporate proxy) every user appears to come from one IP, so
    # enforcing it blocks everyone. Default off; set IP_ABUSE_CHECK_ENABLED=1
    # to re-enable for production single-IP-per-user deployments.
    if os.environ.get("IP_ABUSE_CHECK_ENABLED", "0") == "1":
        if db.execute("SELECT 1 FROM vps WHERE creator_ip=?", (ip,)).fetchone():
            flash("This IP already has a VPS."); return redirect(url_for("dashboard"))
        user_row = db.execute("SELECT signup_ip FROM users WHERE id=?", (current_user.id,)).fetchone()
        if db.execute("SELECT 1 FROM vps WHERE creator_ip=?", (user_row["signup_ip"],)).fetchone():
            flash("Your signup IP already has a VPS."); return redirect(url_for("dashboard"))

    is_vpn, vpn_label = ip_intel.is_vpn_or_proxy(ip)
    if is_vpn and os.environ.get("IP_INTEL_ENABLED", "0") == "1":
        flash(f"VPN/proxy detected ({vpn_label}) - disable it and try again."); return redirect(url_for("dashboard"))

    found_elsewhere, other_url = node_mesh.check_ip_across_mesh(db, ip)
    if found_elsewhere and os.environ.get("IP_ABUSE_CHECK_ENABLED", "0") == "1":
        flash(f"This IP already has a VPS on another node ({other_url})."); return redirect(url_for("dashboard"))

    # Discord membership eligibility check
    eligible, reason, missing = discord_mod.check_vps_eligibility(current_user.id)
    if not eligible:
        flash(f"VPS creation blocked: {reason}")
        return redirect(url_for("discord_page"))

    # YouTube subscription eligibility check
    yt_eligible, yt_reason = youtube_mod.check_vps_eligibility(current_user.id)
    if not yt_eligible:
        flash(f"VPS creation blocked: {yt_reason}")
        return redirect(url_for("youtube_page"))

    if not is_provisioning_enabled():
        flash("New VPS provisioning is paused on this node by the admin plan.")
        return redirect(url_for("dashboard"))

    allowed, current_count = can_create_vps()
    if not allowed:
        peer_url, peer_secret = node_mesh.get_peer_for_overflow(db)
        if peer_url and peer_secret:
            now = int(time.time())
            cur = db.execute(
                "INSERT INTO vps(user_id,container_id,creator_ip,created_at,status,node_id)"
                " VALUES(?,?,?,?,'creating',1)",
                (current_user.id, "pending-overflow", ip, now)
            )
            db.commit()
            vps_id = cur.lastrowid
            threading.Thread(target=_overflow_build_worker,
                             args=(vps_id, current_user.id, ip, peer_url, peer_secret),
                             daemon=True).start()
            flash(f"Node full — VPS being created on {peer_url}.")
            return redirect(url_for("vps_view", vps_id=vps_id))
        flash("Node full and no peer nodes available. Try again later."); return redirect(url_for("dashboard"))

    disk_ok, disk_alloc, disk_budget, disk_msg = can_allocate_disk(get_free_vps_disk())
    if not disk_ok:
        flash(disk_msg or f"Disk budget reached ({disk_alloc}/{disk_budget}GB)."); return redirect(url_for("dashboard"))

    now        = int(time.time())
    last_click = _last_create_click.get(ip, 0)
    if now - last_click < CREATE_DEBOUNCE_SECONDS:
        flash("Please wait a few seconds before retrying."); return redirect(url_for("dashboard"))
    _last_create_click[ip] = now

    cur    = db.execute(
        "INSERT INTO vps(user_id,container_id,creator_ip,created_at,status) VALUES(?,?,?,?,?)",
        (current_user.id, "pending", ip, now, "queued")
    )
    db.commit()
    vps_id = cur.lastrowid
    queue.enqueue(current_user.id, vps_id)
    return redirect(url_for("vps_view", vps_id=vps_id))


def _overflow_build_worker(vps_id, user_id, ip, peer_url, peer_secret):
    result = node_mesh.create_vps_on_peer(
        peer_url=peer_url, shared_secret=peer_secret,
        my_url=node_mesh.get_node_url(),
        username=f"vps-{user_id}",
        cpu=get_free_vps_cpu(), ram_mb=get_free_vps_ram(), disk_gb=get_free_vps_disk(),
    )
    db = get_db()
    if "error" in result:
        db.execute("UPDATE vps SET status='failed',ssh_command=?,container_id='overflow-failed' WHERE id=?",
                   (result["error"], vps_id))
    else:
        db.execute("UPDATE vps SET status='running',container_id=?,ssh_command=? WHERE id=?",
                   (result.get("container_id","overflow"), result.get("ssh_url",""), vps_id))
    db.commit(); db.close()


def _settle_vps_state(container_id: str) -> str:
    """Return the real power state after a build, starting sshd if needed."""
    try:
        state = get_vps_status(container_id).get("status")
        if state == "running":
            return "running"
        result = start_vps(container_id)
        return "running" if not result.get("error") else "stopped"
    except Exception as e:
        print(f"[BUILD] state check failed for {container_id}: {e}")
        return "stopped"


def _build_vps(vps_id: int, user_id: int):
    """Queue worker — builds container then provisions NAT."""
    db = get_db()
    db.execute("UPDATE vps SET status='creating' WHERE id=?", (vps_id,))
    db.commit(); db.close()
    try:
        cid, ssh = create_vps_container(f"vps-{user_id}")
        # Provision NAT
        db = get_db()
        try:
            nat_info = nat.provision_nat(db, vps_id, cid)
            public_ip = nat_info["public_ip"]
            ssh_port  = nat_info["ssh_port"]
            extra     = nat_info["extra_ports"]
            # Build the SSH connection string shown to users
            ssh_str   = f"ssh root@{public_ip} -p {ssh_port}"
            # Append sshx URL if we got one
            if ssh and ssh != "__terminal_only__":
                ssh_str = f"{ssh_str}|||{ssh}"
        except Exception as e:
            print(f"[BUILD] NAT provision failed: {e} — VPS still created, using sshx only")
            ssh_str = ssh or "__terminal_only__"
            db = get_db()

        db.execute(
            "UPDATE vps SET container_id=?,ssh_command=?,status=? WHERE id=?",
            (cid, ssh_str, _settle_vps_state(cid), vps_id)
        )
        db.commit(); db.close()
    except Exception as e:
        db = get_db()
        db.execute("UPDATE vps SET status='failed',ssh_command=? WHERE id=?", (str(e), vps_id))
        db.commit(); db.close()


def _build_vps_custom(vps_id, user_id, cpu, ram_mb, disk_gb, kvm=False):
    db = get_db()
    db.execute("UPDATE vps SET status='creating' WHERE id=?", (vps_id,))
    db.commit(); db.close()
    try:
        cid, ssh = create_vps_container(
            f"vps-{user_id}", cpu_limit=cpu, ram_limit_mb=ram_mb,
            disk_limit_gb=disk_gb, kvm_enabled=kvm
        )
        db = get_db()
        try:
            nat_info = nat.provision_nat(db, vps_id, cid)
            ssh_port = nat_info["ssh_port"]
            public_ip = nat_info["public_ip"]
            ssh_str = f"ssh root@{public_ip} -p {ssh_port}"
            if ssh and ssh != "__terminal_only__":
                ssh_str = f"{ssh_str}|||{ssh}"
        except Exception as e:
            print(f"[BUILD_CUSTOM] NAT failed: {e}")
            ssh_str = ssh or "__terminal_only__"
            db = get_db()
        db.execute(
            "UPDATE vps SET container_id=?,ssh_command=?,status=?,kvm_enabled=? WHERE id=?",
            (cid, ssh_str, _settle_vps_state(cid), int(kvm), vps_id)
        )
        db.commit(); db.close()
    except Exception as e:
        db = get_db()
        db.execute("UPDATE vps SET status='failed',ssh_command=? WHERE id=?", (str(e), vps_id))
        db.commit(); db.close()


# ── VPS helpers ───────────────────────────────────────────────────────────────

def _parse_ssh_command(ssh_command: str) -> tuple:
    """Returns (ssh_str, sshx_url) from the stored ssh_command field."""
    if not ssh_command or ssh_command == "__terminal_only__":
        return None, None
    if "|||" in ssh_command:
        parts = ssh_command.split("|||", 1)
        return parts[0].strip(), parts[1].strip()
    if ssh_command.startswith("ssh "):
        return ssh_command, None
    return None, ssh_command


@app.route("/vps/<int:vps_id>")
@login_required
def vps_view(vps_id):
    db  = get_db()
    vps = db.execute("SELECT * FROM vps WHERE id=?", (vps_id,)).fetchone()
    if not vps or (vps["user_id"] != current_user.id and not current_user.is_admin):
        return "Not found", 404
    queue_pos = queue.get_position(vps_id) if vps["status"] in ("queued","creating") else 0
    return render_template("vps_view.html", vps=vps, queue_pos=queue_pos,
                           slot_seconds=queue.SLOT_SECONDS)

@app.route("/vps/<int:vps_id>/queue_status")
@login_required
def vps_queue_status(vps_id):
    db  = get_db()
    vps = db.execute("SELECT * FROM vps WHERE id=?", (vps_id,)).fetchone()
    if not vps or (vps["user_id"] != current_user.id and not current_user.is_admin):
        return jsonify({"error":"no"}), 404
    return jsonify({"status":vps["status"],"position":queue.get_position(vps_id),
                    "ssh_command":vps["ssh_command"]})

@app.route("/vps/<int:vps_id>/logs")
@login_required
def vps_logs(vps_id):
    db  = get_db()
    vps = db.execute("SELECT * FROM vps WHERE id=?", (vps_id,)).fetchone()
    if not vps or (vps["user_id"] != current_user.id and not current_user.is_admin):
        return "not found", 404
    @stream_with_context
    def gen():
        cid, waited = vps["container_id"], 0
        while cid in ("pending","pending-overflow") and waited < 600:
            time.sleep(2); waited += 2
            row = get_db().execute("SELECT container_id,status FROM vps WHERE id=?", (vps_id,)).fetchone()
            if not row: yield "data: gone\n\n"; yield "data: [DONE]\n\n"; return
            cid = row["container_id"]
            if row["status"] == "failed": yield f"data: {cid}\n\n"; yield "data: [DONE]\n\n"; return
        for line in build_logs_stream(cid): yield f"data: {line}\n\n"
        yield "data: [DONE]\n\n"
    return Response(gen(), mimetype="text/event-stream")

@app.route("/vps/<int:vps_id>/stats")
@login_required
def vps_stats(vps_id):
    db  = get_db()
    vps = db.execute("SELECT * FROM vps WHERE id=?", (vps_id,)).fetchone()
    if not vps or (vps["user_id"] != current_user.id and not current_user.is_admin):
        return jsonify({"error":"no"}), 404
    if vps["status"] != "running":
        return jsonify({"error":"not running","status":vps["status"]})
    try: return jsonify(get_container_stats(vps["container_id"], vps["created_at"]))
    except Exception as e: return jsonify({"error":str(e)})

@app.route("/vps/<int:vps_id>/dismiss", methods=["POST"])
@login_required
def vps_dismiss(vps_id):
    db  = get_db()
    vps = db.execute("SELECT * FROM vps WHERE id=?", (vps_id,)).fetchone()
    if not vps or vps["user_id"] != current_user.id: return "not found", 404
    if vps["status"] != "failed": return "not failed", 400
    db.execute("DELETE FROM vps WHERE id=?", (vps_id,)); db.commit()
    return redirect(url_for("dashboard"))

@app.route("/vps/<int:vps_id>/delete", methods=["POST"])
@login_required
def vps_delete(vps_id):
    db = get_db()
    vps = db.execute("SELECT * FROM vps WHERE id=?", (vps_id,)).fetchone()
    if not vps or (vps["user_id"] != current_user.id and not current_user.is_admin):
        flash("Not found"); return redirect(url_for("dashboard"))
    # No terminal may outlive the VPS it was authorized for.
    sshx.revoke_all_sessions(vps_id=vps_id, actor_id=current_user.id,
                             reason="vps deleted")
    try:
        nat.deprovision_nat(db, vps_id)
    except Exception:
        pass
    try:
        destroy_vps(vps["container_id"])
    except Exception:
        pass
    db.execute("DELETE FROM vps WHERE id=?", (vps_id,))
    db.commit()
    flash("VPS deleted")
    return redirect(url_for("dashboard"))

@app.route("/vps/<int:vps_id>/regen_ssh", methods=["POST"])
@login_required
def regen_ssh(vps_id):
    """Legacy endpoint retained for bookmarks; it no longer creates links."""
    flash("Permanent SSHX links are disabled. Use 'Start secure session'.")
    return redirect(url_for("dashboard", vps_id=vps_id))


# ── SSHX secure sessions ──────────────────────────────────────────────────────

@app.route("/api/sshx/session", methods=["POST"])
@login_required
def sshx_session_create():
    """Issue a short-lived SSHX session for a VPS the user owns.

    The browser sends only a VPS id.  Host, port, credentials and target
    selection are resolved entirely on the backend from the database.
    """
    data = request.get_json(silent=True) or {}
    vps_id = data.get("vps_id")
    if not isinstance(vps_id, int):
        try:
            vps_id = int(vps_id)
        except (TypeError, ValueError):
            return jsonify({"error": "invalid VPS id"}), 400
    info, error = sshx.create_session(current_user.id, vps_id, request.remote_addr or "")
    if error:
        payload = {"error": error, "maintenance": sshx.is_contained(),
                   "can_retry": False}
        if sshx.is_contained() or "maintenance" in error:
            return jsonify(payload), 503
        if "limit" in error or "too many" in error:
            payload["can_retry"] = True
            return jsonify(payload), 429
        return jsonify(payload), 403
    return jsonify(info), 201


@app.route("/api/sshx/session/<session_id>", methods=["GET"])
@login_required
def sshx_session_status(session_id):
    row = sshx.get_session(session_id, current_user.id, current_user.is_admin)
    if not row:
        return jsonify({"error": "not found"}), 404
    # An owner polling status keeps the session alive.  Admins inspecting do
    # not count as activity, so an unattended session still expires.
    if not current_user.is_admin:
        sshx.touch_session(session_id, current_user.id)
        row = sshx.get_session(session_id, current_user.id) or row
    return jsonify({
        "id": row["id"],
        "vps_id": row["vps_id"],
        "status": row["status"],
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "last_seen": row["last_seen"],
        "maintenance": sshx.is_contained(),
        "authorized": sshx.session_still_active(session_id) if row["status"] in ("starting", "active") else False,
    })


@app.route("/api/sshx/session/<session_id>/revoke", methods=["POST"])
@login_required
def sshx_session_revoke(session_id):
    ok = sshx.revoke_session(
        session_id, actor_id=current_user.id, reason="user revoke",
        user_id=current_user.id, is_admin=current_user.is_admin,
    )
    if not ok:
        return jsonify({"error": "not found or forbidden"}), 404
    return jsonify({"ok": True})

@app.route("/vps/<int:vps_id>/power/<action>", methods=["POST"])
@login_required
def vps_power(vps_id, action):
    if action not in ("start","stop","reinstall"): return "bad action", 400
    db  = get_db()
    vps = db.execute("SELECT * FROM vps WHERE id=?", (vps_id,)).fetchone()
    if not vps or (vps["user_id"] != current_user.id and not current_user.is_admin):
        flash("Not found"); return redirect(url_for("dashboard"))
    debounce = REINSTALL_DEBOUNCE_SECONDS if action == "reinstall" else POWER_DEBOUNCE_SECONDS
    if time.time() - _last_power_action.get(vps_id, 0) < debounce:
        flash("Please wait before retrying."); return redirect(url_for("dashboard", vps_id=vps_id))
    _last_power_action[vps_id] = time.time()
    if action == "start":
        result = start_vps(vps["container_id"])
        if result.get("error"):
            # Never claim success when the backend did not actually start.
            db.execute("UPDATE vps SET status='stopped' WHERE id=?", (vps_id,))
            db.commit()
            flash(f"VPS did not start: {result['error']}")
        else:
            db.execute("UPDATE vps SET status='running' WHERE id=?", (vps_id,))
            db.commit()
            # Reapply NAT rules (container IP may have changed)
            try:
                nat.refresh_nat_rules(db, vps_id, wait_tries=10)
            except Exception as e:
                print(f"[NAT] refresh on start failed: {e}")
            flash("VPS started")
    elif action == "stop":
        stop_vps(vps["container_id"])
        real = get_vps_status(vps["container_id"]).get("status")
        db.execute("UPDATE vps SET status=? WHERE id=?",
                   ("stopped" if real in ("stopped", "not_found") else real, vps_id))
        db.commit()
        flash("VPS stopped" if real in ("stopped", "not_found")
              else f"VPS did not stop cleanly ({real})")
    elif action == "reinstall":
        db.execute("UPDATE vps SET status='creating',ssh_command=NULL WHERE id=?", (vps_id,)); db.commit()
        kvm = bool(vps["kvm_enabled"]) if "kvm_enabled" in vps.keys() else False
        threading.Thread(target=_reinstall_worker,
                         args=(vps_id, vps["container_id"], f"vps-{vps['user_id']}", kvm),
                         daemon=True).start()
        flash("Reinstalling…")
    return redirect(url_for("dashboard", vps_id=vps_id))

def _reinstall_worker(vps_id, old_cid, username, kvm=False):
    db = get_db()
    try:
        # Remove old NAT rules first
        nat.deprovision_nat(db, vps_id)
    except Exception as e:
        print(f"[REINSTALL] NAT deprovision: {e}")
    db.close()
    try:
        from vps import reinstall_vps
        new_cid, new_ssh = reinstall_vps(old_cid, username, kvm_enabled=kvm)
        db = get_db()
        try:
            nat_info = nat.provision_nat(db, vps_id, new_cid)
            ssh_str  = f"ssh root@{nat_info['public_ip']} -p {nat_info['ssh_port']}"
            if new_ssh and new_ssh != "__terminal_only__":
                ssh_str = f"{ssh_str}|||{new_ssh}"
        except Exception as e:
            print(f"[REINSTALL] NAT provision: {e}")
            ssh_str = new_ssh or "__terminal_only__"
            db = get_db()
        db.execute(
            "UPDATE vps SET container_id=?,ssh_command=?,status='running',kvm_enabled=? WHERE id=?",
            (new_cid, ssh_str, int(kvm), vps_id)
        )
        db.commit(); db.close()
    except Exception as e:
        db = get_db()
        db.execute("UPDATE vps SET status='failed',ssh_command=? WHERE id=?", (str(e), vps_id))
        db.commit(); db.close()


# ── Terminal ──────────────────────────────────────────────────────────────────

@app.route("/vps/<int:vps_id>/terminal/exec", methods=["POST"])
@login_required
def terminal_exec(vps_id):
    db  = get_db()
    vps = db.execute("SELECT * FROM vps WHERE id=?", (vps_id,)).fetchone()
    if not vps or (vps["user_id"] != current_user.id and not current_user.is_admin):
        return jsonify({"error":"not found"}), 404
    if vps["status"] != "running":
        return jsonify({"error":"VPS not running"}), 400
    data = request.get_json(silent=True) or {}
    cmd  = data.get("cmd","").strip()
    if not cmd: return jsonify({"error":"no command"}), 400
    blocked = ["rm -rf /","mkfs","> /dev/sda","dd if="]
    if any(b in cmd for b in blocked):
        return jsonify({"output":"Blocked.","exit_code":1})
    try: return jsonify(exec_command(vps["container_id"], cmd))
    except Exception as e: return jsonify({"error":str(e)}), 500


# ── File manager ──────────────────────────────────────────────────────────────

def _owned_vps(vps_id):
    db  = get_db()
    vps = db.execute("SELECT * FROM vps WHERE id=?", (vps_id,)).fetchone()
    if not vps or (vps["user_id"] != current_user.id and not current_user.is_admin): return None
    return vps

@app.route("/vps/<int:vps_id>/files")
@login_required
def file_manager(vps_id):
    vps = _owned_vps(vps_id)
    if not vps: abort(404)
    if vps["status"] != "running": flash("VPS must be running"); return redirect(url_for("dashboard"))
    path = request.args.get("path","/root")
    try: entries = list_files(vps["container_id"], path)
    except Exception as e: entries=[]; flash(str(e))
    return render_template("file_manager.html", vps=vps, path=path, entries=entries)

@app.route("/vps/<int:vps_id>/files/download")
@login_required
def file_download(vps_id):
    vps = _owned_vps(vps_id)
    if not vps: abort(404)
    path = request.args.get("path","")
    if not path: return "No path", 400
    try:
        raw = base64.b64decode(read_file_b64(vps["container_id"], path))
        fn  = path.split("/")[-1] or "file"
        return Response(raw, mimetype="application/octet-stream",
                        headers={"Content-Disposition":f'attachment; filename="{fn}"'})
    except Exception as e: return str(e), 500

@app.route("/vps/<int:vps_id>/files/upload", methods=["POST"])
@login_required
def file_upload(vps_id):
    vps  = _owned_vps(vps_id)
    if not vps: abort(404)
    dest = request.form.get("path","/root")
    f    = request.files.get("file")
    if not f or not f.filename: flash("No file"); return redirect(url_for("file_manager",vps_id=vps_id,path=dest))
    fn   = f.filename.replace(" ","_")
    b64  = base64.b64encode(f.read()).decode()
    try: write_file_b64(vps["container_id"], dest.rstrip("/")+"/"+fn, b64); flash(f"Uploaded {fn}")
    except Exception as e: flash(f"Failed: {e}")
    return redirect(url_for("file_manager",vps_id=vps_id,path=dest))

@app.route("/vps/<int:vps_id>/files/delete", methods=["POST"])
@login_required
def file_delete(vps_id):
    vps  = _owned_vps(vps_id)
    if not vps: abort(404)
    path = request.form.get("path",""); back = request.form.get("back","/root")
    try: delete_file(vps["container_id"], path); flash(f"Deleted")
    except Exception as e: flash(f"Failed: {e}")
    return redirect(url_for("file_manager",vps_id=vps_id,path=back))

@app.route("/vps/<int:vps_id>/files/mkdir", methods=["POST"])
@login_required
def file_mkdir(vps_id):
    vps  = _owned_vps(vps_id)
    if not vps: abort(404)
    base = request.form.get("base","/root"); name = request.form.get("name","").strip()
    if not name: flash("Name required"); return redirect(url_for("file_manager",vps_id=vps_id,path=base))
    try: create_directory(vps["container_id"], base.rstrip("/")+"/"+name); flash("Created")
    except Exception as e: flash(f"Failed: {e}")
    return redirect(url_for("file_manager",vps_id=vps_id,path=base))


# ── Feedback ──────────────────────────────────────────────────────────────────

@app.route("/vps/<int:vps_id>/reset_password", methods=["POST"])
@login_required
def vps_reset_password(vps_id):
    vps = _owned_vps(vps_id)
    if not vps:
        abort(404)
    if vps["status"] != "running":
        flash("VPS must be running")
        return redirect(url_for("dashboard", vps_id=vps_id))
    try:
        reset_root_password(vps["container_id"])
        flash("Root password reset")
    except Exception as e:
        flash(f"Failed: {e}")
    return redirect(url_for("dashboard", vps_id=vps_id))


@app.route("/feedback", methods=["POST"])
@login_required
def submit_feedback():
    db  = get_db()
    vps = db.execute(
        "SELECT 1 FROM vps WHERE user_id=? AND status='running'", (current_user.id,)
    ).fetchone()
    if not vps: return "Need a running VPS", 403
    try: stars = int(request.form.get("stars",0))
    except: stars = 0
    if not (1 <= stars <= 5): return "Stars must be 1–5", 400
    comment = request.form.get("comment","").strip()[:500]
    db.execute("INSERT INTO feedback(user_id,stars,comment,created_at) VALUES(?,?,?,?)",
               (current_user.id, stars, comment, int(time.time())))
    db.commit()
    return redirect(url_for("dashboard"))


# ── Admin ─────────────────────────────────────────────────────────────────────

@app.route("/admin")
@login_required
def admin():
    if not current_user.is_admin: return "Forbidden", 403
    db    = get_db()
    vpses = db.execute(
        "SELECT vps.*,users.username FROM vps JOIN users ON users.id=vps.user_id"
    ).fetchall()
    users = db.execute(
        "SELECT id,username,signup_ip,is_admin,created_at,is_vpn_signup,vpn_provider,is_suspended,suspended_reason FROM users"
    ).fetchall()
    bc    = db.execute("SELECT message,active FROM broadcast WHERE id=1").fetchone()
    host  = get_host_capacity()
    cfg   = {r["key"]:r["value"] for r in db.execute("SELECT key,value FROM panel_config").fetchall()}
    nat_rules = db.execute("SELECT * FROM nat_rules ORDER BY ssh_port").fetchall()
    banned_ips = db.execute("SELECT * FROM banned_ips ORDER BY created_at DESC").fetchall()
    recent_audit = db.execute(
        """SELECT a.*, u.username FROM admin_audit a
           LEFT JOIN users u ON u.id=a.admin_id
           ORDER BY a.id DESC LIMIT 8"""
    ).fetchall()
    suspended_users = db.execute(
        "SELECT COUNT(*) c FROM users WHERE is_suspended=1").fetchone()["c"]
    failed_vps = db.execute(
        "SELECT COUNT(*) c FROM vps WHERE status='failed'").fetchone()["c"]
    vps_plans = {v["container_id"]: get_vps_plan(v["container_id"]) for v in vpses}
    return render_template("admin.html",
        vpses=vpses, vps_plans=vps_plans, users=users, broadcast=bc, host=host,
        recent_audit=recent_audit, suspended_users=suspended_users,
        failed_vps=failed_vps,
        config=cfg, nat_rules=nat_rules,
        max_vps=get_max_vps_per_node(),
        queue_length=queue.queue_length(),
        host_kvm=kvm_available(),
        node_code=node_mesh.NODE_CODE,
        node_url=node_mesh.get_node_url(),
        public_ip=nat.get_public_ip(),
        banned_ips=banned_ips,
        initial_admin_id=get_initial_admin_id(db),
        is_initial_admin=is_initial_admin(),
    )

@app.route("/admin/config", methods=["GET"])
@login_required
def admin_config():
    if not current_user.is_admin: return "Forbidden", 403
    db = get_db()
    rows = db.execute("SELECT key, value FROM panel_config").fetchall()
    config = {r["key"]: r["value"] for r in rows}
    try:
        nodes = db.execute("SELECT * FROM nodes ORDER BY id").fetchall()
    except sqlite3.Error:
        nodes = []
    return render_template("admin_config.html", config=config, nodes=nodes,
                           max_vps=get_max_vps_per_node(),
                           local_policy=node_mesh.get_local_policy(db))


@app.route("/admin/config", methods=["POST"])
@login_required
def admin_update_config():
    if not current_user.is_admin: return "Forbidden", 403
    db = get_db()
    keys = ("vps_cpu_cores","vps_ram_gb","vps_disk_gb","vps_max_per_node",
            "MIN_FREE_DISK_GB","IP_ABUSE_CHECK_ENABLED","IP_INTEL_ENABLED",
            "PANEL_PORT","PANEL_HOST")
    for key in keys:
        val = request.form.get(key,"").strip()
        if val != "":
            db.execute("INSERT INTO panel_config(key,value) VALUES(?,?) "
                       "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, val))
    db.commit(); flash("Configuration updated")
    return redirect(url_for("admin_config"))


@app.route("/admin/node/<int:node_id>/limits", methods=["POST"])
@login_required
def admin_node_limits(node_id: int):
    """Backwards-compatible endpoint for the old per-node limits form."""
    if not current_user.is_admin: return "Forbidden", 403
    db = get_db()
    row = db.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
    if not row:
        db.close()
        flash("Node not found", "error")
        return redirect(url_for("admin_nodes"))
    # Map the old field names onto the plan shape.
    data = dict(request.form)
    mapping = {
        "cpu_limit_cores": "cpu_cores",
        "ram_limit_mb": "ram_mb",
        "disk_limit_gb": "disk_gb",
    }
    for old, new in mapping.items():
        if old in data and new not in data:
            data[new] = data[old]
    policy = node_mesh.update_peer_policy(db, node_id, data, synced=False)
    ok, message = node_mesh.push_peer_policy(row["url"], row["shared_secret"], policy)
    if ok:
        node_mesh.update_peer_policy(db, node_id, policy, synced=True)
        flash("Node plan updated")
    else:
        flash(f"Plan saved; remote node not updated: {message}", "error")
    db.close()
    return redirect(url_for("admin_nodes"))

@app.route("/admin/broadcast", methods=["POST"])
@login_required
def admin_broadcast_set():
    if not current_user.is_admin: return "Forbidden", 403
    msg = request.form.get("message","").strip()[:500]
    if not msg: flash("Empty"); return redirect(url_for("admin"))
    db = get_db()
    db.execute("UPDATE broadcast SET message=?,active=1,updated_at=? WHERE id=1",
               (msg, int(time.time()))); db.commit()
    flash("Broadcast posted"); return redirect(url_for("admin"))

@app.route("/admin/broadcast/clear", methods=["POST"])
@login_required
def admin_broadcast_clear():
    if not current_user.is_admin: return "Forbidden", 403
    db = get_db()
    db.execute("UPDATE broadcast SET active=0, updated_at=? WHERE id=1", (int(time.time()),))
    db.commit()
    db.close()
    flash("Broadcast cleared"); return redirect(url_for("admin"))

@app.route("/admin/grant-vps", methods=["POST"])
@login_required
def admin_grant_vps():
    if not current_user.is_admin: return "Forbidden", 403
    db       = get_db()
    username = request.form.get("username","").strip()
    try:
        cpu     = int(request.form.get("cpu_cores", 4))
        ram_gb  = int(request.form.get("ram_gb",    4))
        disk_gb = int(request.form.get("disk_gb",  80))
    except ValueError: flash("Invalid numbers"); return redirect(url_for("admin"))
    # KVM/QEMU is strictly disabled by policy.
    want_kvm = False
    if not username: flash("Username required"); return redirect(url_for("admin"))
    target = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not target: flash("User not found"); return redirect(url_for("admin"))
    cur = db.execute(
        "INSERT INTO vps(user_id,container_id,creator_ip,created_at,status,kvm_enabled)"
        " VALUES(?,?,?,?,'creating',?)",
        (target["id"],"pending","admin-grant",int(time.time()),0)
    )
    db.commit()
    vps_id = cur.lastrowid
    threading.Thread(target=_build_vps_custom,
                     args=(vps_id, target["id"], cpu, ram_gb*1024, disk_gb, False),
                     daemon=True).start()
    flash(f"VPS provisioning started for {username}")
    return redirect(url_for("admin"))

@app.route("/admin/vps/<int:vps_id>/<action>", methods=["POST"])
@login_required
def admin_vps_action(vps_id, action):
    if not current_user.is_admin: return "Forbidden", 403
    db  = get_db()
    vps = db.execute("SELECT * FROM vps WHERE id=?", (vps_id,)).fetchone()
    if not vps: flash("Not found"); return redirect(url_for("admin"))
    if action == "suspend":
        sshx.revoke_all_sessions(vps_id=vps_id, actor_id=current_user.id,
                                 reason="vps suspended")
        suspend_vps(vps["container_id"])
        db.execute("UPDATE vps SET status='suspended' WHERE id=?", (vps_id,))
    elif action == "unsuspend":
        result = unsuspend_vps(vps["container_id"])
        real = "stopped" if result.get("error") else get_vps_status(vps["container_id"]).get("status", "stopped")
        db.execute("UPDATE vps SET status=? WHERE id=?", (real, vps_id))
        if result.get("error"):
            flash(f"VPS did not resume: {result['error']}")
        # Reapply NAT
        try:
            nat.refresh_nat_rules(db, vps_id, wait_tries=10)
        except Exception as e:
            print(f"[NAT] refresh on unsuspend failed: {e}")
    elif action == "delete":
        sshx.revoke_all_sessions(vps_id=vps_id, actor_id=current_user.id,
                                 reason="vps deleted")
        try: nat.deprovision_nat(db, vps_id)
        except: pass
        try: destroy_vps(vps["container_id"])
        except: pass
        db.execute("DELETE FROM vps WHERE id=?", (vps_id,))
    elif action in ("enable_kvm","disable_kvm"):
        # Strict policy: QEMU/KVM is not allowed on this panel.
        try:
            from vps import enforce_no_qemu
            enforce_no_qemu(vps["container_id"])
        except Exception:
            pass
        db.execute("UPDATE vps SET kvm_enabled=0 WHERE id=?", (vps_id,))
        flash("QEMU/KVM is disabled by policy on this panel.")
    db.commit()
    return redirect(url_for("admin"))


# ── User & IP management ──────────────────────────────────────────────────────

@app.route("/admin/user/<int:user_id>/suspend", methods=["POST"])
@login_required
def admin_user_suspend(user_id):
    if not current_user.is_admin: return "Forbidden", 403
    if user_id == get_initial_admin_id():
        flash("The initial admin account cannot be suspended")
        return redirect(url_for("admin"))
    reason = request.form.get("reason", "").strip()[:200]
    sshx.revoke_all_sessions(user_id=user_id, actor_id=current_user.id,
                             reason="user suspended")
    db = get_db()
    db.execute("UPDATE users SET is_suspended=1, suspended_reason=?, suspended_at=? WHERE id=?",
               (reason or "Suspended by admin", int(time.time()), user_id))
    for v in db.execute("SELECT container_id FROM vps WHERE user_id=?", (user_id,)).fetchall():
        try: suspend_vps(v["container_id"])
        except Exception: pass
    db.execute("UPDATE vps SET status='suspended' WHERE user_id=?", (user_id,))
    db.commit()
    flash("User suspended")
    return redirect(url_for("admin"))

@app.route("/admin/user/<int:user_id>/unsuspend", methods=["POST"])
@login_required
def admin_user_unsuspend(user_id):
    if not current_user.is_admin: return "Forbidden", 403
    db = get_db()
    db.execute("UPDATE users SET is_suspended=0, suspended_reason=NULL, suspended_at=NULL WHERE id=?", (user_id,))
    for v in db.execute("SELECT container_id FROM vps WHERE user_id=?", (user_id,)).fetchall():
        try: unsuspend_vps(v["container_id"])
        except Exception: pass
    db.execute("UPDATE vps SET status='running' WHERE user_id=? AND status='suspended'", (user_id,))
    db.commit()
    flash("User unsuspended")
    return redirect(url_for("admin"))

@app.route("/admin/user/<int:user_id>/delete", methods=["POST"])
@login_required
def admin_user_delete(user_id):
    if not current_user.is_admin: return "Forbidden", 403
    if user_id == current_user.id:
        flash("Cannot delete yourself"); return redirect(url_for("admin"))
    if user_id == get_initial_admin_id():
        flash("The initial admin account cannot be deleted")
        return redirect(url_for("admin"))
    sshx.revoke_all_sessions(user_id=user_id, actor_id=current_user.id,
                             reason="user deleted")
    db = get_db()
    for v in db.execute("SELECT id,container_id FROM vps WHERE user_id=?", (user_id,)).fetchall():
        try: nat.deprovision_nat(db, v["id"])
        except Exception: pass
        try: destroy_vps(v["container_id"])
        except Exception: pass
    db.execute("DELETE FROM vps WHERE user_id=?", (user_id,))
    db.execute("DELETE FROM feedback WHERE user_id=?", (user_id,))
    _delete_user_link_rows(db, user_id)
    db.execute("DELETE FROM users WHERE id=?", (user_id,))
    db.commit()
    flash("User deleted")
    return redirect(url_for("admin"))

@app.route("/admin/user/<int:user_id>/reset_password", methods=["POST"])
@login_required
def admin_user_reset_password(user_id):
    if not current_user.is_admin: return "Forbidden", 403
    if user_id == get_initial_admin_id() and not is_initial_admin():
        flash("Only the initial admin can reset the initial admin password")
        return redirect(url_for("admin"))
    new_pw = generate_password()
    db = get_db()
    db.execute("UPDATE users SET password=? WHERE id=?", (generate_password_hash(new_pw), user_id))
    db.commit()
    flash(f"New password for user: {new_pw}")
    return redirect(url_for("admin"))

@app.route("/admin/user/<int:user_id>/promote", methods=["POST"])
@login_required
def admin_user_promote(user_id):
    """Only the original setup account may grant admin access."""
    if not current_user.is_admin: return "Forbidden", 403
    if not is_initial_admin():
        flash("Only the initial admin can promote users")
        return redirect(url_for("admin"))
    db = get_db()
    target = db.execute("SELECT username,is_admin FROM users WHERE id=?", (user_id,)).fetchone()
    if not target:
        flash("User not found")
    elif target["is_admin"]:
        flash(f"{target['username']} is already an admin")
    else:
        db.execute("UPDATE users SET is_admin=1 WHERE id=?", (user_id,))
        db.commit()
        _audit_log("user_promoted", target["username"])
        flash(f"{target['username']} promoted to admin")
    db.close()
    return redirect(url_for("admin"))


@app.route("/admin/user/<int:user_id>/demote", methods=["POST"])
@login_required
def admin_user_demote(user_id):
    """Revoke an admin granted by the initial admin. Never touches the owner."""
    if not current_user.is_admin: return "Forbidden", 403
    if not is_initial_admin():
        flash("Only the initial admin can change admin roles")
        return redirect(url_for("admin"))
    initial_id = get_initial_admin_id()
    if user_id == initial_id:
        flash("The initial admin account cannot be demoted")
        return redirect(url_for("admin"))
    db = get_db()
    target = db.execute("SELECT username,is_admin FROM users WHERE id=?", (user_id,)).fetchone()
    if not target:
        flash("User not found")
    elif not target["is_admin"]:
        flash(f"{target['username']} is not an admin")
    else:
        db.execute("UPDATE users SET is_admin=0 WHERE id=?", (user_id,))
        db.commit()
        _audit_log("user_demoted", target["username"])
        flash(f"Admin access removed from {target['username']}")
    db.close()
    return redirect(url_for("admin"))


@app.route("/admin/ip/ban", methods=["POST"])
@login_required
def admin_ip_ban():
    if not current_user.is_admin: return "Forbidden", 403
    ip = request.form.get("ip", "").strip()
    reason = request.form.get("reason", "").strip()[:200]
    if not ip:
        flash("IP required"); return redirect(url_for("admin"))
    db = get_db()
    db.execute("INSERT OR IGNORE INTO banned_ips(ip,reason,created_at,banned_by) VALUES(?,?,?,?)",
               (ip, reason or "Banned by admin", int(time.time()), current_user.id))
    db.commit()
    flash(f"Banned {ip}")
    return redirect(url_for("admin"))

@app.route("/admin/ip/unban/<int:ban_id>", methods=["POST"])
@login_required
def admin_ip_unban(ban_id):
    if not current_user.is_admin: return "Forbidden", 403
    db = get_db()
    db.execute("DELETE FROM banned_ips WHERE id=?", (ban_id,))
    db.commit()
    flash("IP unbanned")
    return redirect(url_for("admin"))

@app.route("/admin/vps/<int:vps_id>/resources", methods=["POST"])
@login_required
def admin_vps_resources(vps_id):
    if not current_user.is_admin: return "Forbidden", 403
    db = get_db()
    vps = db.execute("SELECT * FROM vps WHERE id=?", (vps_id,)).fetchone()
    if not vps:
        flash("VPS not found"); return redirect(url_for("admin"))
    try:
        cpu = int(request.form.get("cpu_cores", 0)) or None
        ram_gb = int(request.form.get("ram_gb", 0)) or None
        disk_gb = int(request.form.get("disk_gb", 0)) or None
    except ValueError:
        flash("Invalid numbers"); return redirect(url_for("admin"))
    ram_mb = ram_gb * 1024 if ram_gb else None
    ok, msg = update_vps_resources(vps["container_id"], cpu=cpu, ram_mb=ram_mb, disk_gb=disk_gb)
    flash(f"Resources {'updated' if ok else 'failed'}: {msg}")
    return redirect(url_for("admin"))

@app.route("/admin/vps/bulk", methods=["POST"])
@login_required
def admin_vps_bulk():
    if not current_user.is_admin: return "Forbidden", 403
    action = request.form.get("action", "")
    ids = request.form.getlist("vps_ids")
    db = get_db()
    for vid in ids:
        try: vid = int(vid)
        except: continue
        vps = db.execute("SELECT * FROM vps WHERE id=?", (vid,)).fetchone()
        if not vps: continue
        if action in ("delete", "suspend"):
            sshx.revoke_all_sessions(vps_id=vid, actor_id=current_user.id,
                                     reason=f"bulk {action}")
        if action == "delete":
            try: nat.deprovision_nat(db, vid)
            except: pass
            try: destroy_vps(vps["container_id"])
            except: pass
            db.execute("DELETE FROM vps WHERE id=?", (vid,))
        elif action == "suspend":
            try: suspend_vps(vps["container_id"])
            except: pass
            db.execute("UPDATE vps SET status='suspended' WHERE id=?", (vid,))
        elif action == "unsuspend":
            try: unsuspend_vps(vps["container_id"])
            except: pass
            db.execute("UPDATE vps SET status='running' WHERE id=?", (vid,))
    db.commit()
    flash(f"Bulk {action} done for {len(ids)} VPS(es).")
    return redirect(url_for("admin"))

@app.route("/admin/users/bulk", methods=["POST"])
@login_required
def admin_users_bulk():
    if not current_user.is_admin: return "Forbidden", 403
    action = request.form.get("action", "")
    ids = request.form.getlist("user_ids")
    db = get_db()
    initial_id = get_initial_admin_id(db)
    for uid in ids:
        try: uid = int(uid)
        except: continue
        if uid == current_user.id or uid == initial_id: continue
        if action in ("delete", "suspend"):
            sshx.revoke_all_sessions(user_id=uid, actor_id=current_user.id,
                                     reason=f"bulk {action}")
        if action == "delete":
            for v in db.execute("SELECT id,container_id FROM vps WHERE user_id=?", (uid,)).fetchall():
                try: nat.deprovision_nat(db, v["id"])
                except: pass
                try: destroy_vps(v["container_id"])
                except: pass
            db.execute("DELETE FROM vps WHERE user_id=?", (uid,))
            db.execute("DELETE FROM feedback WHERE user_id=?", (uid,))
            db.execute("DELETE FROM users WHERE id=?", (uid,))
        elif action == "suspend":
            db.execute("UPDATE users SET is_suspended=1, suspended_reason=?, suspended_at=? WHERE id=?",
                       ("Bulk suspended", int(time.time()), uid))
            for v in db.execute("SELECT container_id FROM vps WHERE user_id=?", (uid,)).fetchall():
                try: suspend_vps(v["container_id"])
                except: pass
            db.execute("UPDATE vps SET status='suspended' WHERE user_id=?", (uid,))
        elif action == "unsuspend":
            db.execute("UPDATE users SET is_suspended=0, suspended_reason=NULL, suspended_at=NULL WHERE id=?", (uid,))
            for v in db.execute("SELECT container_id FROM vps WHERE user_id=?", (uid,)).fetchall():
                try: unsuspend_vps(v["container_id"])
                except: pass
            db.execute("UPDATE vps SET status='running' WHERE user_id=? AND status='suspended'", (uid,))
    db.commit()
    flash(f"Bulk {action} done for {len(ids)} user(s).")
    return redirect(url_for("admin"))

# ── Nodes ─────────────────────────────────────────────────────────────────────

@app.route("/admin/nodes", methods=["GET","POST"])
@login_required
def admin_nodes():
    if not current_user.is_admin: return "Forbidden", 403
    db = get_db(); result = None
    if request.method == "POST":
        remote_url  = request.form.get("remote_url","").strip()
        remote_code = request.form.get("remote_code","").strip()
        result = node_mesh.pair_with_node(db, remote_url, remote_code) \
                 if remote_url and remote_code else (False, "Enter both fields.")
    nodes = node_mesh.list_nodes(db)
    return render_template(
        "admin_nodes.html", nodes=nodes, result=result,
        local_policy=node_mesh.get_local_policy(db),
        node_policies={n["id"]: node_mesh.peer_policy(n) for n in nodes},
        my_code=node_mesh.NODE_CODE, my_url=node_mesh.get_node_url(),
        max_vps=get_max_vps_per_node(), now=int(time.time()),
        plan_defaults=node_mesh.node_policy.DEFAULTS,
    )


@app.route("/admin/nodes/local/policy", methods=["POST"])
@login_required
def admin_local_policy():
    if not current_user.is_admin: return "Forbidden", 403
    db = get_db()
    data = _policy_form_data(request.form)
    policy = node_mesh.save_local_policy(db, data)
    _audit_log("node_plan_updated", node_mesh.get_node_url() or "local",
               "plan=" + str(policy.get("plan_name")))
    db.close()
    flash(f"Local plan saved: {policy['plan_name']} "
          f"({policy['cpu_cores']} vCPU / {policy['ram_mb']} MB / "
          f"{policy['disk_gb']} GB, {policy['extra_ports']} extra ports).")
    return redirect(url_for("admin_nodes"))


@app.route("/admin/nodes/<int:node_id>/policy", methods=["POST"])
@login_required
def admin_node_policy(node_id: int):
    if not current_user.is_admin: return "Forbidden", 403
    db = get_db()
    row = db.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
    if not row:
        db.close()
        flash("Node not found", "error")
        return redirect(url_for("admin_nodes"))
    policy = node_mesh.update_peer_policy(db, node_id, _policy_form_data(request.form), synced=False)
    ok, message = node_mesh.push_peer_policy(row["url"], row["shared_secret"], policy)
    if ok:
        node_mesh.update_peer_policy(db, node_id, policy, synced=True)
        flash(f"Plan applied to {row['url']}.")
    else:
        flash(f"Saved on this panel, but {row['url']} was not updated: {message}",
              "error")
    _audit_log("node_plan_pushed", row["url"], "plan=" + str(policy.get("plan_name")))
    db.close()
    return redirect(url_for("admin_nodes"))


@app.route("/admin/nodes/<int:node_id>/sync", methods=["POST"])
@login_required
def admin_node_policy_sync(node_id: int):
    if not current_user.is_admin: return "Forbidden", 403
    db = get_db()
    row = db.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
    if not row:
        db.close()
        flash("Node not found", "error")
        return redirect(url_for("admin_nodes"))
    ok, policy = node_mesh.fetch_peer_policy(row["url"], row["shared_secret"])
    if ok:
        node_mesh.update_peer_policy(db, node_id, policy, synced=True)
        flash(f"Pulled the current plan from {row['url']}.")
    else:
        flash(f"Could not read the plan from {row['url']}: {policy}", "error")
    db.close()
    return redirect(url_for("admin_nodes"))


@app.route("/admin/nodes/<int:node_id>/remove", methods=["POST"])
@login_required
def admin_node_remove(node_id):
    if not current_user.is_admin: return "Forbidden", 403
    db = get_db(); db.execute("DELETE FROM nodes WHERE id=?", (node_id,)); db.commit()
    _audit_log("node_removed", str(node_id))
    flash("Node removed"); return redirect(url_for("admin_nodes"))


# ── Mesh API ──────────────────────────────────────────────────────────────────

@app.route("/api/node/pair", methods=["POST"])
def api_node_pair():
    code = request.headers.get("Authorization","")
    data = request.get_json(silent=True) or {}
    db   = get_db()
    ok, result = node_mesh.accept_pairing(db, code, data.get("my_url",""))
    if not ok: return jsonify({"error":result}), 403
    return jsonify({"shared_secret":result})

@app.route("/api/node/check_ip", methods=["POST"])
def api_node_check_ip():
    db = get_db()
    if not node_mesh.verify_peer_secret(db, request.headers.get("X-Node-Url",""),
                                         request.headers.get("Authorization","")):
        return jsonify({"error":"unauthorized"}), 403
    ip = (request.get_json(silent=True) or {}).get("ip","")
    has = bool(db.execute("SELECT 1 FROM vps WHERE creator_ip=?", (ip,)).fetchone())
    return jsonify({"has_vps":has})

@app.route("/api/node/stats", methods=["POST"])
def api_node_stats():
    db = get_db()
    peer_url = request.headers.get("X-Node-Url","")
    if not node_mesh.verify_peer_secret(db, peer_url, request.headers.get("Authorization","")):
        return jsonify({"error":"unauthorized"}), 403
    data = request.get_json(silent=True) or {}
    node_mesh.update_peer_stats(db, peer_url, data.get("vps_count",0),
                                 data.get("cpu_cores",0), data.get("ram_mb",0),
                                 data.get("disk_gb",0),
                                 policy=data.get("policy"))
    return jsonify({"ok":True})


@app.route("/api/node/policy", methods=["GET", "POST"])
def api_node_policy():
    db = get_db()
    peer_url = request.headers.get("X-Node-Url", "")
    if not node_mesh.verify_peer_secret(
            db, peer_url, request.headers.get("Authorization", "")):
        db.close()
        return jsonify({"error": "unauthorized"}), 403
    if request.method == "GET":
        policy = node_mesh.get_local_policy(db)
        db.close()
        return jsonify({"policy": policy})

    data = request.get_json(silent=True) or {}
    incoming = data.get("policy") if isinstance(data.get("policy"), dict) else data
    policy = node_mesh.save_local_policy(db, incoming)
    # A peer admin changed this node's plan.  Log it without inventing a user.
    try:
        db.execute(
            "INSERT INTO admin_audit(admin_id, action, target, created_at) "
            "VALUES(?,?,?,?)",
            (None, "node_plan_remote_update", peer_url or "unknown",
             int(time.time())),
        )
        db.commit()
    except sqlite3.Error:
        pass
    db.close()
    return jsonify({"ok": True, "policy": policy})


@app.route("/api/node/create_vps", methods=["POST"])
def api_node_create_vps():
    db = get_db()
    if not node_mesh.verify_peer_secret(db, request.headers.get("X-Node-Url",""),
                                         request.headers.get("Authorization","")):
        db.close()
        return jsonify({"error":"unauthorized"}), 403
    data = request.get_json(silent=True) or {}
    if not is_provisioning_enabled():
        db.close()
        return jsonify({"error":"Provisioning is disabled on this node"}), 503
    allowed, _ = can_create_vps()
    if not allowed:
        db.close()
        return jsonify({"error":"Node full"}), 503
    try:
        # The receiving node's own plan is authoritative: peers cannot force a
        # different CPU/RAM/disk mix onto this node.
        cid, ssh = create_vps_container(data.get("username","overflow"))
        plan = get_vps_plan(cid)
        db.close()
        return jsonify({"container_id":cid,"ssh_url":ssh,
                        "plan_name":plan["plan_name"],
                        "docker_enabled":plan["docker_enabled"]})
    except Exception as e:
        db.close()
        return jsonify({"error":str(e)}), 500

@app.route("/api/node/bootstrap_status")
@login_required
def api_bootstrap_status():
    if not current_user.is_admin: return jsonify({"error":"forbidden"}), 403
    logs = node_mesh.get_bootstrap_logs(request.args.get("url","").strip())
    return jsonify({"logs":logs,"done":any("complete" in l.lower() or "error" in l.lower() for l in logs[-3:])})

@app.route("/vps/stats_summary")
@login_required
def vps_stats_summary():
    if not current_user.is_admin: return jsonify({"error":"forbidden"}), 403
    db  = get_db()
    cnt = db.execute("SELECT COUNT(*) FROM vps WHERE status NOT IN ('failed','deleted')").fetchone()[0]
    return jsonify({"vps_count":cnt,"max":get_max_vps_per_node(),
                    "plan":get_local_plan()})

# ── Discord Integration ───────────────────────────────────────────────────────

@app.route("/discord")
@login_required
def discord_page():
    try:
        status = discord_mod.get_user_discord_status(current_user.id)
        required_servers = discord_mod.get_required_servers()
        oauth_url = discord_mod.get_oauth_url(current_user.id)
        config = discord_mod.get_discord_config()
    except Exception:
        app.logger.exception("discord_page failed")
        status = {"linked": False, "verified": False, "main_server": {}, "promotion_servers": []}
        required_servers, oauth_url, config = [], "", {}
        flash("Could not load Discord status. Please try again.")
    return render_template("discord.html", status=status, required_servers=required_servers,
                           oauth_url=oauth_url, config=config)


@app.route("/discord/link")
@login_required
def discord_link():
    oauth_url = discord_mod.get_oauth_url(current_user.id)
    if not oauth_url:
        flash("Discord integration not configured. Contact admin.")
        return redirect(url_for("discord_page"))
    return redirect(oauth_url)


@app.route("/discord/callback")
@login_required
def discord_callback():
    code = request.args.get("code")
    state = request.args.get("state")
    if not code:
        flash("Discord authorization failed or was cancelled.")
        return redirect(url_for("discord_page"))
    user_id = discord_mod.validate_oauth_state(state)
    if user_id != current_user.id:
        flash("Invalid OAuth state. Please try again.")
        return redirect(url_for("discord_page"))
    token_data = discord_mod.exchange_code_for_token(code)
    if not token_data:
        flash("Failed to exchange authorization code. Please try again.")
        return redirect(url_for("discord_page"))
    access_token = token_data.get("access_token")
    refresh_token = token_data.get("refresh_token")
    expires_in = token_data.get("expires_in", 0)
    profile = discord_mod.get_discord_user(access_token)
    if not profile:
        flash("Failed to get Discord profile. Please try again.")
        return redirect(url_for("discord_page"))
    ok, msg = discord_mod.link_discord_account(
        current_user.id, profile, access_token, refresh_token, expires_in
    )
    if not ok:
        flash(msg)
        return redirect(url_for("discord_page"))
    flash(f"Discord account linked: {profile.get('username', 'unknown')}")
    # Auto-verify membership
    result = discord_mod.verify_user_membership(current_user.id, force=True)
    if result["verified"]:
        flash("All membership requirements verified! You can now create a VPS.")
    else:
        missing = ", ".join(result["missing"])
        flash(f"Please join the missing servers: {missing}")
    return redirect(url_for("discord_page"))


@app.route("/discord/verify", methods=["POST"])
@login_required
def discord_verify():
    result = discord_mod.verify_user_membership(current_user.id, force=True)
    if result["verified"]:
        flash("All membership requirements verified!")
    else:
        missing = ", ".join(result["missing"])
        flash(f"Missing servers: {missing}")
    return redirect(url_for("discord_page"))


@app.route("/discord/join/<server_id>", methods=["POST"])
@login_required
def discord_join(server_id):
    db = get_db()
    link = db.execute("SELECT oauth_token_encrypted FROM discord_links WHERE user_id=?", (current_user.id,)).fetchone()
    db.close()
    if not link:
        flash("Discord not linked")
        return redirect(url_for("discord_page"))
    access_token = discord_mod._decrypt_token(link["oauth_token_encrypted"])
    ok, msg = discord_mod.attempt_join_missing(current_user.id, server_id, access_token)
    if ok:
        flash(f"Joined {server_id} successfully")
    else:
        flash(f"Could not auto-join: {msg}")
    # Re-verify
    discord_mod.verify_user_membership(current_user.id, force=True)
    return redirect(url_for("discord_page"))


@app.route("/discord/disconnect", methods=["POST"])
@login_required
def discord_disconnect():
    discord_mod.unlink_discord_account(current_user.id)
    flash("Discord account disconnected. You will need to relink to create a VPS.")
    return redirect(url_for("discord_page"))


@app.route("/admin/discord", methods=["GET", "POST"])
@login_required
def admin_discord():
    if not current_user.is_admin:
        return "Forbidden", 403
    if request.method == "POST":
        action = request.form.get("action", "")
        try:
            if action == "save_config":
                config_keys = ["bot_token", "application_id", "client_id", "client_secret",
                               "oauth_redirect_url", "main_server_id", "main_server_invite_url",
                               "main_server_name", "main_server_enabled", "auto_join_enabled",
                               "suspension_enabled", "grace_period_hours",
                               "verification_interval_hours", "log_channel_id"]
                config = {}
                for key in config_keys:
                    val = request.form.get(key, "").strip()
                    config[key] = val
                discord_mod.update_discord_config(config, current_user.id)
                flash("Discord configuration saved")
            elif action == "clear_secrets":
                discord_mod.set_config("bot_token", "")
                discord_mod.set_config("client_secret", "")
                flash("Stored bot token and client secret cleared. Paste new ones and save.")
            elif action.startswith("save_slot_"):
                slot_num = int(action.split("_")[-1])
                enabled = 1 if request.form.get(f"slot_{slot_num}_enabled") else 0
                discord_mod.update_promotion_slot(
                    slot_num,
                    enabled=enabled,
                    server_name=request.form.get(f"slot_{slot_num}_name", "").strip(),
                    server_id=request.form.get(f"slot_{slot_num}_id", "").strip(),
                    invite_url=request.form.get(f"slot_{slot_num}_invite", "").strip(),
                )
                flash(f"Promotion slot {slot_num} updated")
            elif action == "test_connection":
                ok, msg = discord_mod.check_bot_connection()
                flash(f"Bot connection: {msg}")
            elif action == "test_slot":
                slot_num = int(request.form.get("slot_number", 0))
                ok, msg = discord_mod.test_promotion_slot(slot_num)
                flash(f"Slot {slot_num}: {msg}")
        except Exception as e:
            app.logger.exception("admin_discord POST failed")
            flash(f"Action failed: {e}")
        return redirect(url_for("admin_discord"))

    # GET
    try:
        config = discord_mod.get_discord_config()
        slots = discord_mod.get_promotion_slots()
    except Exception as e:
        app.logger.exception("admin_discord: failed to load config/slots")
        flash(f"Could not load Discord settings: {e}")
        config, slots = {}, []

    # Use the last stored bot status instead of hitting the Discord API on every load.
    bot_status = config.get("bot_status", "unknown")
    bot_ok = bot_status == "connected"
    bot_msg = ("Connected (last successful check)" if bot_ok
               else "Not verified — use Test connection")
    try:
        token_info = discord_mod.get_bot_token_info()
    except Exception:
        token_info = ""

    total_linked = 0
    active_suspensions = 0
    try:
        db = get_db()
        try:
            total_linked = db.execute("SELECT COUNT(*) FROM discord_links WHERE status='linked'").fetchone()[0]
            active_suspensions = db.execute(
                "SELECT COUNT(*) FROM discord_membership_suspensions WHERE is_active=1"
            ).fetchone()[0]
        finally:
            db.close()
    except Exception:
        app.logger.exception("admin_discord: stats query failed")

    return render_template("admin_discord.html", config=config, slots=slots,
                           bot_ok=bot_ok, bot_msg=bot_msg,
                           token_info=token_info,
                           total_linked=total_linked, active_suspensions=active_suspensions)



# ── YouTube Integration ───────────────────────────────────────────────────────

@app.route("/youtube")
@login_required
def youtube_page():
    try:
        status = youtube_mod.get_user_youtube_status(current_user.id)
        oauth_url = youtube_mod.get_oauth_url(current_user.id)
        config = youtube_mod.get_youtube_config()
    except Exception:
        app.logger.exception("youtube_page failed")
        status = {"linked": False, "verified": False, "required": False,
                  "required_channel_title": "Deup Gaming", "channel_url": ""}
        oauth_url, config = "", {}
        flash("Could not load YouTube status. Please try again.")
    return render_template("youtube.html", status=status, oauth_url=oauth_url, config=config)


@app.route("/youtube/link")
@login_required
def youtube_link():
    oauth_url = youtube_mod.get_oauth_url(current_user.id)
    if not oauth_url:
        flash("YouTube integration not configured. Contact admin.")
        return redirect(url_for("youtube_page"))
    return redirect(oauth_url)


@app.route("/youtube/callback")
@login_required
def youtube_callback():
    code = request.args.get("code")
    state = request.args.get("state")
    if not code:
        flash("YouTube authorization failed or was cancelled.")
        return redirect(url_for("youtube_page"))
    user_id = youtube_mod.validate_oauth_state(state)
    if user_id != current_user.id:
        flash("Invalid OAuth state. Please try again.")
        return redirect(url_for("youtube_page"))
    token_data = youtube_mod.exchange_code_for_token(code)
    if not token_data:
        flash("Failed to exchange authorization code. Please try again.")
        return redirect(url_for("youtube_page"))
    access_token = token_data.get("access_token")
    refresh_token = token_data.get("refresh_token")
    expires_in = token_data.get("expires_in", 0)
    google_profile = youtube_mod.get_google_user(access_token)
    if not google_profile:
        flash("Failed to get Google profile. Please try again.")
        return redirect(url_for("youtube_page"))
    channel = youtube_mod.get_youtube_channel(access_token)
    ok, msg = youtube_mod.link_youtube_account(
        current_user.id, google_profile, channel, access_token, refresh_token, expires_in
    )
    if not ok:
        flash(msg)
        return redirect(url_for("youtube_page"))
    flash(f"YouTube account linked: {google_profile.get('name', 'unknown')}")
    result = youtube_mod.verify_subscription(current_user.id, force=True)
    if result["verified"]:
        flash("Subscription verified! You can now create a VPS.")
    else:
        channel_title = youtube_mod.get_config("channel_title", "Deup Gaming")
        channel_url = youtube_mod.get_config("channel_url", "")
        flash(f"You must subscribe to {channel_title}" + (f" ({channel_url})" if channel_url else ""))
    return redirect(url_for("youtube_page"))


@app.route("/youtube/verify", methods=["POST"])
@login_required
def youtube_verify():
    result = youtube_mod.verify_subscription(current_user.id, force=True)
    if result["verified"]:
        flash("YouTube subscription verified!")
    else:
        channel_title = youtube_mod.get_config("channel_title", "Deup Gaming")
        flash(f"Not subscribed to {channel_title}")
    return redirect(url_for("youtube_page"))


@app.route("/youtube/disconnect", methods=["POST"])
@login_required
def youtube_disconnect():
    youtube_mod.unlink_youtube_account(current_user.id)
    flash("YouTube account disconnected. You will need to relink to create VPSes.")
    return redirect(url_for("youtube_page"))


@app.route("/admin/youtube", methods=["GET", "POST"])
@login_required
def admin_youtube():
    if not current_user.is_admin:
        return "Forbidden", 403
    if request.method == "POST":
        action = request.form.get("action", "")
        try:
            if action == "save_config":
                config_keys = ["client_id", "client_secret", "oauth_redirect_url",
                               "channel_id", "channel_title", "channel_url",
                               "required", "suspension_enabled", "grace_period_hours",
                               "verification_interval_hours"]
                config = {}
                for key in config_keys:
                    val = request.form.get(key, "").strip()
                    config[key] = val
                youtube_mod.update_youtube_config(config, current_user.id)
                flash("YouTube configuration saved")
            elif action == "test_connection":
                ok, msg = youtube_mod.test_connection()
                youtube_mod.set_config("status", "connected" if ok else "disconnected")
                flash(f"YouTube API: {msg}")
        except Exception as e:
            app.logger.exception("admin_youtube POST failed")
            flash(f"Action failed: {e}")
        return redirect(url_for("admin_youtube"))

    try:
        config = youtube_mod.get_youtube_config()
    except Exception as e:
        app.logger.exception("admin_youtube: failed to load config")
        flash(f"Could not load YouTube settings: {e}")
        config = {}

    yt_status = config.get("status", "disconnected")
    bot_ok = yt_status == "connected"
    bot_msg = ("Connected (last successful check)" if bot_ok
               else "Not verified — use Test connection")

    total_linked = 0
    try:
        db = get_db()
        try:
            total_linked = db.execute("SELECT COUNT(*) FROM youtube_links WHERE status='linked'").fetchone()[0]
        finally:
            db.close()
    except Exception:
        app.logger.exception("admin_youtube: stats query failed")

    return render_template("admin_youtube.html", config=config, bot_ok=bot_ok, bot_msg=bot_msg,
                           total_linked=total_linked)


# ── SSHX administration ───────────────────────────────────────────────────────

@app.route("/admin/sshx", methods=["GET", "POST"])
@login_required
def admin_sshx():
    if not current_user.is_admin:
        return "Forbidden", 403
    if request.method == "POST":
        action = request.form.get("action", "")
        try:
            if action in ("validate_and_enable", "lift_containment"):
                if request.form.get("confirm") != "1":
                    flash("Isolation validation must be confirmed")
                else:
                    ok, failures = sshx.verify_environment()
                    if not ok:
                        flash("SSHX prerequisites failed: " + ", ".join(failures[:3]))
                        _audit_log("sshx_validate_failed", "sshx",
                                   ", ".join(failures[:3]))
                    else:
                        sshx.set_contained(False, actor_id=current_user.id,
                                           reason="admin validation")
                        sshx.set_policy("global_enabled", "1")
                        _audit_log("sshx_containment_lifted", "sshx")
                        flash("SSHX isolation validated; access re-enabled")
            elif action == "contain":
                sshx.set_contained(True, actor_id=current_user.id,
                                   reason="admin containment")
                sshx.set_policy("global_enabled", "0")
                _audit_log("sshx_containment_enabled", "sshx")
                flash("SSHX disabled for all users")
            elif action == "global_toggle":
                if sshx.is_contained():
                    flash("Lift containment after validation first")
                else:
                    sshx.set_policy("global_enabled",
                                    "0" if sshx.is_globally_enabled() else "1")
                    _audit_log("sshx_global_toggle", "sshx")
                    flash("SSHX global access toggled")
            elif action == "revoke_user":
                uid = int(request.form.get("user_id", 0))
                n = sshx.revoke_all_sessions(user_id=uid, actor_id=current_user.id,
                                             reason="admin revoke user")
                _audit_log("sshx_revoke_user", str(uid))
                flash(f"Revoked {n} session(s) for user #{uid}")
            elif action == "revoke_vps":
                vid = int(request.form.get("vps_id", 0))
                n = sshx.revoke_all_sessions(vps_id=vid, actor_id=current_user.id,
                                             reason="admin revoke vps")
                _audit_log("sshx_revoke_vps", str(vid))
                flash(f"Revoked {n} session(s) for VPS #{vid}")
            elif action == "revoke_all":
                n = sshx.revoke_all_sessions(actor_id=current_user.id,
                                             reason="admin revoke all")
                _audit_log("sshx_revoke_all", "sshx")
                flash(f"Revoked {n} session(s)")
            elif action in ("disable_user", "enable_user"):
                uid = int(request.form.get("user_id", 0))
                sshx.set_disabled("user", uid, action == "disable_user",
                                  current_user.id, request.form.get("reason", ""))
                _audit_log(f"sshx_{action}", str(uid))
                flash(f"User #{uid} {'disabled' if action == 'disable_user' else 'enabled'}")
            elif action in ("disable_vps", "enable_vps"):
                vid = int(request.form.get("vps_id", 0))
                sshx.set_disabled("vps", vid, action == "disable_vps",
                                  current_user.id, request.form.get("reason", ""))
                _audit_log(f"sshx_{action}", str(vid))
                flash(f"VPS #{vid} {'disabled' if action == 'disable_vps' else 'enabled'}")
            elif action in ("revoke", "terminate"):
                sid = request.form.get("session_id", "")
                if sshx.revoke_session(sid, actor_id=current_user.id,
                                       reason=f"admin {action}", is_admin=True):
                    _audit_log(f"sshx_{action}", sid)
                    flash("Session terminated")
                else:
                    flash("Session not found")
        except (ValueError, TypeError):
            flash("Invalid request")
        return redirect(url_for("admin_sshx"))

    db = get_db()
    users = db.execute("SELECT id,username,is_suspended FROM users ORDER BY username").fetchall()
    vpses = db.execute("SELECT id,container_id,user_id,status FROM vps ORDER BY id").fetchall()
    db.close()
    prereq_ok, prereq_failures = sshx.verify_environment()
    return render_template(
        "admin_sshx.html",
        sessions=sshx.list_sessions(),
        events=sshx.list_events(),
        stats=sshx.security_stats(),
        disabled=sshx.list_disabled(),
        users=users,
        vpses=vpses,
        global_enabled=sshx.is_globally_enabled(),
        contained=sshx.is_contained(),
        prereq_ok=prereq_ok,
        prereq_failures=prereq_failures,
    )


# ── Appearance & preferences ──────────────────────────────────────────────────

def _owned_custom_theme(theme_id):
    """Return the current administrator's custom theme row, or None."""
    try:
        theme_id = int(theme_id)
    except (TypeError, ValueError):
        return None
    db = get_db()
    row = db.execute(
        "SELECT * FROM custom_themes WHERE id=? AND owner_id=?",
        (theme_id, current_user.id),
    ).fetchone()
    db.close()
    return row


@app.route("/admin/theme", methods=["GET"])
@login_required
def admin_theme():
    _require_admin()
    customs = list_custom_themes()
    payload = []
    for row in customs:
        cfg = json_loads_safe(row.get("config")) or {}
        payload.append({
            "id": row["id"],
            "name": row["name"],
            "config": cfg,
        })
    return render_template(
        "admin_theme.html",
        custom_themes=customs,
        custom_payload=payload,
        active_theme_id=get_admin_prefs()["theme_id"],
    )


@app.template_filter("fromjson")
def fromjson_filter(raw):
    return json_loads_safe(raw) or {}


@app.route("/admin/theme/select", methods=["POST"])
@login_required
def admin_theme_select():
    _require_admin()
    theme_id = (request.form.get("theme_id") or "").strip()
    valid = set(theme_engine.THEMES_BY_ID)
    for row in list_custom_themes():
        valid.add(f"custom-{row['id']}")
    if theme_id not in valid:
        flash("Unknown theme selection")
        return redirect(url_for("admin_theme"))
    save_admin_prefs(current_user.id, theme_id=theme_id)
    _audit_log("theme_selected", theme_id)
    flash("Theme applied")
    nxt = request.form.get("next") or url_for("admin_theme")
    if not nxt.startswith("/") or nxt.startswith("//"):
        nxt = url_for("admin_theme")
    return redirect(nxt)


@app.route("/admin/theme/custom", methods=["POST"])
@login_required
def admin_theme_custom():
    _require_admin()
    edit_id = request.form.get("theme_id", "").strip()
    payload = {
        "name": request.form.get("name", ""),
        "base": request.form.get("base", ""),
        "accent": request.form.get("accent", ""),
        "secondary": request.form.get("secondary", ""),
        "bg": request.form.get("bg", ""),
        "sidebar": request.form.get("sidebar", ""),
        "card": request.form.get("card", ""),
        "text": request.form.get("text", ""),
        "border": request.form.get("border", ""),
        "radius": request.form.get("radius", "5"),
    }
    built, errors = theme_engine.build_custom_theme(payload)
    if errors:
        for err in errors[:4]:
            flash(err)
        return redirect(url_for("admin_theme"))
    config = json_dumps_compact(built)
    try:
        db = get_db()
        if edit_id:
            row = _owned_custom_theme(edit_id)
            if not row:
                db.close()
                flash("Custom theme not found")
                return redirect(url_for("admin_theme"))
            db.execute(
                "UPDATE custom_themes SET name=?, config=? WHERE id=? AND owner_id=?",
                (built["name"], config, row["id"], current_user.id),
            )
            theme_id = f"custom-{row['id']}"
            _audit_log("theme_updated", built["name"])
        else:
            cur = db.execute(
                "INSERT INTO custom_themes(owner_id,name,config,created_at) VALUES(?,?,?,?)",
                (current_user.id, built["name"], config, int(time.time())),
            )
            theme_id = f"custom-{cur.lastrowid}"
            _audit_log("theme_created", built["name"])
        db.commit()
        db.close()
    except sqlite3.Error as exc:
        flash(f"Could not save theme: {exc}")
        return redirect(url_for("admin_theme"))
    if request.form.get("apply") == "1":
        save_admin_prefs(current_user.id, theme_id=theme_id)
    flash("Theme saved")
    return redirect(url_for("admin_theme"))


@app.route("/admin/theme/<int:theme_id>/delete", methods=["POST"])
@login_required
def admin_theme_delete(theme_id):
    _require_admin()
    row = _owned_custom_theme(theme_id)
    if not row:
        flash("Custom theme not found")
        return redirect(url_for("admin_theme"))
    try:
        db = get_db()
        db.execute("DELETE FROM custom_themes WHERE id=? AND owner_id=?",
                   (theme_id, current_user.id))
        db.commit()
        db.close()
    except sqlite3.Error as exc:
        flash(f"Could not delete theme: {exc}")
        return redirect(url_for("admin_theme"))
    prefs = get_admin_prefs()
    if prefs["theme_id"] == f"custom-{theme_id}":
        save_admin_prefs(current_user.id, theme_id=theme_engine.DEFAULT_THEME_ID)
    _audit_log("theme_deleted", row["name"])
    flash("Theme deleted")
    return redirect(url_for("admin_theme"))


@app.route("/admin/theme/<int:theme_id>/duplicate", methods=["POST"])
@login_required
def admin_theme_duplicate(theme_id):
    _require_admin()
    row = _owned_custom_theme(theme_id)
    if not row:
        flash("Custom theme not found")
        return redirect(url_for("admin_theme"))
    try:
        cfg = json_loads_safe(row["config"]) or {}
    except Exception:
        cfg = {}
    name = f"{row['name']} copy"[:48]
    try:
        db = get_db()
        db.execute(
            "INSERT INTO custom_themes(owner_id,name,config,created_at) VALUES(?,?,?,?)",
            (current_user.id, name, row["config"], int(time.time())),
        )
        db.commit()
        db.close()
    except sqlite3.Error as exc:
        flash(f"Could not duplicate theme: {exc}")
        return redirect(url_for("admin_theme"))
    _audit_log("theme_duplicated", row["name"])
    flash("Theme duplicated")
    return redirect(url_for("admin_theme"))


@app.route("/admin/theme/import", methods=["POST"])
@login_required
def admin_theme_import():
    _require_admin()
    raw = request.form.get("payload", "")
    built, errors = theme_engine.parse_import(raw)
    if errors:
        for err in errors[:4]:
            flash(err)
        return redirect(url_for("admin_theme"))
    try:
        db = get_db()
        cur = db.execute(
            "INSERT INTO custom_themes(owner_id,name,config,created_at) VALUES(?,?,?,?)",
            (current_user.id, built["name"], json_dumps_compact(built), int(time.time())),
        )
        db.commit()
        db.close()
    except sqlite3.Error as exc:
        flash(f"Could not import theme: {exc}")
        return redirect(url_for("admin_theme"))
    _audit_log("theme_imported", built["name"])
    if request.form.get("apply") == "1":
        save_admin_prefs(current_user.id, theme_id=f"custom-{cur.lastrowid}")
    flash("Theme imported")
    return redirect(url_for("admin_theme"))


@app.route("/admin/theme/<int:theme_id>/export")
@login_required
def admin_theme_export(theme_id):
    _require_admin()
    row = _owned_custom_theme(theme_id)
    if not row:
        abort(404)
    cfg = json_loads_safe(row["config"]) or {"name": row["name"], "vars": {}}
    body = json_dumps_compact(cfg, pretty=True)
    name = "".join(c for c in row["name"] if c.isalnum() or c in " -_").strip() or "theme"
    return Response(
        body,
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="{name}.json"'},
    )


@app.route("/admin/preferences", methods=["GET", "POST"])
@login_required
def admin_preferences():
    _require_admin()
    if request.method == "POST":
        if request.form.get("reset") == "1":
            save_admin_prefs(current_user.id, theme_id=theme_engine.DEFAULT_THEME_ID,
                             density="comfortable", landing_section="overview",
                             sidebar_collapsed=0, dashboard_layout="")
            _audit_log("preferences_reset", "ui")
            flash("Preferences reset to defaults")
            return redirect(url_for("admin_preferences"))
        density = request.form.get("density", "comfortable")
        landing = request.form.get("landing_section", "overview")
        collapsed = 1 if request.form.get("sidebar_collapsed") else 0
        layout = (request.form.get("dashboard_layout") or "").strip()
        if layout:
            parsed = json_loads_safe(layout)
            if not isinstance(parsed, list):
                flash("Dashboard layout must be a JSON list; keeping previous layout")
                layout = get_admin_prefs().get("dashboard_layout") or ""
            else:
                layout = json_dumps_compact(parsed)
        save_admin_prefs(
            current_user.id,
            density=density,
            landing_section=landing,
            sidebar_collapsed=collapsed,
            dashboard_layout=layout,
        )
        _audit_log("preferences_updated", "ui")
        flash("Preferences saved")
        return redirect(url_for("admin_preferences"))
    return render_template(
        "admin_preferences.html",
        custom_themes=list_custom_themes(),
    )


@app.route("/admin/audit")
@login_required
def admin_audit():
    _require_admin()
    action = (request.args.get("action") or "").strip()
    try:
        limit = max(1, min(int(request.args.get("limit", 200)), 1000))
    except (TypeError, ValueError):
        limit = 200
    db = get_db()
    if action:
        rows = db.execute(
            """SELECT a.*, u.username FROM admin_audit a
               LEFT JOIN users u ON u.id=a.admin_id
               WHERE a.action LIKE ? ORDER BY a.id DESC LIMIT ?""",
            (f"%{action}%", limit),
        ).fetchall()
    else:
        rows = db.execute(
            """SELECT a.*, u.username FROM admin_audit a
               LEFT JOIN users u ON u.id=a.admin_id
               ORDER BY a.id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    actions = [r["action"] for r in db.execute(
        "SELECT DISTINCT action FROM admin_audit ORDER BY action").fetchall()]
    db.close()
    return render_template("admin_audit.html", rows=rows, action_filter=action,
                           actions=actions, limit=limit)


@app.route("/admin/security")
@login_required
def admin_security():
    _require_admin()
    db = get_db()
    bans = db.execute("SELECT * FROM banned_ips ORDER BY created_at DESC LIMIT 50").fetchall()
    recent = db.execute(
        """SELECT a.*, u.username FROM admin_audit a
           LEFT JOIN users u ON u.id=a.admin_id
           ORDER BY a.id DESC LIMIT 15"""
    ).fetchall()
    suspended = db.execute(
        "SELECT COUNT(*) c FROM users WHERE is_suspended=1").fetchone()["c"]
    failed = db.execute(
        "SELECT COUNT(*) c FROM vps WHERE status='failed'").fetchone()["c"]
    db.close()
    try:
        ssh_stats = sshx.security_stats()
    except Exception:
        ssh_stats = {}
    return render_template(
        "admin_security.html",
        bans=bans, recent=recent, suspended=suspended, failed=failed,
        ssh_stats=ssh_stats,
        ssh_enabled=sshx.is_globally_enabled(),
        ssh_contained=sshx.is_contained(),
    )


# ── Boot ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_db()
    # No SSHX session may survive a panel restart: credentials and policy
    # checks live in process memory and the database, so start clean.
    sshx.shutdown_all_sessions()
    sshx.start_sweeper()
    db = get_db()
    nat.reapply_all_rules(db)
    db.close()
    print("="*55)
    print(f"  DeupGaming Free Panel")
    print(f"  Public IP : {nat.get_public_ip()}")
    print(f"  SSH ports : {nat.SSH_PORT_START}–{nat.SSH_PORT_END}")
    print(f"  Extra ports: {nat.EXTRA_PORT_START}–{nat.EXTRA_PORT_END}")
    print(f"  Node code : {node_mesh.NODE_CODE}")
    print("="*55)
    start_monitor()
    queue.start_queue_worker(_build_vps)
    # Start YouTube reconciliation worker (periodic subscription checks)
    try:
        import youtube_integration as _yt
        _yt.start_reconciliation_worker(interval_hours=12)
    except Exception as e:
        print(f"[YouTube] Failed to start reconciliation worker: {e}")
    # Start Discord reconciliation worker (periodic membership checks)
    try:
        import discord_integration as _dc
        _dc.start_reconciliation_worker(interval_hours=6)
    except Exception as e:
        print(f"[Discord] Failed to start reconciliation worker: {e}")
    _host = os.environ.get("PANEL_HOST", "0.0.0.0")
    _port = int(os.environ.get("PANEL_PORT", "5000"))
    print(f"  Panel URL : http://{_host}:{_port}")
    app.run(host=_host, port=_port, threaded=True)
