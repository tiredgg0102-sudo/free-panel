"""Owner-only admin promotion tests.

Uses a temporary database; no real panel data or host state is touched.
"""

import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import app as app_mod


class AdminPromotionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="admin-promotion-test-")
        self.db_path = os.path.join(self.tmp, "panel.db")
        self.old_rate_max = app_mod._RATE_LIMIT_MAX
        app_mod._RATE_LIMIT_MAX = 1000
        self.patches = [
            mock.patch.object(app_mod, "DB", self.db_path),
            mock.patch.object(app_mod.nat, "get_public_ip", return_value="198.51.100.1"),
            mock.patch.object(app_mod, "kvm_available", return_value=False),
            mock.patch.object(app_mod, "get_host_capacity", return_value={"cpu_cores": 4,
                                                                          "ram_mb": 8000,
                                                                          "disk_allocated_gb": 25}),
            mock.patch.object(app_mod, "get_max_vps_per_node", return_value=10),
        ]
        for p in self.patches:
            p.start()
        app_mod.get_db = self.get_db
        self._create_db()
        app_mod.app.config.update(TESTING=True)
        self.client = app_mod.app.test_client()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        app_mod._RATE_LIMIT_MAX = self.old_rate_max
        shutil.rmtree(self.tmp, ignore_errors=True)

    def get_db(self):
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def login(self, uid):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(uid)
            sess["_fresh"] = True
            sess["_csrf_token"] = "test-csrf-token"

    def post(self, path):
        return self.client.post(path, data={"csrf_token": "test-csrf-token"})

    def _create_db(self):
        db = sqlite3.connect(self.db_path)
        db.executescript("""
        CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE,
                           password TEXT, signup_ip TEXT, is_admin INTEGER DEFAULT 0,
                           created_at INTEGER, recovery_code_hash TEXT,
                           recovery_code_shown INTEGER DEFAULT 0, youtube_verified INTEGER DEFAULT 0,
                           is_vpn_signup INTEGER DEFAULT 0, vpn_provider TEXT,
                           is_suspended INTEGER DEFAULT 0, suspended_reason TEXT, suspended_at INTEGER);
        CREATE TABLE panel_config(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE admin_audit(id INTEGER PRIMARY KEY AUTOINCREMENT, admin_id INTEGER,
                                 action TEXT, target TEXT, created_at INTEGER);
        CREATE TABLE broadcast(id INTEGER PRIMARY KEY, message TEXT, active INTEGER, updated_at INTEGER);
        CREATE TABLE vps(id INTEGER PRIMARY KEY, user_id INTEGER, container_id TEXT,
                         ssh_command TEXT, status TEXT, creator_ip TEXT, created_at INTEGER,
                         last_regen INTEGER, kvm_enabled INTEGER DEFAULT 0, node_id INTEGER DEFAULT 0);
        CREATE TABLE feedback(id INTEGER PRIMARY KEY, user_id INTEGER, stars INTEGER, comment TEXT);
        CREATE TABLE banned_ips(id INTEGER PRIMARY KEY, ip TEXT, reason TEXT,
                                created_at INTEGER, banned_by INTEGER);
        CREATE TABLE nat_rules(id INTEGER PRIMARY KEY, vps_id INTEGER, container_id TEXT,
                               container_ip TEXT, ssh_port INTEGER, extra_ports TEXT, created_at INTEGER);
        INSERT INTO users(id,username,password,signup_ip,is_admin,created_at)
             VALUES(1,'alice','h1','198.51.100.10',0,1),
                   (2,'bob','h2','198.51.100.11',0,2),
                   (3,'owner','h3','127.0.0.1',1,3),
                   (4,'promoted','h4','198.51.100.12',1,4);
        INSERT INTO panel_config(key,value) VALUES('initial_admin_id','3');
        INSERT INTO broadcast(id,message,active,updated_at) VALUES(1,'',0,0);
        """)
        db.commit()
        db.close()

    def is_admin(self, uid):
        db = self.get_db()
        row = db.execute("SELECT is_admin FROM users WHERE id=?", (uid,)).fetchone()
        db.close()
        return bool(row["is_admin"]) if row else None

    def audit_rows(self):
        db = self.get_db()
        rows = db.execute("SELECT action,target FROM admin_audit ORDER BY id").fetchall()
        db.close()
        return [(r["action"], r["target"]) for r in rows]

    def test_owner_can_promote_and_audit(self):
        self.login(3)
        resp = self.post("/admin/user/1/promote")
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(self.is_admin(1))
        self.assertIn(("user_promoted", "alice"), self.audit_rows())

    def test_promoted_admin_cannot_promote(self):
        self.login(4)
        resp = self.post("/admin/user/2/promote")
        self.assertEqual(resp.status_code, 302)
        self.assertFalse(self.is_admin(2))
        self.assertEqual(self.audit_rows(), [])

    def test_owner_can_demote_promoted_admin(self):
        self.login(3)
        resp = self.post("/admin/user/4/demote")
        self.assertEqual(resp.status_code, 302)
        self.assertFalse(self.is_admin(4))
        self.assertIn(("user_demoted", "promoted"), self.audit_rows())

    def test_owner_cannot_demote_self(self):
        self.login(3)
        self.post("/admin/user/3/demote")
        self.assertTrue(self.is_admin(3))

    def test_non_admin_forbidden(self):
        self.login(2)
        resp = self.post("/admin/user/1/promote")
        self.assertEqual(resp.status_code, 403)
        self.assertFalse(self.is_admin(1))

    def test_initial_admin_cannot_be_taken_over(self):
        # A promoted admin must not suspend, delete, bulk-delete or reset the
        # password of the original owner account.
        self.login(4)
        for path in ("/admin/user/3/suspend", "/admin/user/3/delete",
                     "/admin/user/3/reset_password", "/admin/users/bulk"):
            data = {"csrf_token": "test-csrf-token", "action": "delete", "user_ids": ["3"]}
            resp = self.client.post(path, data=data)
            self.assertEqual(resp.status_code, 302, path)
        db = self.get_db()
        owner = db.execute("SELECT is_admin,is_suspended,password FROM users WHERE id=3").fetchone()
        db.close()
        self.assertIsNotNone(owner)
        self.assertTrue(owner["is_admin"])
        self.assertFalse(owner["is_suspended"])
        self.assertEqual(owner["password"], "h3")

    def test_owner_controls_render_in_admin_page(self):
        self.login(3)
        resp = self.client.get("/admin")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("Make admin", html)
        self.assertIn("Remove admin", html)
        self.assertIn("owner", html)

    def test_promoted_admin_does_not_see_owner_controls(self):
        self.login(4)
        resp = self.client.get("/admin")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertNotIn("Make admin", html)
        self.assertNotIn("Remove admin", html)

    def test_legacy_install_falls_back_to_oldest_admin(self):
        db = self.get_db()
        db.execute("DELETE FROM panel_config WHERE key='initial_admin_id'")
        db.commit()
        db.close()
        self.assertEqual(app_mod.get_initial_admin_id(), 3)


if __name__ == "__main__":
    unittest.main()
