"""HTTP regression tests for honest VPS power actions.

The old route always flashed "VPS started" and wrote status='running' even
when the backend returned an error.  The dashboard then re-synced the row to
"stopped", so the header and the body disagreed.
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


class VpsPowerRouteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="vps-power-route-")
        self.db_path = os.path.join(self.tmp, "panel.db")
        self._create_db()
        self.patches = [
            mock.patch.object(app_mod, "DB", self.db_path),
            mock.patch.object(app_mod, "get_db", self.get_db),
            mock.patch.object(app_mod.nat, "refresh_nat_rules", return_value=None),
        ]
        for p in self.patches:
            p.start()
        app_mod._last_power_action.clear()
        app_mod.app.config.update(TESTING=True)
        self.client = app_mod.app.test_client()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def get_db(self):
        db = sqlite3.connect(self.db_path, timeout=15)
        db.row_factory = sqlite3.Row
        return db

    def _create_db(self):
        db = sqlite3.connect(self.db_path)
        db.executescript("""
        CREATE TABLE users(
            id INTEGER PRIMARY KEY, username TEXT, password TEXT,
            signup_ip TEXT, is_admin INTEGER DEFAULT 0, created_at INTEGER,
            recovery_code_hash TEXT, recovery_code_shown INTEGER DEFAULT 0,
            youtube_verified INTEGER DEFAULT 0, is_vpn_signup INTEGER DEFAULT 0,
            vpn_provider TEXT, is_suspended INTEGER DEFAULT 0,
            suspended_reason TEXT, suspended_at INTEGER
        );
        CREATE TABLE vps(
            id INTEGER PRIMARY KEY, user_id INTEGER, container_id TEXT,
            ssh_command TEXT, status TEXT, created_at INTEGER,
            kvm_enabled INTEGER DEFAULT 0, node_id INTEGER DEFAULT 0
        );
        CREATE TABLE feedback(
            id INTEGER PRIMARY KEY, user_id INTEGER, stars INTEGER DEFAULT 5,
            comment TEXT, created_at INTEGER
        );
        CREATE TABLE broadcast(id INTEGER PRIMARY KEY, message TEXT, active INTEGER);
        INSERT INTO users(id,username,password,signup_ip,is_admin,created_at)
            VALUES(1,'alice','x','127.0.0.1',0,0);
        INSERT INTO vps(id,user_id,container_id,ssh_command,status,created_at)
            VALUES(1,1,'vps-test','ssh root@127.0.0.1 -p 10022','stopped',0);
        INSERT INTO broadcast(id,message,active) VALUES(1,NULL,0);
        """)
        db.commit()
        db.close()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = "1"
            sess["_fresh"] = True
            sess["_csrf_token"] = "csrf-test"

    def _status(self):
        db = sqlite3.connect(self.db_path)
        try:
            return db.execute("SELECT status FROM vps WHERE id=1").fetchone()[0]
        finally:
            db.close()

    def _set_status(self, status):
        db = sqlite3.connect(self.db_path)
        try:
            db.execute("UPDATE vps SET status=? WHERE id=1", (status,))
            db.commit()
        finally:
            db.close()

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return list(sess.get("_flashes", []))

    def test_failed_start_keeps_stopped_and_shows_error(self):
        self._login()
        with mock.patch.object(app_mod, "start_vps",
                               return_value={"error": "sshd did not stay up"}):
            resp = self.client.post(
                "/vps/1/power/start",
                data={"csrf_token": "csrf-test"},
            )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self._status(), "stopped")
        messages = [msg for _level, msg in self._flashes()]
        self.assertTrue(any("did not start" in msg and "sshd did not stay up" in msg
                            for msg in messages), messages)

    def test_successful_start_sets_running(self):
        self._login()
        with mock.patch.object(app_mod, "start_vps",
                               return_value={"status": "started"}):
            resp = self.client.post(
                "/vps/1/power/start",
                data={"csrf_token": "csrf-test"},
            )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self._status(), "running")
        messages = [msg for _level, msg in self._flashes()]
        self.assertIn("VPS started", messages)

    def test_dashboard_refreshes_sidebar_and_header_together(self):
        # The row is stale ("running") when the page loads; the backend says
        # stopped.  Both the header and the sidebar must show stopped.
        self._set_status("running")
        self._login()
        with mock.patch.object(app_mod, "sync_status", return_value="stopped"), \
             mock.patch.object(app_mod.nat, "get_nat_rule", return_value=None), \
             mock.patch.object(app_mod.nat, "get_public_ip",
                               return_value="127.0.0.1"), \
             mock.patch.object(app_mod, "get_vps_specs", return_value=None), \
             mock.patch.object(app_mod, "get_free_vps_cpu", return_value=1), \
             mock.patch.object(app_mod, "get_free_vps_ram", return_value=1024), \
             mock.patch.object(app_mod, "get_free_vps_disk", return_value=10), \
             mock.patch.object(app_mod.sshx, "list_sessions", return_value=[]), \
             mock.patch.object(app_mod.sshx, "is_globally_enabled",
                               return_value=False), \
             mock.patch.object(app_mod.sshx, "is_contained",
                               return_value=False):
            resp = self.client.get("/dashboard?vps_id=1")
        html = resp.get_data(as_text=True)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn('vps-item-st">running', html)
        self.assertIn('vps-item-st">stopped', html)
        self.assertIn('badge-grey">stopped', html)
        self.assertEqual(self._status(), "stopped")


if __name__ == "__main__":
    unittest.main(verbosity=2)
