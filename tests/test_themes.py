"""Tests for the theme engine and appearance/preferences routes.

These exercise the new UI layer only: no VPS, host, or network access.  The
database is an isolated temporary file so the real panel is never touched.
"""

import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from werkzeug.security import generate_password_hash

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import app as app_mod
import sshx_manager as sshx
import themes as themes


class ThemeEngineTests(unittest.TestCase):
    def test_all_builtins_are_complete_and_emit_css(self):
        self.assertGreaterEqual(len(themes.BUILTIN_THEMES), 8)
        required = set(themes.DARK_BASE)
        for theme in themes.BUILTIN_THEMES:
            self.assertTrue(required <= set(theme["vars"]), theme["id"])
            css = themes.theme_css(theme)
            self.assertIn("--accent:", css)
            self.assertNotIn("</style", css)

    def test_default_resolution_and_custom_resolution(self):
        self.assertEqual(themes.resolve_theme("nope")["id"], themes.DEFAULT_THEME_ID)
        built = themes.build_custom_theme({
            "name": "Test", "accent": "#ff6600", "bg": "#101010",
            "sidebar": "#080808", "card": "#161616", "text": "#eeeeee",
            "border": "#333333", "radius": "4",
        })[0]
        stored = {"id": 7, "name": "Test", "config": json.dumps(built)}
        resolved = themes.resolve_theme("custom-7", [stored])
        self.assertEqual(resolved["id"], "custom-7")
        self.assertEqual(resolved["vars"]["accent"], "#ff6600")

    def test_invalid_colours_and_unknown_keys_are_rejected(self):
        _, errors = themes.build_custom_theme({"name": "Bad", "accent": "red;x"})
        self.assertTrue(errors)
        _, errors = themes.validate_vars({"accent": "#fff", "evil": "#000"})
        self.assertTrue(any("unknown" in e for e in errors))
        _, errors = themes.validate_vars({"shadow": "0 0 4px red; } body { display:none"})
        self.assertTrue(errors)

    def test_import_validation(self):
        self.assertTrue(themes.parse_import("{not json")[1])
        payload = json.dumps({"name": "Imported", "accent": "#22d3ee"})
        built, errors = themes.parse_import(payload)
        self.assertFalse(errors)
        self.assertEqual(built["name"], "Imported")


class AppearanceRouteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="theme-route-test-")
        self.db_path = os.path.join(self.tmp, "panel.db")
        self.patch = mock.patch.object(app_mod, "DB", self.db_path)
        self.patch.start()
        # Bind get_db to this test's database.  Other test modules replace it
        # too, so own and restore it rather than relying on isolation order.
        self._orig_get_db = app_mod.get_db
        app_mod.get_db = self.get_db

        self.runtime = [
            mock.patch.object(app_mod, "get_host_capacity", return_value={
                "cpu_cores": 4, "ram_mb": 8192, "disk_budget_gb": 6144,
                "disk_allocated_gb": 0, "real_disk_gb": None,
                "real_free_gb": None, "backend": "docker"}),
            mock.patch.object(app_mod.nat, "get_public_ip", return_value="198.51.100.1"),
            mock.patch.object(app_mod, "kvm_available", return_value=False),
            mock.patch.object(app_mod.node_mesh, "get_node_url", return_value="https://panel.test"),
            mock.patch.object(app_mod.queue, "queue_length", return_value=0),
            mock.patch.object(sshx, "security_stats", return_value={}),
            mock.patch.object(sshx, "is_globally_enabled", return_value=True),
            mock.patch.object(sshx, "is_contained", return_value=False),
            mock.patch.object(sshx, "list_sessions", return_value=[]),
        ]
        for p in self.runtime:
            p.start()

        app_mod.init_db()
        db = app_mod.get_db()
        now = int(time.time())
        db.execute(
            "INSERT INTO users(id,username,password,signup_ip,is_admin,created_at) VALUES(1,'root',?,?,1,?)",
            (generate_password_hash("pw"), "10.0.0.1", now),
        )
        db.execute(
            "INSERT INTO users(id,username,password,signup_ip,is_admin,created_at) VALUES(2,'member',?,?,0,?)",
            (generate_password_hash("pw"), "10.0.0.2", now),
        )
        db.execute(
            "INSERT INTO panel_config(key,value) VALUES('initial_admin_id','1') "
            "ON CONFLICT(key) DO UPDATE SET value='1'"
        )
        db.commit()
        db.close()

        app_mod.app.config.update(TESTING=True)
        self.admin = app_mod.app.test_client()
        self.member = app_mod.app.test_client()
        self.anon = app_mod.app.test_client()
        for client, uid in ((self.admin, "1"), (self.member, "2")):
            with client.session_transaction() as sess:
                sess["_user_id"] = uid
                sess["_fresh"] = True
                sess["_csrf_token"] = "csrf"

    def tearDown(self):
        for p in reversed(self.runtime):
            p.stop()
        app_mod.get_db = self._orig_get_db
        self.patch.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def get_db(self):
        db = sqlite3.connect(self.db_path, timeout=15)
        db.row_factory = sqlite3.Row
        return db

    def post(self, client, path, data=None):
        payload = {"csrf_token": "csrf"}
        payload.update(data or {})
        return client.post(path, data=payload)

    def test_access_control(self):
        for path in ("/admin/theme", "/admin/preferences", "/admin/audit", "/admin/security"):
            self.assertIn(self.anon.get(path).status_code, (302, 401))
            self.assertEqual(self.member.get(path).status_code, 403)
            self.assertEqual(self.admin.get(path).status_code, 200)

    def test_theme_selection_and_invalid_id(self):
        r = self.post(self.admin, "/admin/theme/select",
                      {"theme_id": "obsidian", "next": "/admin/theme"})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(app_mod.get_admin_prefs(1)["theme_id"], "obsidian")
        self.post(self.admin, "/admin/theme/select", {"theme_id": "../etc/passwd"})
        self.assertEqual(app_mod.get_admin_prefs(1)["theme_id"], "obsidian")
        self.assertNotIn(b"../etc/passwd", self.admin.get("/admin/theme").data)

    def test_custom_theme_crud_and_import(self):
        data = {"name": "Custom", "base": "midnight", "accent": "#ff6600",
                "secondary": "#22d3ee", "bg": "#101418", "sidebar": "#0a0d10",
                "card": "#161b20", "text": "#f0f4f8", "border": "#2a323b",
                "radius": "7", "apply": "1"}
        self.post(self.admin, "/admin/theme/custom", data)
        db = app_mod.get_db()
        row = db.execute("SELECT * FROM custom_themes WHERE owner_id=1").fetchone()
        db.close()
        self.assertIsNotNone(row)
        theme_id = row["id"]
        self.assertEqual(app_mod.get_admin_prefs(1)["theme_id"], f"custom-{theme_id}")

        edit = dict(data, theme_id=str(theme_id), name="Custom v2", apply="0")
        self.post(self.admin, "/admin/theme/custom", edit)
        self.assertIn(b"Custom v2", self.admin.get("/admin/theme").data)
        self.assertEqual(app_mod.get_admin_prefs(1)["theme_id"], f"custom-{theme_id}")

        exported = json.loads(self.admin.get(f"/admin/theme/{theme_id}/export").data)
        self.assertEqual(exported["name"], "Custom v2")

        before = len(app_mod.list_custom_themes(1))
        self.post(self.admin, "/admin/theme/import", {"payload": "{broken", "apply": "0"})
        self.assertEqual(len(app_mod.list_custom_themes(1)), before)

        self.post(self.admin, f"/admin/theme/{theme_id}/delete")
        self.assertEqual(app_mod.get_admin_prefs(1)["theme_id"], themes.DEFAULT_THEME_ID)

    def test_preferences_and_layout(self):
        layout = json.dumps([{"id": "security", "visible": False},
                             {"id": "stats", "visible": True}])
        self.post(self.admin, "/admin/preferences", {
            "density": "compact", "landing_section": "bans",
            "sidebar_collapsed": "1", "dashboard_layout": layout,
        })
        prefs = app_mod.get_admin_prefs(1)
        self.assertEqual(prefs["density"], "compact")
        self.assertEqual(prefs["landing_section"], "bans")
        self.assertEqual(prefs["sidebar_collapsed"], 1)
        page = self.admin.get("/admin").data
        self.assertIn(b"density-compact", page)
        self.assertIn(b'data-landing="bans"', page)

        self.post(self.admin, "/admin/preferences",
                  {"density": "invalid", "landing_section": "../x"})
        prefs = app_mod.get_admin_prefs(1)
        self.assertEqual(prefs["density"], "comfortable")
        self.assertEqual(prefs["landing_section"], "overview")

        self.post(self.admin, "/admin/preferences", {"reset": "1"})
        self.assertEqual(app_mod.get_admin_prefs(1)["theme_id"], themes.DEFAULT_THEME_ID)

    def test_broadcast_renders_and_clears(self):
        self.post(self.admin, "/admin/broadcast", {"message": "Maintenance 03:00"})
        self.assertIn(b"Maintenance 03:00", self.member.get("/dashboard").data)
        self.post(self.admin, "/admin/broadcast/clear")
        self.assertNotIn(b"Maintenance 03:00", self.member.get("/dashboard").data)

    def test_member_never_sees_admin_appearance_links(self):
        page = self.member.get("/dashboard").data
        self.assertNotIn(b"/admin/theme", page)
        self.assertNotIn(b"System Preferences", page)


if __name__ == "__main__":
    unittest.main()
