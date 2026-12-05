"""Per-node provisioning plan tests.

These cover the policy module, the mesh helpers that distribute a plan, and
the admin routes that edit it.  Everything runs against a temporary database
and mocked network calls, so no real node or VPS is touched.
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

from werkzeug.security import generate_password_hash

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import app as app_mod
import node_mesh
import node_policy
import vps


class PolicySanitizeTests(unittest.TestCase):
    def test_defaults_and_clamping(self):
        policy = node_policy.sanitize({
            "cpu_cores": 0, "ram_mb": 1, "disk_gb": -5,
            "max_vps": 10 ** 9, "extra_ports": 99,
            "min_free_disk_gb": -1,
        })
        self.assertEqual(policy["cpu_cores"], 1)
        self.assertEqual(policy["ram_mb"], 256)
        self.assertEqual(policy["disk_gb"], 1)
        self.assertEqual(policy["max_vps"], 100_000)
        self.assertEqual(policy["extra_ports"], 20)
        self.assertEqual(policy["min_free_disk_gb"], 0)

    def test_bad_numbers_fall_back_instead_of_raising(self):
        policy = node_policy.sanitize({"cpu_cores": "abc", "ram_mb": None})
        self.assertEqual(policy["cpu_cores"], node_policy.DEFAULTS["cpu_cores"])
        self.assertEqual(policy["ram_mb"], node_policy.DEFAULTS["ram_mb"])

    def test_boolean_strings_and_text_limits(self):
        policy = node_policy.sanitize({
            "enabled": "off", "accept_overflow": "yes",
            "docker_enabled": "0", "plan_name": "x" * 100,
            "notes": "n" * 900,
        })
        self.assertEqual(policy["enabled"], 0)
        self.assertEqual(policy["accept_overflow"], 1)
        self.assertEqual(policy["docker_enabled"], 0)
        self.assertEqual(len(policy["plan_name"]), 60)
        self.assertEqual(len(policy["notes"]), 500)

    def test_unknown_keys_are_dropped(self):
        policy = node_policy.sanitize({"evil": "DROP TABLE nodes"})
        self.assertNotIn("evil", policy)
        self.assertTrue(set(policy) <= set(node_policy.POLICY_FIELDS))

    def test_empty_plan_name_falls_back(self):
        policy = node_policy.sanitize({"plan_name": "   "})
        self.assertEqual(policy["plan_name"], node_policy.DEFAULTS["plan_name"])


class LocalPolicyStorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="node-policy-")
        self.path = os.path.join(self.tmp, "panel.db")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_read_without_tables_uses_defaults(self):
        policy = node_policy.read_local(self.path)
        self.assertEqual(policy["cpu_cores"], node_policy.DEFAULTS["cpu_cores"])
        self.assertEqual(policy["updated_at"], 0)

    def test_save_then_read_round_trip(self):
        saved = node_policy.save_local({
            "plan_name": "Nano", "cpu_cores": 2, "ram_mb": 2048,
            "disk_gb": 40, "max_vps": 12, "extra_ports": 3,
            "docker_enabled": 0, "notes": "tiny",
        }, self.path)
        self.assertGreater(saved["updated_at"], 0)

        read = node_policy.read_local(self.path)
        for field in ("plan_name", "cpu_cores", "ram_mb", "disk_gb",
                      "max_vps", "extra_ports", "docker_enabled", "notes"):
            self.assertEqual(read[field], saved[field], field)
        self.assertGreater(read["updated_at"], 0)

    def test_partial_update_keeps_other_fields(self):
        node_policy.save_local({"plan_name": "Base", "cpu_cores": 6,
                                "ram_mb": 6144}, self.path)
        node_policy.save_local({"plan_name": "Renamed"}, self.path)
        read = node_policy.read_local(self.path)
        self.assertEqual(read["plan_name"], "Renamed")
        self.assertEqual(read["cpu_cores"], 6)
        self.assertEqual(read["ram_mb"], 6144)

    def test_legacy_panel_config_seeds_defaults(self):
        db = sqlite3.connect(self.path)
        db.execute("CREATE TABLE panel_config(key TEXT PRIMARY KEY, value TEXT)")
        db.executemany(
            "INSERT INTO panel_config(key, value) VALUES(?,?)",
            [("vps_cpu_cores", "2"), ("vps_ram_gb", "8"),
             ("vps_disk_gb", "120"), ("vps_max_per_node", "40")],
        )
        db.commit()
        db.close()

        policy = node_policy.read_local(self.path)
        self.assertEqual(policy["cpu_cores"], 2)
        self.assertEqual(policy["ram_mb"], 8 * 1024)
        self.assertEqual(policy["disk_gb"], 120)
        self.assertEqual(policy["max_vps"], 40)

    def test_saved_policy_wins_over_legacy_config(self):
        db = sqlite3.connect(self.path)
        db.execute("CREATE TABLE panel_config(key TEXT PRIMARY KEY, value TEXT)")
        db.execute("INSERT INTO panel_config(key,value) VALUES('vps_cpu_cores','2')")
        db.commit()
        db.close()
        node_policy.save_local({"cpu_cores": 8}, self.path)
        self.assertEqual(node_policy.read_local(self.path)["cpu_cores"], 8)


class LegacySchemaTests(unittest.TestCase):
    """Databases created before the policy columns must stay usable."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="legacy-schema-")
        self.db = sqlite3.connect(os.path.join(self.tmp, "panel.db"))
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        CREATE TABLE nodes(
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
            disk_limit_gb INTEGER DEFAULT 80
        );
        INSERT INTO nodes(url,shared_secret,connected_at,last_seen)
        VALUES('https://old.test','s',1,1);
        """)
        self.db.commit()

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_update_falls_back_to_legacy_limit_columns(self):
        policy = node_mesh.update_peer_policy(
            self.db, 1, {"cpu_cores": 3, "ram_mb": 3072, "disk_gb": 45,
                         "max_vps": 4})
        self.assertEqual(policy["cpu_cores"], 3)
        row = self.db.execute("SELECT * FROM nodes WHERE id=1").fetchone()
        self.assertEqual(row["cpu_limit_cores"], 3)
        self.assertEqual(row["ram_limit_mb"], 3072)
        self.assertEqual(row["disk_limit_gb"], 45)
        self.assertEqual(row["max_vps"], 4)

    def test_peer_policy_on_a_legacy_row(self):
        row = self.db.execute("SELECT * FROM nodes WHERE id=1").fetchone()
        policy = node_mesh.peer_policy(row)
        self.assertEqual(policy["cpu_cores"], 4)
        self.assertEqual(policy["max_vps"], 10)
        self.assertEqual(policy["docker_enabled"], 1)

    def test_list_nodes_without_the_table_is_empty(self):
        db = sqlite3.connect(":memory:")
        db.row_factory = sqlite3.Row
        self.assertEqual(node_mesh.list_nodes(db), [])
        db.close()


class MeshPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mesh-policy-")
        self.path = os.path.join(self.tmp, "panel.db")
        self.db = sqlite3.connect(self.path)
        self.db.row_factory = sqlite3.Row
        node_mesh.init_mesh_tables(self.db)

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _node(self, url, **extra):
        values = {
            "url": url, "shared_secret": "secret-" + url,
            "connected_at": int(time.time()), "last_seen": int(time.time()),
            "vps_count": 0,
        }
        values.update(extra)
        columns = ", ".join(values)
        marks = ", ".join("?" for _ in values)
        cur = self.db.execute(
            f"INSERT INTO nodes({columns}) VALUES({marks})", list(values.values())
        )
        self.db.commit()
        return cur.lastrowid

    def test_peer_policy_reads_policy_columns(self):
        node_id = self._node("https://a.test", default_cpu=8,
                             default_ram_mb=8192, default_disk_gb=200,
                             max_vps=30, extra_ports=2, plan_name="Large")
        row = self.db.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
        policy = node_mesh.peer_policy(row)
        self.assertEqual(policy["cpu_cores"], 8)
        self.assertEqual(policy["ram_mb"], 8192)
        self.assertEqual(policy["disk_gb"], 200)
        self.assertEqual(policy["max_vps"], 30)
        self.assertEqual(policy["extra_ports"], 2)
        self.assertEqual(policy["plan_name"], "Large")

    def test_peer_policy_tolerates_a_legacy_row(self):
        # A row that only has the oldest columns must still resolve.
        old = {"id": 1, "url": "https://old.test", "shared_secret": "s",
               "max_vps": 7, "cpu_limit_cores": 2, "ram_limit_mb": 2048,
               "disk_limit_gb": 40}
        policy = node_mesh.peer_policy(old)
        self.assertEqual(policy["max_vps"], 7)
        self.assertEqual(policy["cpu_cores"], 2)
        self.assertEqual(policy["ram_mb"], 2048)
        self.assertEqual(policy["disk_gb"], 40)
        self.assertEqual(policy["docker_enabled"], 1)

    def test_peer_policy_handles_none(self):
        self.assertEqual(node_mesh.peer_policy(None), node_policy.DEFAULTS)

    def test_update_peer_policy_keeps_legacy_limit_columns_in_sync(self):
        node_id = self._node("https://b.test")
        node_mesh.update_peer_policy(
            self.db, node_id,
            {"cpu_cores": 12, "ram_mb": 12288, "disk_gb": 300, "max_vps": 5},
            synced=False,
        )
        row = self.db.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
        self.assertEqual(row["default_cpu"], 12)
        self.assertEqual(row["cpu_limit_cores"], 12)
        self.assertEqual(row["default_ram_mb"], 12288)
        self.assertEqual(row["ram_limit_mb"], 12288)
        self.assertEqual(row["default_disk_gb"], 300)
        self.assertEqual(row["disk_limit_gb"], 300)
        self.assertEqual(row["policy_synced"], 0)

    def test_stats_do_not_clobber_an_unsynced_desired_plan(self):
        node_id = self._node("https://c.test")
        node_mesh.update_peer_policy(
            self.db, node_id, {"cpu_cores": 16, "plan_name": "Pushed"},
            synced=False,
        )
        # Peer still reports its old plan because the push failed.
        node_mesh.update_peer_stats(
            self.db, "https://c.test", 0, 0, 0, 0,
            policy={"cpu_cores": 4, "plan_name": "Old"},
        )
        row = self.db.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
        self.assertEqual(row["default_cpu"], 16)
        self.assertEqual(row["plan_name"], "Pushed")
        self.assertEqual(row["policy_synced"], 0)

    def test_matching_stats_acknowledge_the_plan(self):
        node_id = self._node("https://d.test")
        desired = node_mesh.update_peer_policy(
            self.db, node_id, {"cpu_cores": 8}, synced=False,
        )
        node_mesh.update_peer_stats(
            self.db, "https://d.test", 0, 0, 0, 0, policy=desired,
        )
        row = self.db.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
        self.assertEqual(row["policy_synced"], 1)

    def test_overflow_skips_offline_disabled_and_full_peers(self):
        now = int(time.time())
        self._node("https://offline.test", last_seen=now - 600)
        self._node("https://disabled.test", enabled=0)
        self._node("https://no-overflow.test", accept_overflow=0)
        self._node("https://full.test", vps_count=10, max_vps=10)
        picked = self._node("https://ok.test", vps_count=3, max_vps=10)
        url, secret = node_mesh.get_peer_for_overflow(self.db)
        row = self.db.execute("SELECT * FROM nodes WHERE id=?", (picked,)).fetchone()
        self.assertEqual(url, "https://ok.test")
        self.assertEqual(secret, row["shared_secret"])

    def test_overflow_returns_none_when_nothing_is_eligible(self):
        self._node("https://full.test", vps_count=10, max_vps=10)
        self.assertEqual(node_mesh.get_peer_for_overflow(self.db), (None, None))

    def test_push_payload_carries_the_local_plan(self):
        self._node("https://peer.test")
        node_policy.save_local({"plan_name": "Push me"}, self.path)
        with mock.patch.object(node_mesh, "get_node_url",
                               return_value="https://this.test"), \
             mock.patch.object(node_mesh.requests, "post") as post:
            node_mesh.push_stats_to_peers(self.db, 0, 0, 0, 0)
        self.assertTrue(post.called)
        payload = post.call_args.kwargs["json"]
        self.assertEqual(payload["policy"]["plan_name"], "Push me")


class VpsPlanIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="vps-plan-")
        self.path = os.path.join(self.tmp, "panel.db")
        self.patch = mock.patch.object(vps, "DB", self.path)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_defaults_come_from_the_node_plan(self):
        node_policy.save_local({
            "cpu_cores": 3, "ram_mb": 3072, "disk_gb": 55,
            "extra_ports": 7, "enabled": 1,
        }, self.path)
        self.assertEqual(vps.get_free_vps_cpu(), 3)
        self.assertEqual(vps.get_free_vps_ram(), 3072)
        self.assertEqual(vps.get_free_vps_disk(), 55)
        self.assertEqual(vps.get_extra_ports_per_vps(), 7)
        self.assertTrue(vps.is_provisioning_enabled())

    def test_paused_node_rejects_creation(self):
        node_policy.save_local({"enabled": 0}, self.path)
        self.assertFalse(vps.is_provisioning_enabled())
        with self.assertRaises(RuntimeError):
            vps.create_vps_container("someone")

    def test_recorded_vps_plan_survives_a_plan_change(self):
        old_meta = {"cpu": 2, "ram_mb": 2048, "disk_gb": 20,
                    "plan_name": "Legacy LXC", "docker_enabled": 0,
                    "backend": "lxc"}
        with mock.patch.object(vps, "_load_meta", return_value=old_meta):
            before = vps.get_vps_plan("vps-old")
        node_policy.save_local({"cpu_cores": 32, "ram_mb": 65536,
                                "disk_gb": 500, "plan_name": "New"}, self.path)
        with mock.patch.object(vps, "_load_meta", return_value=old_meta):
            after = vps.get_vps_plan("vps-old")
        self.assertEqual(before, after)
        self.assertEqual(after["cpu_cores"], 2)
        self.assertEqual(after["plan_name"], "Legacy LXC")
        self.assertFalse(after["docker_enabled"])

    def test_disabling_docker_only_affects_the_new_rootfs(self):
        root = os.path.join(self.tmp, "new-root")
        os.makedirs(os.path.join(root, "usr", "bin"))
        os.makedirs(os.path.join(root, "var", "lib", "docker"))
        docker = os.path.join(root, "usr", "bin", "docker")
        open(docker, "w").close()
        self.assertFalse(vps._apply_docker_policy(root, False))
        self.assertFalse(os.path.exists(docker))
        self.assertFalse(os.path.exists(os.path.join(root, "var", "lib", "docker")))

    def test_enabling_docker_installs_into_the_new_rootfs(self):
        root = os.path.join(self.tmp, "new-root")
        os.makedirs(root)
        with mock.patch.object(vps, "_install_docker_in_root",
                               return_value=True) as install:
            self.assertTrue(vps._apply_docker_policy(root, True))
        install.assert_called_once_with(root)


class AdminPlanRouteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="admin-plan-")
        self.db_path = os.path.join(self.tmp, "panel.db")
        self.patches = [
            mock.patch.object(app_mod, "DB", self.db_path),
            mock.patch.object(app_mod, "get_max_vps_per_node", return_value=150),
            mock.patch.object(app_mod.node_mesh, "get_node_url",
                              return_value="https://this.test"),
            mock.patch.object(app_mod.node_mesh, "NODE_CODE", "12345678"),
        ]
        for p in self.patches:
            p.start()
        self._orig_get_db = app_mod.get_db
        app_mod.get_db = self.get_db
        app_mod.init_db()

        db = self.get_db()
        now = int(time.time())
        db.execute(
            "INSERT INTO users(id,username,password,signup_ip,is_admin,created_at) "
            "VALUES(1,'root',?,?,1,?)",
            (generate_password_hash("pw"), "10.0.0.1", now),
        )
        db.execute(
            "INSERT INTO users(id,username,password,signup_ip,is_admin,created_at) "
            "VALUES(2,'member',?,?,0,?)",
            (generate_password_hash("pw"), "10.0.0.2", now),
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
        for p in reversed(self.patches):
            p.stop()
        app_mod.get_db = self._orig_get_db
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
        self.assertIn(self.anon.get("/admin/nodes").status_code, (302, 401))
        self.assertEqual(self.member.get("/admin/nodes").status_code, 403)
        self.assertEqual(self.admin.get("/admin/nodes").status_code, 200)
        self.assertEqual(
            self.member.post("/admin/nodes/local/policy").status_code, 403)

    def test_local_plan_post_persists_and_audits(self):
        resp = self.post(self.admin, "/admin/nodes/local/policy", {
            "plan_name": "Workshop", "cpu_cores": "6", "ram_mb": "6144",
            "disk_gb": "100", "max_vps": "25", "extra_ports": "4",
            "disk_budget_gb": "2048", "min_free_disk_gb": "8",
            "enabled": "1", "accept_overflow": "1", "docker_enabled": "1",
        })
        self.assertEqual(resp.status_code, 302)

        policy = node_policy.read_local(self.db_path)
        self.assertEqual(policy["plan_name"], "Workshop")
        self.assertEqual(policy["cpu_cores"], 6)
        self.assertEqual(policy["max_vps"], 25)

        db = self.get_db()
        audit = db.execute(
            "SELECT action,target FROM admin_audit ORDER BY id DESC LIMIT 1"
        ).fetchone()
        db.close()
        self.assertEqual(audit["action"], "node_plan_updated")

    def test_unchecked_box_turns_the_option_off(self):
        node_policy.save_local({"enabled": 1, "docker_enabled": 1}, self.db_path)
        # A browser omits unchecked checkboxes entirely.
        self.post(self.admin, "/admin/nodes/local/policy", {
            "plan_name": "Paused", "cpu_cores": "4", "ram_mb": "4096",
            "disk_gb": "80", "max_vps": "10", "extra_ports": "2",
            "disk_budget_gb": "100", "min_free_disk_gb": "1",
        })
        policy = node_policy.read_local(self.db_path)
        self.assertEqual(policy["enabled"], 0)
        self.assertEqual(policy["docker_enabled"], 0)
        self.assertEqual(policy["accept_overflow"], 0)

    def test_invalid_values_are_clamped_not_rejected_with_500(self):
        resp = self.post(self.admin, "/admin/nodes/local/policy", {
            "plan_name": "Clamp", "cpu_cores": "9999", "ram_mb": "1",
            "disk_gb": "-4", "max_vps": "0", "extra_ports": "99",
            "disk_budget_gb": "0", "min_free_disk_gb": "-1",
        })
        self.assertEqual(resp.status_code, 302)
        policy = node_policy.read_local(self.db_path)
        self.assertEqual(policy["cpu_cores"], 256)
        self.assertEqual(policy["ram_mb"], 256)
        self.assertEqual(policy["disk_gb"], 1)
        self.assertEqual(policy["max_vps"], 1)
        self.assertEqual(policy["extra_ports"], 20)

    def test_peer_plan_pushes_and_records_sync(self):
        db = self.get_db()
        cur = db.execute(
            "INSERT INTO nodes(url,shared_secret,connected_at,last_seen) "
            "VALUES(?,?,?,?)",
            ("https://peer.test", "peer-secret", int(time.time()),
             int(time.time())),
        )
        node_id = cur.lastrowid
        db.commit()
        db.close()

        with mock.patch.object(app_mod.node_mesh, "push_peer_policy",
                               return_value=(True, "Applied")) as push:
            resp = self.post(
                self.admin, f"/admin/nodes/{node_id}/policy",
                {"plan_name": "Peer plan", "cpu_cores": "2", "ram_mb": "2048",
                 "disk_gb": "30", "max_vps": "6", "extra_ports": "1",
                 "disk_budget_gb": "500", "min_free_disk_gb": "2",
                 "enabled": "1"},
            )
        self.assertEqual(resp.status_code, 302)
        push.assert_called_once()
        self.assertEqual(push.call_args.args[0], "https://peer.test")

        db = self.get_db()
        row = db.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
        db.close()
        self.assertEqual(row["plan_name"], "Peer plan")
        self.assertEqual(row["default_cpu"], 2)
        self.assertEqual(row["policy_synced"], 1)

    def test_failed_peer_push_keeps_the_edit_unsynced(self):
        db = self.get_db()
        cur = db.execute(
            "INSERT INTO nodes(url,shared_secret,connected_at,last_seen) "
            "VALUES(?,?,?,?)",
            ("https://down.test", "peer-secret", int(time.time()),
             int(time.time())),
        )
        node_id = cur.lastrowid
        db.commit()
        db.close()

        with mock.patch.object(app_mod.node_mesh, "push_peer_policy",
                               return_value=(False, "connection refused")):
            resp = self.post(
                self.admin, f"/admin/nodes/{node_id}/policy",
                {"plan_name": "Offline edit", "cpu_cores": "5"},
            )
        self.assertEqual(resp.status_code, 302)
        db = self.get_db()
        row = db.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
        db.close()
        self.assertEqual(row["plan_name"], "Offline edit")
        self.assertEqual(row["policy_synced"], 0)

    def test_peer_plan_route_404_style_redirect_for_missing_node(self):
        with mock.patch.object(app_mod.node_mesh, "push_peer_policy") as push:
            resp = self.post(self.admin, "/admin/nodes/999/policy",
                             {"plan_name": "Ghost"})
        self.assertEqual(resp.status_code, 302)
        push.assert_not_called()

    def test_policy_api_requires_a_valid_peer_secret(self):
        client = app_mod.app.test_client()
        resp = client.get("/api/node/policy",
                          headers={"X-Node-Url": "https://peer.test",
                                   "Authorization": "wrong"})
        self.assertEqual(resp.status_code, 403)

    def test_policy_api_round_trips_for_a_paired_peer(self):
        db = self.get_db()
        now = int(time.time())
        db.execute(
            "INSERT INTO nodes(url,shared_secret,connected_at,last_seen) "
            "VALUES(?,?,?,?)",
            ("https://peer.test", "peer-secret", now, now),
        )
        db.commit()
        db.close()
        client = app_mod.app.test_client()
        headers = {"X-Node-Url": "https://peer.test",
                   "Authorization": "peer-secret"}
        read = client.get("/api/node/policy", headers=headers)
        self.assertEqual(read.status_code, 200)
        self.assertEqual(read.get_json()["policy"]["cpu_cores"],
                         node_policy.DEFAULTS["cpu_cores"])
        pushed = client.post("/api/node/policy", headers=headers,
                             json={"policy": {"plan_name": "From peer",
                                              "cpu_cores": 9}})
        self.assertEqual(pushed.status_code, 200)
        self.assertEqual(pushed.get_json()["policy"]["cpu_cores"], 9)
        self.assertEqual(node_policy.read_local(self.db_path)["plan_name"],
                         "From peer")


class OverflowApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="overflow-api-")
        self.db_path = os.path.join(self.tmp, "panel.db")
        self.patches = [
            mock.patch.object(app_mod, "DB", self.db_path),
            mock.patch.object(app_mod, "get_max_vps_per_node", return_value=150),
            mock.patch.object(app_mod, "is_provisioning_enabled",
                              lambda: node_policy.read_local(self.db_path)["enabled"]),
            mock.patch.object(app_mod, "can_create_vps", return_value=(True, 0)),
        ]
        for p in self.patches:
            p.start()
        self._orig_get_db = app_mod.get_db
        app_mod.get_db = self.get_db
        app_mod.init_db()
        db = self.get_db()
        now = int(time.time())
        db.execute(
            "INSERT INTO nodes(url,shared_secret,connected_at,last_seen) "
            "VALUES(?,?,?,?)",
            ("https://peer.test", "peer-secret", now, now),
        )
        db.commit()
        db.close()
        app_mod.app.config.update(TESTING=True)
        self.client = app_mod.app.test_client()
        self.headers = {"X-Node-Url": "https://peer.test",
                        "Authorization": "peer-secret"}

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        app_mod.get_db = self._orig_get_db
        shutil.rmtree(self.tmp, ignore_errors=True)

    def get_db(self):
        db = sqlite3.connect(self.db_path, timeout=15)
        db.row_factory = sqlite3.Row
        return db

    def test_unauthorized_overflow_request_is_rejected(self):
        resp = self.client.post("/api/node/create_vps",
                                headers={"X-Node-Url": "https://peer.test",
                                         "Authorization": "bad"},
                                json={"username": "x"})
        self.assertEqual(resp.status_code, 403)

    def test_peer_cannot_choose_its_own_specs(self):
        node_policy.save_local({"cpu_cores": 2, "ram_mb": 2048,
                                "disk_gb": 30, "plan_name": "Receiver"}, self.db_path)
        captured = {}

        def fake_create(username):
            captured["username"] = username
            return ("vps-receiver", None)

        with mock.patch.object(app_mod, "create_vps_container",
                               side_effect=fake_create), \
             mock.patch.object(app_mod, "get_vps_plan",
                               return_value={"plan_name": "Receiver",
                                             "docker_enabled": True}):
            resp = self.client.post(
                "/api/node/create_vps", headers=self.headers,
                json={"username": "vps-9", "cpu": 64, "ram_mb": 65536,
                      "disk_gb": 900},
            )
        self.assertEqual(resp.status_code, 200)
        # The peer's requested numbers never reach the creator.
        self.assertEqual(captured["username"], "vps-9")
        self.assertNotIn("cpu", resp.get_json())

    def test_disabled_receiver_refuses_overflow(self):
        node_policy.save_local({"enabled": 0}, self.db_path)
        with mock.patch.object(app_mod, "create_vps_container") as create:
            resp = self.client.post("/api/node/create_vps",
                                    headers=self.headers,
                                    json={"username": "vps-9"})
        self.assertEqual(resp.status_code, 503)
        create.assert_not_called()


if __name__ == "__main__":
    unittest.main()
