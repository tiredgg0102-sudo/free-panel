"""Regression tests for VPS start/status and LXC runtime fallbacks."""

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import vps


NAME = "vps-test"
PORT = 10022


class VpsStatusFallbackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="vps-lifecycle-")
        self.root = os.path.join(self.tmp, NAME)
        os.makedirs(os.path.join(self.root, "etc", "ssh"), exist_ok=True)
        os.makedirs(os.path.join(self.root, "run"), exist_ok=True)
        with open(os.path.join(self.root, "etc", "ssh", "sshd_config"), "w") as f:
            f.write(f"Port {PORT}\n")
        with open(os.path.join(self.root, "run", "sshd.pid"), "w") as f:
            f.write("4242\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _status(self, cmdline, pids=None, meta_state="running",
                listener=True):
        meta = {"state": meta_state, "port": PORT}
        with mock.patch.object(vps, "_path", return_value=self.root), \
             mock.patch.object(vps, "_pids_in", return_value=pids or []), \
             mock.patch.object(vps, "_load_meta", return_value=meta), \
             mock.patch.object(vps, "_proc_cmdline", return_value=cmdline), \
             mock.patch.object(vps, "_port_has_listener", return_value=listener), \
             mock.patch.object(vps.os, "kill", return_value=None):
            return vps.get_vps_status(NAME)["status"]

    def test_pidfile_sshd_counts_as_running_without_proc_root_match(self):
        """LXC/PRoot hide /proc/<pid>/root; the pidfile still proves sshd is up."""
        self.assertEqual(
            self._status(["/usr/sbin/sshd", "-p", str(PORT)]),
            "running",
        )

    def test_dead_pidfile_does_not_fake_running(self):
        self.assertEqual(
            self._status(["/usr/bin/python3"]),
            "stopped",
        )

    def test_pidfile_for_a_different_port_is_ignored(self):
        self.assertEqual(
            self._status(["/usr/sbin/sshd", "-p", "10099"]),
            "stopped",
        )

    def test_live_sshd_without_listener_is_not_reported_running(self):
        self.assertEqual(
            self._status(["/usr/sbin/sshd", "-p", str(PORT)], listener=False),
            "stopped",
        )

    def test_vps_pids_include_sshd_tree_when_proc_root_lookup_is_empty(self):
        with mock.patch.object(vps, "_pids_in", return_value=[]), \
             mock.patch.object(vps, "_sshd_master_pid", return_value=4242), \
             mock.patch.object(vps, "_child_pids",
                               side_effect=lambda pid: [4243] if pid == 4242 else []):
            self.assertEqual(vps._vps_pids(NAME), [4242, 4243])

    def test_kill_all_uses_fallback_pid_tree(self):
        with mock.patch.object(vps, "_vps_pids", return_value=[10, 11]), \
             mock.patch.object(vps.os, "kill") as kill:
            vps._kill_all(NAME)
        self.assertEqual([c.args for c in kill.call_args_list],
                         [(10, vps._SIGKILL), (11, vps._SIGKILL)])


class StartVpsHonestyTests(unittest.TestCase):
    def test_start_returns_error_when_backend_does_not_reach_running(self):
        meta = {"port": PORT, "state": "stopped"}
        with mock.patch.object(vps, "_load_meta", return_value=meta), \
             mock.patch.object(vps, "_save_meta") as save, \
             mock.patch.object(vps, "_start_sshd", return_value=(True, "")), \
             mock.patch.object(vps, "get_vps_status",
                               return_value={"status": "stopped"}):
            result = vps.start_vps(NAME)
        self.assertIn("error", result)
        self.assertEqual(meta["state"], "stopped")
        save.assert_called()

    def test_start_reports_success_only_after_status_is_running(self):
        meta = {"port": PORT, "state": "stopped"}
        with mock.patch.object(vps, "_load_meta", return_value=meta), \
             mock.patch.object(vps, "_save_meta"), \
             mock.patch.object(vps, "_start_sshd", return_value=(True, "")), \
             mock.patch.object(vps, "get_vps_status",
                               return_value={"status": "running"}):
            result = vps.start_vps(NAME)
        self.assertEqual(result, {"status": "started"})
        self.assertEqual(meta["state"], "running")


class HostKeyConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="vps-hostkeys-")
        self.root = os.path.join(self.tmp, NAME)
        os.makedirs(os.path.join(self.root, "etc", "ssh"), exist_ok=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _touch_key(self, keytype):
        with open(os.path.join(self.root, "etc", "ssh",
                               f"ssh_host_{keytype}_key"), "w") as f:
            f.write("key\n")

    def test_missing_ecdsa_key_is_not_written_to_config(self):
        self._touch_key("rsa")
        self._touch_key("ed25519")
        cfg = vps._sshd_config(PORT, self.root)
        self.assertIn("HostKey /etc/ssh/ssh_host_rsa_key", cfg)
        self.assertIn("HostKey /etc/ssh/ssh_host_ed25519_key", cfg)
        self.assertNotIn("ssh_host_ecdsa_key", cfg)

    def test_fresh_root_keeps_all_hostkey_entries(self):
        cfg = vps._sshd_config(PORT, self.root)
        self.assertIn("ssh_host_rsa_key", cfg)
        self.assertIn("ssh_host_ecdsa_key", cfg)
        self.assertIn("ssh_host_ed25519_key", cfg)

    def test_missing_keys_are_generated_including_ecdsa(self):
        with mock.patch.object(vps, "_path", return_value=self.root), \
             mock.patch.object(vps, "_chroot_run"), \
             mock.patch.object(vps.subprocess, "run") as run:
            vps._ensure_host_keys(NAME)
        generated = {c.args[0][3] for c in run.call_args_list}
        self.assertEqual(generated, {"rsa", "ecdsa", "ed25519"})


class DeviceFallbackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="vps-devices-")
        self.root = os.path.join(self.tmp, NAME)
        os.makedirs(os.path.join(self.root, "dev"), exist_ok=True)
        os.makedirs(os.path.join(self.root, "tmp"), exist_ok=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_mknod_failure_binds_host_device_nodes(self):
        with mock.patch.object(vps.os, "mknod", side_effect=OSError("denied")), \
             mock.patch.object(vps, "_mount_bind", return_value=True) as bind:
            vps._mkdir_devices(self.root, bind_fallback=True)
        mounted = {c.args[0] for c in bind.call_args_list}
        self.assertIn("/dev/null", mounted)
        self.assertIn("/dev/urandom", mounted)

    def test_no_bind_attempt_without_opt_in(self):
        with mock.patch.object(vps.os, "mknod", side_effect=OSError("denied")), \
             mock.patch.object(vps, "_mount_bind", return_value=True) as bind:
            vps._mkdir_devices(self.root)
        bind.assert_not_called()

    def test_regular_file_placeholder_is_rebound_after_umount(self):
        target = os.path.join(self.root, "dev", "null")
        with open(target, "w"):
            pass
        with mock.patch.object(vps.os, "mknod", side_effect=OSError("denied")), \
             mock.patch.object(vps, "_mount_bind", return_value=True) as bind:
            vps._mkdir_devices(self.root, bind_fallback=True)
        self.assertIn(
            mock.call("/dev/null", target),
            bind.call_args_list,
        )

    def test_failed_bind_removes_placeholder_instead_of_leaving_fake_device(self):
        target = os.path.join(self.root, "dev", "null")
        with mock.patch.object(vps.os, "mknod", side_effect=OSError("denied")), \
             mock.patch.object(vps, "_mount_bind", return_value=False):
            vps._mkdir_devices(self.root, bind_fallback=True)
        self.assertFalse(os.path.exists(target))


if __name__ == "__main__":
    unittest.main(verbosity=2)
