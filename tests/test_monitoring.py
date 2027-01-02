"""Monitoring safety/health semantics; integration is exercised against real Zabbix."""

from __future__ import annotations

from dataclasses import asdict
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from libs.app.monitoring import cli, collectors, runtime
from libs.app.monitoring.models import (
    CifsObservation, NodeRedCollection, NodeRedObservation, SambaObservation,
    ServiceObservation, StatusSnapshot,
)


def good_snapshot() -> StatusSnapshot:
    service = ServiceObservation("smbd.service", 1, 1, 1, "active", "running")
    return StatusSnapshot(1, 1700000000, "test", "fixture", "1" * 32, 1,
                          SambaObservation("ok", service, 1, 1),
                          CifsObservation("ok", healthy=1), NodeRedCollection("ok"))


class CifsMonitoringTests(unittest.TestCase):
    def test_complete_set_is_observed_without_repair(self) -> None:
        from libs.JBLibs.sftp.sambaPoint import smbHelp
        configured = [("//127.0.0.1/sftp_mount_a", "/home/a/one"),
                      ("//127.0.0.1/sftp_mount_b", "/home/b/two")]
        live = [configured[0], ("//127.0.0.1/sftp_mount_old", "/home/old")]
        with patch.object(smbHelp, "getConfiguredManagedCIFS", return_value=configured), \
             patch.object(smbHelp, "getMountedManagedCIFS", return_value=live), \
             patch.object(smbHelp, "reconcileAllManagedCIFS") as repair:
            broken = collectors.collect_cifs()
            self.assertEqual((broken.healthy, broken.missing_count, broken.unexpected_count), (0, 1, 1))
            self.assertEqual(len(broken.mounts), 3)
            repair.assert_not_called()
        with patch.object(smbHelp, "getConfiguredManagedCIFS", return_value=configured), \
             patch.object(smbHelp, "getMountedManagedCIFS", return_value=configured):
            recovered = collectors.collect_cifs()
        self.assertEqual(recovered.healthy, 1)
        self.assertEqual(broken.mounts[0].id, recovered.mounts[0].id)

    def test_empty_is_known_and_read_failure_is_not_empty(self) -> None:
        from libs.JBLibs.sftp.sambaPoint import smbHelp
        with patch.object(smbHelp, "getConfiguredManagedCIFS", return_value=[]), \
             patch.object(smbHelp, "getMountedManagedCIFS", return_value=[]):
            self.assertEqual(collectors.collect_cifs().healthy, 1)
        unavailable = runtime.unknown_section("cifs", "collection_failed")
        self.assertIsNone(unavailable.healthy)
        self.assertIsNone(unavailable.configured_count)


class NodeRedMonitoringTests(unittest.TestCase):
    def test_instance_failure_does_not_hide_others_or_leak_parser_text(self) -> None:
        import libs.app.c_cfg as cfg_module
        import libs.app.c_service_node as service_module
        import libs.app.node_red_inventory as inventory

        def read(user: str) -> object:
            if user == "broken":
                raise ValueError("PASSWORD_HASH_MUST_NEVER_APPEAR")
            return SimpleNamespace(err="", port=1880, title="fixture", admin_users=["SECRET"])

        with patch.object(inventory, "getSysUsers", return_value=[(0, "broken"), (1, "good")]), \
             patch.object(cfg_module, "cfg_data", side_effect=read), \
             patch.object(service_module, "c_service_node"), \
             patch.object(collectors, "service_observation", return_value=ServiceObservation("fixture", 1, 1, 1)), \
             patch.object(collectors, "tcp_open", return_value=1):
            result = collectors.collect_node_red()
        self.assertEqual(result.collection_state, "partial")
        self.assertEqual(len(result.instances), 2)
        self.assertIsNone(result.instances[0].healthy)
        self.assertEqual(result.instances[1].healthy, 1)
        self.assertNotIn("SECRET", json.dumps(asdict(result)))
        self.assertNotIn("PASSWORD", json.dumps(asdict(result)))

    def test_untrusted_directory_name_never_reaches_legacy_config(self) -> None:
        import libs.app.c_cfg as cfg_module
        import libs.app.node_red_inventory as inventory
        with patch.object(inventory, "getSysUsers", return_value=[(0, "bad;command")]), \
             patch.object(cfg_module, "cfg_data") as reader:
            with self.assertRaises(ValueError):
                collectors.collect_node_red()
            reader.assert_not_called()


class MonitoringRuntimeTests(unittest.TestCase):
    def test_worker_failure_has_only_safe_reason(self) -> None:
        with patch.object(runtime.subprocess, "Popen", side_effect=OSError("secret")):
            result = runtime.collect_section("cifs")
        self.assertEqual(result.error_code, "collection_failed")
        self.assertNotIn("secret", json.dumps(asdict(result)))

    def test_worker_timeout_kills_only_its_own_group_and_keeps_unknown(self) -> None:
        process = Mock(pid=999999, returncode=None)
        process.communicate.side_effect = [subprocess.TimeoutExpired("collector", .01), ("", None)]
        process.__enter__ = Mock(return_value=process)
        process.__exit__ = Mock(return_value=False)
        with patch.object(runtime.subprocess, "Popen", return_value=process), \
             patch.object(runtime.os, "killpg") as kill:
            result = runtime.collect_section("node_red", timeout=.01)
        self.assertEqual(result.error_code, "collection_timeout")
        kill.assert_called_once_with(999999, runtime.signal.SIGKILL)

    def test_typed_roundtrip_and_report_bound(self) -> None:
        snapshot = good_snapshot()
        raw = json.loads(runtime.encode_snapshot(snapshot))
        self.assertEqual(runtime._decode("samba", json.dumps(raw["samba"])), snapshot.samba)
        self.assertEqual(runtime._decode("cifs", json.dumps(raw["cifs"])), snapshot.cifs)
        self.assertEqual(runtime._decode("node_red", json.dumps(raw["node_red"])), snapshot.node_red)
        with patch.object(runtime, "MAX_REPORT_BYTES", 10), self.assertRaises(ValueError):
            runtime.encode_snapshot(snapshot)

    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "managed fs cache needs POSIX root")
    def test_cache_atomic_permissions_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "monitoring"
            runtime.write_cache(good_snapshot(), directory=directory)
            path = directory / "status.json"
            before = path.read_bytes()
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            self.assertEqual(path.stat().st_uid, 0)
            path.unlink()
            victim = Path(temporary) / "victim"
            victim.write_text("unchanged")
            path.symlink_to(victim)
            with self.assertRaises(Exception):
                runtime.write_cache(good_snapshot(), directory=directory)
            self.assertEqual(victim.read_text(), "unchanged")
            self.assertTrue(before.startswith(b'{"schema_version":1'))

    def test_cli_misuse_and_unprivileged_do_not_collect(self) -> None:
        with patch.object(runtime, "collect_snapshot") as collect, patch.object(cli.os, "geteuid", return_value=1000):
            self.assertEqual(cli.main(["--json"]), 77)
            self.assertEqual(cli.main(["--json", "--enable"]), 2)
            collect.assert_not_called()

    def test_cli_health_failure_is_data_not_collection_failure(self) -> None:
        snapshot = good_snapshot()
        with patch.object(cli.os, "geteuid", return_value=0), \
             patch.object(runtime, "collect_snapshot", return_value=snapshot), \
             patch("sys.stdout", new_callable=StringIO) as out:
            self.assertEqual(cli.main(["--json"]), 0)
            self.assertEqual(json.loads(out.getvalue())["schema_version"], 1)

    def test_headless_imports_without_terminal_menu(self) -> None:
        code = ("import sys; from libs.app.monitoring.collectors import collect_cifs, collect_node_red; "
                "from libs.app.c_cfg import cfg_data; from libs.JBLibs.sftp.sambaPoint import smbHelp; "
                "assert 'libs.JBLibs.c_menu' not in sys.modules")
        result = subprocess.run([sys.executable, "-c", code], capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
