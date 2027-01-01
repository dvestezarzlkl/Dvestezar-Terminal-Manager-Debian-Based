from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import os
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from libs.app.hub.models import (
    HubContext, HubOpenVpnObservation, HubOpenVpnServer, HubProviderSnapshot, HubState, HubStatus,
)
from libs.app.hub.openvpn_store import _validate, replace_inventory
from libs.app.hub.provider_discovery import register_collectors
from libs.app.hub.runtime import HubRuntime
from libs.app.menus.app_46_openvpn_manager import hub_provider as provider, inventory as vpn
from tests import test_openvpn_manager as fixtures


class OpenVpnHubTest(unittest.TestCase):
    def setUp(self) -> None:
        self.site = fixtures.OpenVPNInventoryTest()
        self.site.setUp()
        self.addCleanup(self.site.doCleanups)
        self.layout = vpn.StartupLayout(True, (), False, (), (), (), True)
        self.context = HubContext(fixtures._NOW, "test-host")
        self.site.write("keys/fixture/index.txt", fixtures._CA_INDEX +
                        "R\t271228120000Z\t261226120000Z,keyCompromise\t04\tunknown\t/CN=fixture-a\n")
        self.site.write("legacy.conf", fixtures._LEGACY + "server-ipv6 fd00::/64\n")
        status = fixtures._STATUS_V1.replace(
            "GLOBAL STATS", "10.77.0.11,fixture-a,127.0.0.1:1234,now\nGLOBAL STATS",
        )
        self.site.write("servers/fixture/logs/status.log", status, touch=True)

    def instance(self) -> vpn.Instance:
        return vpn.inspect_instance("openvpn@legacy.service", self.site.unit(), self.site.roots, fixtures._NOW)

    def collect(self, *instances: vpn.Instance) -> HubProviderSnapshot:
        with patch.object(provider, "inspect_inventory", return_value=vpn.Inventory(self.layout, instances)):
            return provider.hub_collect(self.context)

    def server(self) -> HubOpenVpnServer:
        server, = self.collect(self.instance()).items
        assert isinstance(server, HubOpenVpnServer)
        _validate(server)
        return server

    def test_focal_client_only_host_uses_shared_systemd_listing(self) -> None:
        # Replay the legacy layout through the real JBLibs parser and OpenVPN collector.
        names = ("openvpn@legacy.service", "openvpn@remote.service")
        for config in ("legacy.conf", "remote.conf"):
            self.site.write(config, "client\ndev tun\n")
        umbrella = self.site.unit()
        umbrella.ExecStart = "{ path=/bin/true ; argv[]=/bin/true ; ignore_errors=no ; }"
        units = {"openvpn.service": umbrella, names[0]: self.site.unit(), names[1]: self.site.unit("remote.conf")}
        files = "openvpn@.service indirect enabled\nopenvpn.service enabled enabled\n"
        running = (
            "  UNIT LOAD ACTIVE SUB DESCRIPTION\n"
            "  openvpn.service loaded active exited OpenVPN service\n"
            "  openvpn@legacy.service loaded active running OpenVPN connection to legacy\n"
            "  openvpn@remote.service loaded active running OpenVPN connection to remote\n"
            "\n3 loaded units listed.\n"
        )
        with patch.object(vpn, "haveSystemd", return_value=True), patch.object(
            vpn, "_unit_status", side_effect=units.__getitem__,
        ), patch("libs.JBLibs.systemdService.subprocess.run") as run:
            run.side_effect = [subprocess.CompletedProcess([], 0, text, "") for text in (files, running, files, "")]
            inventory = vpn.inspect_inventory(self.site.roots, fixtures._NOW)
            incomplete = vpn.inspect_inventory(self.site.roots, fixtures._NOW)

        self.assertEqual([item.unit for item in inventory.instances], list(names))
        self.assertTrue(all(item.role is vpn.Role.CLIENT and item.running for item in inventory.instances))
        with patch.object(provider, "inspect_inventory", side_effect=[inventory, incomplete]):
            self.assertEqual(provider.hub_collect(self.context).items, ())
            with self.assertRaisesRegex(ValueError, "discovery incomplete"):
                provider.hub_collect(self.context)

    def test_only_servers_and_public_fields_repeated_cn_history(self) -> None:
        instance = self.instance()
        server = self.server()
        self.assertEqual((server.network, server.network_v6), ("10.77.0.0/23", "fd00::/64"))
        self.assertEqual((server.protocol, server.port, server.status_state), ("udp", 1194, "verified"))
        self.assertEqual(server.status_at, fixtures._NOW)
        first, expired, revoked = server.clients
        self.assertEqual((first.common_name, first.fixed_ip, first.vpn_ips, first.online),
                         ("fixture-a", "10.77.0.10", ("10.77.0.11",), True))
        self.assertFalse(expired.online)
        self.assertEqual(expired.certificates[0].state, "expired")
        self.assertEqual(revoked.certificates[0].state, "revoked")
        self.assertEqual({c.state for c in first.certificates}, {"valid", "revoked"})
        before = next(c for c in first.certificates if c.serial == "04")
        self.assertEqual(before.revoked_at, datetime(2026, 12, 26, 12, tzinfo=timezone.utc))
        self.assertIsNone(before.in_crl)
        client = vpn.Instance("openvpn@local.service", True, vpn.Role.CLIENT)
        second = replace(instance, unit="openvpn-server@other.service")
        snapshot = self.collect(instance, client, second)
        self.assertEqual([s.unit for s in snapshot.items], [instance.unit, second.unit])
        self.assertEqual(self.collect(client).items, ())
        self.assertEqual(self.collect().items, ())
        for private in ("127.0.0.1", "fixture/ccd", "198.51.100", "192.0.2", "keyCompromise",
                        "management", "openvpn.log", "legacy.conf", "index.txt", "/etc/", "private_key"):
            self.assertNotIn(private, repr(snapshot))

    def test_stale_stopped_and_unlinked_never_infer_offline(self) -> None:
        os.utime(self.site.root / "servers/fixture/logs/status.log", (fixtures._NOW.timestamp() - 150,) * 2)
        stale = self.server()
        self.assertEqual(stale.status_state, "stale")
        self.assertTrue(all(c.online is None and not c.vpn_ips for c in stale.clients))
        self.assertEqual(stale.clients[0].fixed_ip, "10.77.0.10")
        stopped = vpn.inspect_instance("openvpn@legacy.service", self.site.unit(active="inactive"),
                                       self.site.roots, fixtures._NOW)
        row, = self.collect(stopped).items
        self.assertEqual(row.status_state, "stopped")
        self.assertIsNone(row.clients[0].online)
        self.site.write("legacy.conf", fixtures._LEGACY + "username-as-common-name\n")
        unlinked = self.server()
        self.assertEqual(unlinked.status_state, "unlinked")
        self.assertTrue(all(c.online is None and c.fixed_ip is None and c.ccd_state == "unknown"
                            for c in unlinked.clients))

    def test_incomplete_scan_and_unsafe_input_cannot_replace_previous_rows(self) -> None:
        instance = self.instance()
        for bad in (replace(instance, role=vpn.Role.UNKNOWN), replace(instance, certificates=None),
                    replace(instance, issues=(vpn.Issue.CCD_UNVERIFIED,))):
            with self.assertRaisesRegex(ValueError, "incomplete"):
                self.collect(instance, bad)
        with patch.object(provider, "inspect_inventory", side_effect=OSError("/private/secret")):
            with self.assertRaises(ValueError) as error:
                provider.hub_collect(self.context)
        self.assertNotIn("secret", str(error.exception))
        self.layout = replace(self.layout, systemd_available=False)
        with self.assertRaises(ValueError):
            self.collect()

    def test_writer_refuses_malformed_source_duplicates_and_opaque_values(self) -> None:
        server = self.server()
        client = server.clients[0]
        for invalid in (
            replace(server, protocol="untrusted"),
            replace(server, clients=(client, client)),
            replace(server, clients=(replace(client, common_name="bad\nline"),)),
            replace(server, clients=(replace(client, vpn_ips=("127.0.0.1:1234",)),)),
            replace(server, clients=(replace(client, certificates=client.certificates * 2),)),
            replace(server, status_state="unknown"),
        ):
            with self.assertRaises(ValueError):
                _validate(invalid)
        cursor = Mock()
        with self.assertRaises(ValueError):
            replace_inventory(cursor, Mock(), 1, replace(self.collect(), source_key="foreign"))
        cursor.execute.assert_not_called()

    def test_schema_017_skips_collector_before_inspection(self) -> None:
        runtime = HubRuntime()
        register_collectors(runtime)
        key = provider.HUB_PROVIDER_KEY
        self.assertTrue(runtime.has_provider(key))
        registration = runtime._providers[key]
        self.assertEqual(registration.min_schema_version, 18)
        self.assertIsNone(registration.applier)
        runtime.status = HubStatus(HubState.READY, schema_version=17, latest_schema_version=18)
        database = Mock()
        with patch.object(provider, "inspect_inventory") as inspect:
            self.assertEqual(runtime._sync_registration(database, "host", key, registration), 0)
            inspect.assert_not_called()
            database.sync_provider.assert_not_called()

    def test_schema_gate_inside_actual_hub_menu(self) -> None:
        from libs.app.hub import menu as hub
        from libs.app.hub.settings import HubSettings
        settings = HubSettings(True, "127.0.0.1", 3306, "local", "", "vpn", "ci_", 3, False)
        for version in (17, 18):
            status = HubStatus(HubState.READY, schema_version=version, latest_schema_version=18)
            with (patch.object(hub.hub_runtime, "status", status),
                  patch.object(hub.HubSettings, "from_cfg", return_value=settings),
                  patch.object(hub, "effective_sync_mode", return_value="off")):
                app = hub.HubSettingsMenu()
                app.onShowMenu()
                item, = (i for i in app.menu if getattr(i, "choice", None) == "vpn")
                self.assertEqual(item.enabled, version == 18)
                self.assertIs(item.onSelect, hub.show_openvpn_inventory)

    def test_read_only_drilldown_and_failed_source_warning(self) -> None:
        from libs.JBLibs.helper import setLng
        setLng("cs-CZ")
        from libs.app.hub import menu_openvpn as ui
        record = HubOpenVpnObservation("vm.test", fixtures._NOW, False, self.server())
        rows = ui._clients(record)
        self.assertTrue(rows[0].still)
        self.assertEqual(len(rows), 5)
        self.assertEqual({entry.data[1].serial for entry in rows[1:]}, {"01", "02", "03", "04"})
        self.assertTrue(any("Odvolaný" in entry.label for entry in rows[1:]))
        self.assertIn("Poslední synchronizace", str(list(ui._title(record))))
        with (patch.object(ui.hub_runtime, "list_openvpn_inventory", return_value=(record,)),
              patch.object(ui, "select", side_effect=[
                  SimpleNamespace(item=ui._servers()[1]), SimpleNamespace(item=rows[1]),
                  SimpleNamespace(item=None), SimpleNamespace(item=None),
              ]), patch.object(ui._Detail, "run") as show):
            ui.show_openvpn_inventory(ui.c_menu_item("vpn"))
            show.assert_called_once()
