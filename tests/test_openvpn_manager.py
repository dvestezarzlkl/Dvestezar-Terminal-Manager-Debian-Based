from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import shlex
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.JBLibs.systemdService import c_service_status
from libs.app.menus.app_46_openvpn_manager import inventory as vpn


_NOW = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)
_LEGACY = """server 10.77.0.0 255.255.254.0
topology subnet
client-config-dir servers/fixture/ccd
ca keys/fixture/ca.crt
status servers/fixture/logs/status.log 30
status-version 1
log-append servers/fixture/logs/openvpn.log
<key>
client-config-dir /outside-the-fixture
</key>
"""
_STATUS_V1 = """OpenVPN CLIENT LIST
Updated,now
Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since
fixture-a,127.0.0.1:1234,100,200,now
ROUTING TABLE
Virtual Address,Common Name,Real Address,Last Ref
GLOBAL STATS
END
"""
_CA_INDEX = (
    "V\t271228120000Z\t\t01\tunknown\t/CN=fixture-a\n"
    "V\t251228120000Z\t\t02\tunknown\t/CN=fixture-expired\n"
    "R\t271228120000Z\t261227120000Z\t03\tunknown\t/CN=fixture-revoked\n"
)


class OpenVPNInventoryTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        self.root = base / "etc" / "openvpn"
        self.roots = vpn.Roots(self.root, base / "run", base / "log", base / "init" / "openvpn", ())
        self.write("legacy.conf", _LEGACY)
        self.write("openvpn-ssl-fixture.cnf", "[ ca ]\ndefault_ca = fixture_ca\n")
        self.write("keys/fixture/ca.crt", "synthetic path marker")
        self.write("keys/fixture/index.txt", _CA_INDEX)
        self.write("keys/fixture/custom_serial", "04\n")
        self.write("servers/fixture/ccd/fixture-a", 'ifconfig-push 10.77.0.10 255.255.254.0\n'
                   'iroute 192.0.2.0 255.255.255.0\npush "route 198.51.100.0 255.255.255.0"\n')
        self.write("servers/fixture/logs/status.log", _STATUS_V1, touch=True)
        self.write("servers/fixture/logs/openvpn.log", "synthetic log")
        (self.root / "clients" / "fixture" / "fixture-a").mkdir(parents=True)
        (self.root / "server").mkdir()
        (self.root / "client").mkdir()

    def write(self, name: str, text: str, touch: bool = False) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        if touch:
            os.utime(path, (_NOW.timestamp(), _NOW.timestamp()))
        return path

    def unit(
        self, config: str = "legacy.conf", cwd: Path | None = None,
        *, legacy_cd: bool = True, active: str = "active", extra: str = "",
    ) -> c_service_status:
        unit = c_service_status()
        unit.LoadState = "loaded"
        unit.ActiveState = active
        unit.SubState = "running" if active == "active" else "dead"
        unit.WorkingDirectory = str(cwd or self.root)
        cli_cd = f"--cd {shlex.quote(self.root.as_posix())} " if legacy_cd else ""
        unit.ExecStart = (
            "{ path=/usr/sbin/openvpn ; argv[]=/usr/sbin/openvpn "
            f"{cli_cd}--config {shlex.quote(config)} {extra} ; ignore_errors=no ; }}"
        )
        return unit

    def test_legacy_server_paths_and_public_metadata(self) -> None:
        row = vpn.inspect_instance("openvpn@legacy.service", self.unit(), self.roots, _NOW)
        self.assertEqual(row.role, vpn.Role.SERVER)
        self.assertTrue(row.running)
        self.assertEqual(row.config, self.root / "legacy.conf")
        self.assertEqual(row.ccd_directory, self.root / "servers/fixture/ccd")
        self.assertEqual(row.ca_index, self.root / "keys/fixture/index.txt")
        self.assertEqual(row.certificates, vpn.CertificateCounts(1, 1, 1))
        self.assertEqual(row.ccd, vpn.CCDCounts(1, 1, 1, 1, 0))
        self.assertEqual(row.status_file, self.root / "servers/fixture/logs/status.log")
        self.assertEqual(row.log_file, self.root / "servers/fixture/logs/openvpn.log")
        self.assertEqual(row.sessions, 1)
        self.assertEqual(row.issues, ())

    def test_fixture_duplicate_ip_and_outdated_status(self) -> None:
        self.write("servers/fixture/ccd/fixture-b", "ifconfig-push 10.77.0.10 255.255.254.0\n")
        status = self.root / "servers/fixture/logs/status.log"
        os.utime(status, (_NOW.timestamp() - 150,) * 2)
        row = vpn.inspect_instance("openvpn@legacy.service", self.unit(), self.roots, _NOW)
        self.assertIsNone(row.sessions)
        self.assertIsNotNone(row.ccd)
        assert row.ccd is not None
        self.assertEqual(row.ccd.duplicate_ips, 1)
        self.assertIn(vpn.Issue.CCD_CONFLICT, row.issues)
        self.assertIn(vpn.Issue.STATUS_UNVERIFIED, row.issues)

    def test_standard_working_directory_and_v2_v3_status(self) -> None:
        certificate = self.root / "keys" / "fixture" / "ca.crt"
        self.write("server/example.conf", "server 10.77.0.0 255.255.254.0\ntopology subnet\n"
                   f"ca {shlex.quote(certificate.as_posix())}\n")
        for version, separator in ((2, ","), (3, "\t")):
            with self.subTest(version=version):
                path = self.write("status.log", "\n".join((
                    separator.join(("HEADER", "CLIENT_LIST", "Common Name", "Real Address")),
                    separator.join(("CLIENT_LIST", "fixture", "127.0.0.1")), "END", "",
                )), touch=True)
                unit = self.unit("example.conf", self.root / "server", legacy_cd=False,
                                 extra=f"--status {shlex.quote(path.as_posix())} --status-version {version}")
                row = vpn.inspect_instance("openvpn-server@example.service", unit, self.roots, _NOW)
                self.assertEqual(row.config, self.root / "server" / "example.conf")
                self.assertEqual(row.sessions, 1)
                self.assertEqual(row.issues, ())

    def test_untrusted_paths_includes_and_missing_config(self) -> None:
        for path, issue in (
            ("../outside.conf", vpn.Issue.UNSAFE_PATH),
            ("missing.conf", vpn.Issue.CONFIG_UNREADABLE),
            ("included.conf", vpn.Issue.CONFIG_UNSUPPORTED),
        ):
            self.write("included.conf", "config other.conf\n")
            row = vpn.inspect_instance("openvpn@legacy.service", self.unit(path), self.roots, _NOW)
            self.assertIn(issue, row.issues)
            self.assertIsNone(row.sessions)

    def test_unverified_ca_and_status_stay_unknown(self) -> None:
        self.write("keys/fixture/index.txt", "misformatted\n")
        self.write("servers/fixture/logs/status.log", "OpenVPN CLIENT LIST\n", touch=True)
        row = vpn.inspect_instance("openvpn@legacy.service", self.unit(), self.roots, _NOW)
        self.assertIsNone(row.certificates)
        self.assertIsNone(row.sessions)
        self.assertIn(vpn.Issue.CA_UNVERIFIED, row.issues)
        self.assertIn(vpn.Issue.STATUS_UNVERIFIED, row.issues)

    def test_template_instances_use_the_jblibs_constructor_contract(self) -> None:
        self.write("client/local.conf", "client\n")
        client = self.unit("local.conf", self.root / "client", legacy_cd=False)
        start = c_service_status()
        start.LoadState = "loaded"
        start.ExecStart = "{ path=/bin/true ; argv[]=/bin/true ; ignore_errors=no ; }"
        statuses = {"openvpn": start, "legacy": self.unit(), "local": client}
        with patch.object(vpn, "haveSystemd", return_value=True), patch.object(vpn, "c_service") as service:
            service.s_units_files.return_value = [
                SimpleNamespace(unit_file=name) for name in ("openvpn.service", "openvpn@.service")
            ]
            service.s_units.return_value = [
                SimpleNamespace(unit=name) for name in ("openvpn@legacy.service", "openvpn-client@local.service")
            ]
            service.side_effect = lambda name, instance: SimpleNamespace(
                status=lambda: statuses[instance or name]
            )
            state = vpn.inspect_inventory(self.roots, _NOW)

        service.assert_any_call("openvpn", "legacy")
        service.assert_any_call("openvpn-client", "local")
        self.assertEqual(state.layout.unit_files, ("openvpn.service", "openvpn@.service"))
        self.assertIn(self.root / "openvpn-ssl-fixture.cnf", state.layout.ca_profiles)
        self.assertEqual({row.role for row in state.instances}, {vpn.Role.SERVER, vpn.Role.CLIENT})

    def test_clean_server_without_discoverable_systemd(self) -> None:
        empty = self.root / "missing"
        roots = vpn.Roots(empty, empty / "run", empty / "log", empty / "init", ())
        with patch.object(vpn, "haveSystemd", return_value=False), patch.object(vpn, "c_service") as service:
            state = vpn.inspect_inventory(roots, _NOW)
        service.assert_not_called()
        self.assertFalse(state.layout.systemd_available)
        self.assertEqual(state.layout.config_files, ())
        self.assertEqual(state.instances, ())

    def test_external_symlink_and_late_working_directory_are_unverified(self) -> None:
        outside = self.root.parent / "outside.conf"
        outside.write_text("client\n", encoding="utf-8")
        (self.root / "link.conf").symlink_to(outside)
        late_cd = self.unit(legacy_cd=False, extra=f"--cd {shlex.quote(self.root.as_posix())}")
        for instance in (self.unit("link.conf"), late_cd):
            row = vpn.inspect_instance("openvpn@legacy.service", instance, self.roots, _NOW)
            self.assertEqual(row.issues, (vpn.Issue.UNSAFE_PATH,))

    def test_czech_startup_and_diagnostics_use_the_normal_menu(self) -> None:
        from libs.JBLibs.helper import setLng
        setLng("cs-CZ")
        from libs.app.menus.app_46_openvpn_manager import menu as ui

        row = vpn.inspect_instance("openvpn@legacy.service", self.unit("missing.conf"), self.roots, _NOW)
        layout = vpn.StartupLayout(True, ((self.root, True),), True, ("openvpn@.service",), (), (), True)
        with patch.object(ui, "inspect_inventory", return_value=vpn.Inventory(layout, (row,))):
            app = ui.menu()
            app.onEnterMenu()
            app.onShowMenu()
        self.assertEqual(ui.TXT_VPN_LAYOUT, "Struktura spuštění")
        self.assertEqual(ui.TXT_VPN_DIAG, "Diagnostika")
        self.assertEqual(ui._running(vpn.Instance("openvpn@unknown.service", None)),
                         ui.text_color(ui.TXT_VPN_UNKNOWN, ui.en_color.BRIGHT_BLACK))