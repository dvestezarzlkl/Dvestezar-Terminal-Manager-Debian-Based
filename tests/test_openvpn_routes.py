from __future__ import annotations

from ipaddress import IPv4Network
import os
import unittest

from libs.app.menus.app_46_openvpn_manager import client_provision as clients, routes, server_setup
from tests import test_openvpn_server_setup as fixtures


@unittest.skipUnless(os.name == "posix", "OpenVPN managed CCD files")
class OpenVpnRoutesTests(unittest.TestCase):
    setUp = fixtures.OpenVpnServerSetupTests.setUp
    refresh = fixtures.OpenVpnServerSetupTests.refresh

    def target(self):
        return clients.load_target(self.refresh(self.draft.unit, self.roots), self.roots)

    def create(self):
        server_setup.create_server(server_setup.review_server(self.draft, self.roots))
        return self.target()

    def add(self, cn, selected=()):
        target = self.target()
        draft = clients.ClientDraft(cn, cn, clients.available_addresses(target, self.roots).examples()[0], target.host, 365, routes=selected)
        return clients.add_client(target, draft, roots=self.roots, refresh=self.refresh)

    def test_catalogue_new_client_ccd_and_explicit_change_preserve_ip_and_manual_options(self) -> None:
        target = self.create()
        route = routes.CCDRoute("office", IPv4Network("192.168.77.0/24"))
        original_config = target.instance.config.read_bytes()
        routes.save_catalogue(target, routes.load_catalogue(target), (route,))
        self.assertEqual(target.instance.config.read_bytes(), original_config)
        self.assertEqual(tuple(target.ccd.iterdir()), ())
        self.add("client-one", (route,))
        target = self.target()
        path = target.ccd / "client-one"
        self.assertIn('push "route 192.168.77.0 255.255.255.0"', path.read_text())
        self.assertEqual(routes.selected_routes(target, "client-one"), (route,))
        with path.open("a") as stream:
            stream.write('# manual option\npush "dhcp-option DNS 192.168.77.1"\n')
        before_index = target.ca.index.read_bytes()
        routes.apply_ccd_routes(target, "client-one", ())
        text = path.read_text()
        self.assertIn("ifconfig-push 10.253.85.2 255.255.255.0", text)
        self.assertIn('# manual option\npush "dhcp-option DNS 192.168.77.1"', text)
        self.assertNotIn("# SysApps route: office", text)
        self.assertEqual(target.ca.index.read_bytes(), before_index)

    def test_iroute_requires_server_route_and_unique_lan_owner(self) -> None:
        target = self.create()
        row = routes.CCDRoute("branch", IPv4Network("192.168.79.0/24"), routes.RouteKind.BEHIND_CLIENT)
        routes.save_catalogue(target, routes.load_catalogue(target), (row,))
        with self.assertRaises(routes.RouteError):
            routes.validate_routes(target, (row,))
        with target.instance.config.open("a") as stream:
            stream.write("route 192.168.79.0 255.255.255.0\n")
        self.add("owner", (row,))
        with self.assertRaises(routes.RouteError):
            self.add("conflicting-owner", (row,))
        self.assertFalse((target.ccd / "conflicting-owner").exists())

    def test_stale_catalogue_used_definitions_overlaps_and_bad_blocks_are_rejected(self) -> None:
        target = self.create()
        old = routes.load_catalogue(target)
        row = routes.CCDRoute("test", IPv4Network("192.168.78.0/24"))
        routes.save_catalogue(target, old, (row,))
        with self.assertRaises(routes.RouteError):
            routes.save_catalogue(target, old, ())
        self.add("assigned", (row,))
        target = self.target()
        with self.assertRaises(routes.RouteError):
            routes.save_catalogue(target, routes.load_catalogue(target), ())
        with self.assertRaises(routes.RouteError):
            routes.save_catalogue(target, routes.load_catalogue(target), (routes.CCDRoute("overlap", target.network),))
        with self.assertRaises(routes.RouteError):
            routes.replace_ccd_routes("# BEGIN SysApps CCD routes\n", ())
        with self.assertRaises(routes.RouteError):
            routes.render_ccd_routes((routes.CCDRoute("bad\nname", row.network),))
