from __future__ import annotations

import unittest
from unittest.mock import patch

from libs.app import cfg
from libs.app.hub.settings import (
    HUB_DB_ROUTE_AUTO,
    HUB_DB_ROUTE_LOCAL,
    HUB_DB_ROUTE_MAIN,
    HubSettings,
)


class HubDbRoutingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.previous = {
            key: getattr(cfg, key)
            for key in (
                "HUB_ENABLED",
                "HUB_DB_HOST",
                "HUB_DB_PORT",
                "HUB_DB_LOCAL_HOST",
                "HUB_DB_LOCAL_PORT",
                "HUB_DB_ROUTE",
                "HUB_DB_USER",
                "HUB_DB_PASSWORD",
                "HUB_DB_NAME",
                "HUB_DB_PREFIX",
                "HUB_CONNECT_TIMEOUT",
                "HUB_AUTO_SYNC",
            )
        }
        cfg.HUB_ENABLED = True
        cfg.HUB_DB_HOST = "i88.dvestezar.cz"
        cfg.HUB_DB_PORT = 3306
        cfg.HUB_DB_LOCAL_HOST = "sys_apps.local"
        cfg.HUB_DB_LOCAL_PORT = 33890
        cfg.HUB_DB_ROUTE = HUB_DB_ROUTE_AUTO
        cfg.HUB_DB_USER = "sysapps"
        cfg.HUB_DB_PASSWORD = "secret"
        cfg.HUB_DB_NAME = "sys_apps"
        cfg.HUB_DB_PREFIX = "sysapps_"
        cfg.HUB_CONNECT_TIMEOUT = 3
        cfg.HUB_AUTO_SYNC = True

    def tearDown(self) -> None:
        for key, value in self.previous.items():
            setattr(cfg, key, value)

    def test_auto_selects_local_after_tcp_probe(self) -> None:
        with patch(
            "libs.app.hub.settings._local_endpoint_reachable", return_value=True
        ) as probe:
            settings = HubSettings.from_cfg()

        self.assertEqual(settings.route, HUB_DB_ROUTE_AUTO)
        self.assertEqual(settings.source, HUB_DB_ROUTE_LOCAL)
        self.assertEqual((settings.host, settings.port), ("sys_apps.local", 33890))
        probe.assert_called_once_with("sys_apps.local", 33890)

    def test_auto_falls_back_to_main_when_local_probe_fails(self) -> None:
        with patch(
            "libs.app.hub.settings._local_endpoint_reachable", return_value=False
        ):
            settings = HubSettings.from_cfg()

        self.assertEqual(settings.source, HUB_DB_ROUTE_MAIN)
        self.assertEqual((settings.host, settings.port), ("i88.dvestezar.cz", 3306))

    def test_explicit_local_does_not_fallback_or_probe(self) -> None:
        cfg.HUB_DB_ROUTE = HUB_DB_ROUTE_LOCAL
        with patch(
            "libs.app.hub.settings._local_endpoint_reachable",
            side_effect=AssertionError("explicit local route must not probe"),
        ):
            settings = HubSettings.from_cfg()

        self.assertEqual(settings.source, HUB_DB_ROUTE_LOCAL)
        self.assertEqual((settings.host, settings.port), ("sys_apps.local", 33890))

    def test_central_export_keeps_main_profile_when_local_is_active(self) -> None:
        with patch(
            "libs.app.hub.settings._local_endpoint_reachable", return_value=True
        ):
            settings = HubSettings.from_cfg()

        exported = settings.export_dict()
        self.assertEqual(exported["host"], "i88.dvestezar.cz")
        self.assertEqual(exported["port"], 3306)
        self.assertNotIn("source", exported)
        self.assertNotIn("route", exported)
        self.assertNotIn("local_host", exported)
        self.assertNotIn("local_port", exported)


if __name__ == "__main__":
    unittest.main()
