from __future__ import annotations

import configparser
from pathlib import Path
import tempfile
from types import ModuleType
import unittest
from unittest.mock import patch

from libs.app import cfg
from libs.JBLibs import helper


class ConfigIdleStateTests(unittest.TestCase):
    def setUp(self) -> None:
        for target, name, value in (
            (cfg, "_saved_values", None),
            (cfg, "MIN_WIDTH", 60),
            (cfg, "SERVER_URL", "fixture.invalid"),
        ):
            p = patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_serialization_is_shared_with_the_actual_writer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.object(helper, "load_config"):
            cfg.load()
            self.assertFalse(cfg.has_unsaved_changes())
            cfg.MIN_WIDTH = 70
            self.assertTrue(cfg.has_unsaved_changes())
            target = Path(tmp) / "config.ini"
            with patch.object(helper, "getConfigPath", return_value=target):
                cfg.save()
            self.assertFalse(cfg.has_unsaved_changes())
            parser = configparser.ConfigParser()
            parser.optionxform = str
            parser.read(target)
            self.assertEqual(dict(parser["globals"]), helper.config_values(cfg))
            self.assertNotIn("_saved_values", parser["globals"])
            cfg.SERVER_URL = "changed.invalid"
            self.assertTrue(cfg.has_unsaved_changes())

    def test_save_failure_keeps_the_previous_baseline(self) -> None:
        with patch.object(helper, "load_config"):
            cfg.load()
        cfg.MIN_WIDTH = 71
        with patch.object(helper, "save_config", side_effect=OSError("test failure")):
            with self.assertRaises(OSError):
                cfg.save()
        self.assertTrue(cfg.has_unsaved_changes())
        cfg.MIN_WIDTH = 60
        self.assertFalse(cfg.has_unsaved_changes())

    def test_only_persisted_fields_contribute_to_the_snapshot(self) -> None:
        module = ModuleType("fixture")
        module.VERSION = "ignored"
        module.MAIN_TITLE = "ignored"
        module._cache = "ignored"
        module.runtime = "ignored"
        module.ON = True
        module.COUNT = 2
        module.EMPTY = None
        module.TEXT = "fixture"
        module.ACTION = lambda: None
        self.assertEqual(helper.config_values(module), {
            "ON": "true", "COUNT": "2", "EMPTY": "null", "TEXT": '"fixture"',
        })
