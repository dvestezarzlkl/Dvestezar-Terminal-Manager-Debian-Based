"""Deterministic template, unique IDs, passive-only transport and LLD contracts."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest
import uuid

import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("monitoring_template_builder", ROOT / ".github/scripts/build_monitoring_template.py")
assert SPEC is not None and SPEC.loader is not None
BUILDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILDER)


class MonitoringTemplateTests(unittest.TestCase):
    def test_committed_template_matches_builder(self) -> None:
        actual = yaml.safe_load((ROOT / "assets/zabbix/template_sysapps_7.0.yaml").read_text())
        self.assertEqual(actual, BUILDER.build())

    def test_ids_are_unique_stable_v4_and_no_shell_key_exists(self) -> None:
        ids = []
        keys = []

        def walk(value: object) -> None:
            if isinstance(value, dict):
                for key, child in value.items():
                    if key == "uuid":
                        ids.append(child)
                    if key == "key":
                        keys.append(child)
                    walk(child)
            elif isinstance(value, list):
                for child in value:
                    walk(child)

        walk(BUILDER.build())
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(uuid.UUID(hex=value).version == 4 for value in ids))
        self.assertFalse(any("system.run" in key or "sudo" in key for key in keys))
        self.assertEqual(len({key for key in keys if key.startswith("vfs.")}), 1)

    def test_discovery_errors_do_not_become_empty_and_null_never_becomes_zero(self) -> None:
        template = BUILDER.build()["zabbix_export"]["templates"][0]
        self.assertEqual(len(template["discovery_rules"]), 2)
        for rule in template["discovery_rules"]:
            self.assertEqual(rule["type"], "DEPENDENT")
            step = rule["preprocessing"][0]
            self.assertIn("collection_state==='unknown'", step["parameters"][0])
            self.assertEqual(step["error_handler"], "DISCARD_VALUE")
            for item in rule["item_prototypes"]:
                self.assertIn("Observation unknown", item["preprocessing"][-1]["parameters"][0])
                self.assertEqual(item["preprocessing"][-1]["error_handler"], "DISCARD_VALUE")

    def test_stale_cache_is_detected_even_when_agent_keeps_returning_old_json(self) -> None:
        triggers = BUILDER.build()["zabbix_export"]["triggers"]
        freshness = next(row for row in triggers if "stale" in row["name"])
        self.assertIn("fuzzytime", freshness["expression"])
        self.assertIn("nodata", freshness["expression"])
