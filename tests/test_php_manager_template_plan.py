"""Tests for the command-free PHP template and dependency plan."""

import json
from pathlib import Path
from copy import deepcopy
import unittest

from libs.app.php_manager.catalog import (
    PlatformMismatchError,
    VersionSelectionError,
    select_version,
)
from libs.app.php_manager.planning import build_dependency_plan
from libs.app.php_manager.template import (
    TemplateValidationError,
    default_template_path,
    load_template,
    validate_template,
)


PLATFORM = {"os_id": "ubuntu", "version_id": "24.04", "codename": "noble", "arch": "x86_64"}

OBSERVED = {
    "8.2": {
        "modules": ["memcached", "redis"],
        "abis": [{"php_api": "20220829", "php_extension_build": "API20220829,NTS"}],
        "cli_installations": [{"sapi": "cli", "status": "observed"}],
        "fpm_installations": [],
        "services": [],
        "libraries": {},
        "tools": {},
    },
    "8.5": {
        "modules": ["imagick"],
        "abis": [
            {
                "php_api": "20250925",
                "php_extension_build": "API20250925,NTS",
                "zend_extension_build": "API420250925,NTS",
                "extension_dir": "/usr/lib/php/20250925",
            }
        ],
        "cli_installations": [
            {
                "sapi": "cli",
                "status": "observed",
                "version": "8.5.3",
                "binary": "/usr/bin/php8.5",
            }
        ],
        "fpm_installations": [],
        "services": [{"unit": "php8.5-fpm.service", "state": "active"}],
        "libraries": {},
        "tools": {},
    },
}


class PHPTemplatePlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.template = load_template(default_template_path())

    def test_template_catalog_and_shared_profiles(self):
        self.assertEqual(
            set(self.template["catalog"]),
            {"7.4", "8.2", "8.3", "8.4", "8.5", "8.6"},
        )
        self.assertEqual(
            self.template["profiles"]["8.5"]["capabilities"],
            self.template["profiles"]["8.6"]["capabilities"],
        )
        self.assertEqual(self.template["catalog"]["7.4"]["lifecycle"], "legacy")
        self.assertEqual(self.template["profiles"]["8.5"]["capabilities"]["apcu"]["module"], "apcu")
        serialized = json.dumps(self.template, sort_keys=True).lower()
        self.assertNotIn("apt", serialized)
        self.assertNotIn("shell", serialized)
        self.assertNotIn("command", serialized)

    def test_platform_mismatch_blocks_before_version_selection(self):
        with self.assertRaises(PlatformMismatchError):
            select_version(self.template, "8.5", {**PLATFORM, "version_id": "22.04"}, OBSERVED)

    def test_legacy_requires_explicit_opt_in(self):
        with self.assertRaises(VersionSelectionError):
            select_version(self.template, "7.4", PLATFORM, OBSERVED)
        selected = select_version(
            self.template,
            "7.4",
            PLATFORM,
            OBSERVED,
            allow_legacy=True,
        )
        self.assertEqual(selected["lifecycle"], "legacy")
        self.assertEqual(selected["status"], "no_build_profile")

    def test_plan_separates_extensions_library_abi_and_media_tools(self):
        plan = build_dependency_plan(
            self.template,
            "8.5",
            PLATFORM,
            OBSERVED,
            {"imagick": True, "media_mpeg": True},
        )
        self.assertEqual(plan["schema"], "phpsys-plan/v1")
        self.assertTrue(plan["read_only"])
        self.assertFalse(plan["apply_supported"])
        self.assertFalse(plan["writes_performed"])
        self.assertEqual(plan["build_policy"]["origin"], "phpsys")
        self.assertFalse(plan["build_policy"]["adopt_existing_distro"])
        self.assertEqual(plan["status"], "blocked")
        by_key = {
            (item["capability"], item.get("tool", "")): item
            for item in plan["dependencies"]
        }
        self.assertEqual(by_key[("imagick", "")]["status"], "needs_abi_verification")
        self.assertEqual(by_key[("media_mpeg", "ffmpeg")]["status"], "missing")
        self.assertEqual(by_key[("media_mpeg", "ffprobe")]["status"], "missing")
        self.assertEqual(by_key[("redis", "")]["status"], "disabled_by_policy")
        self.assertEqual(by_key[("xdebug", "")]["status"], "disabled_by_policy")
        serialized = json.dumps(plan, sort_keys=True).lower()
        self.assertNotIn("apt", serialized)
        self.assertNotIn("shell", serialized)
        self.assertNotIn("command", serialized)

    def test_plan_keeps_xdebug_development_only_and_client_services_separate(self):
        plan = build_dependency_plan(
            self.template,
            "8.5",
            PLATFORM,
            OBSERVED,
            {"xdebug": True, "redis": True, "memcached": True},
        )
        by_capability = {
            item["capability"]: item
            for item in plan["dependencies"]
            if item["kind"] == "php_extension"
        }
        self.assertEqual(by_capability["xdebug"]["status"], "missing")
        self.assertTrue(by_capability["xdebug"]["dev_only"])
        self.assertEqual(by_capability["redis"]["status"], "missing")
        self.assertEqual(by_capability["redis"]["service"]["mode"], "local_or_remote")
        self.assertEqual(by_capability["memcached"]["status"], "missing")
        self.assertTrue(any("development_only" in warning for warning in plan["warnings"]))

    def test_unobserved_86_requires_build_and_abi_verification(self):
        plan = build_dependency_plan(self.template, "8.6", PLATFORM, OBSERVED)
        self.assertEqual(
            plan["version_selection"]["status"],
            "requires_build_and_abi_verification",
        )
        self.assertEqual(plan["status"], "blocked")

    def test_observed_runtime_without_abi_stays_blocked(self):
        observed = deepcopy(OBSERVED)
        observed["8.5"]["abis"] = []
        plan = build_dependency_plan(self.template, "8.5", PLATFORM, observed)
        self.assertEqual(plan["version_selection"]["status"], "requires_abi_verification")
        self.assertEqual(plan["status"], "blocked")

    def test_invalid_template_cannot_smuggle_mutation_fields(self):
        with self.assertRaises(TemplateValidationError):
            validate_template({"schema": "phpsys-template/v1", "command": "apt install php"})


if __name__ == "__main__":
    unittest.main()
