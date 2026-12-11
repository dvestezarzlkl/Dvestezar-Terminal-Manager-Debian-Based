from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
import os
import stat
import tempfile
import unittest
from unittest.mock import patch

from libs.app.hub.managed_user_profile_cache import (
    ManagedUserProfileCache,
    ManagedUserProfileCacheError,
    apply_hub_update,
    load_cache,
    save_cache,
    request_detach,
)
from libs.app.hub.managed_user_profiles import managed_user_profile_hash
from libs.app.hub.models import (
    HubManagedUserProfileDesired,
    HubManagedUserProfilesUpdate,
)


def _raw(username="alice"):
    return {
        "format": "jb-desired-state",
        "version": 1,
        "metadata": {
            "kind": "identity.user-template",
            "template_version": 1,
            "name": username,
            "portable": True,
        },
        "targets": [{
            "selectors": [{
                "kind": "device",
                "value": f"__template__:identity.user:{username}",
            }],
            "operations": [{
                "id": f"identity.user:{username}",
                "capability": "identity.user",
                "action": "ensure",
                "subject": username,
                "params": {
                    "account": {
                        "home": f"/home/{username}",
                        "shell": "/bin/bash",
                        "primary_group": username,
                        "groups": {"mode": "ensure", "ensure": []},
                    },
                    "privilege": {
                        "sudo": True,
                        "sudo_nopasswd_managed": False,
                        "dialout": False,
                    },
                    "password": {
                        "has_password": True,
                        "locked": False,
                        "secret_policy": "keep-local",
                    },
                    "totp": {
                        "mode": "off",
                        "secret_policy": "keep-local",
                        "secret_initialized": False,
                        "secret_safe": False,
                    },
                    "ssh": {
                        "authorized_keys": {"mode": "ensure", "keys": []},
                        "access": {
                            "password": {
                                "mode": "off", "source_lists": [],
                                "sources": [], "resolved_sources": [],
                            },
                            "public_key": {
                                "mode": "any", "source_lists": [],
                                "sources": [], "resolved_sources": [],
                            },
                            "password_totp": False,
                        },
                    },
                },
            }],
        }],
        "resources": {},
    }


def _desired(username="alice"):
    raw = _raw(username)
    return HubManagedUserProfileDesired(
        username=username,
        ownership_mode="TEMPLATE-AUDIT",
        profile_key="admins",
        revision=2,
        state_sha256=managed_user_profile_hash(raw),
        document=raw,
    )


class ManagedUserProfileCacheTests(unittest.TestCase):
    def test_roundtrip_is_atomic_0600_and_validated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cache.json"
            save_cache(
                ManagedUserProfileCache("machine-1", (_desired(),)),
                path,
            )
            loaded = load_cache(path)
            self.assertEqual(loaded.machine_id, "machine-1")
            self.assertEqual(loaded.assignments[0].revision, 2)
            self.assertEqual(
                stat.S_IMODE(path.stat().st_mode),
                0o600,
            )

    def test_apply_empty_update_replaces_cache_for_detach(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cache.json"
            save_cache(
                ManagedUserProfileCache("machine-1", (_desired(),)),
                path,
            )
            update = HubManagedUserProfilesUpdate(
                machine_id="machine-1",
                generated_at=datetime.now(timezone.utc),
                assignments=(),
            )
            with patch(
                "libs.app.hub.managed_user_profile_cache.cache_path",
                return_value=path,
            ):
                apply_hub_update(update)
            self.assertEqual(load_cache(path).assignments, ())

    def test_detach_request_is_persistent_and_scoped_to_cached_user(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cache.json"
            save_cache(
                ManagedUserProfileCache("machine-1", (_desired(),)),
                path,
            )
            request_detach("alice", path)
            loaded = load_cache(path)
            self.assertEqual(loaded.detach_requests, ("alice",))
            with self.assertRaisesRegex(
                ManagedUserProfileCacheError,
                "no cached",
            ):
                request_detach("bob", path)

    def test_hash_mismatch_is_rejected(self):
        item = _desired()
        bad = HubManagedUserProfileDesired(
            username=item.username,
            ownership_mode=item.ownership_mode,
            profile_key=item.profile_key,
            revision=item.revision,
            state_sha256="0" * 64,
            document=item.document,
        )
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(
                ManagedUserProfileCacheError,
                "state hash mismatch",
            ):
                save_cache(
                    ManagedUserProfileCache("machine-1", (bad,)),
                    Path(tmp) / "cache.json",
                )

    def test_symlink_cache_is_rejected(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlink not available")
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target.json"
            target.write_text("{}", encoding="utf-8")
            link = Path(tmp) / "cache.json"
            link.symlink_to(target)
            with self.assertRaisesRegex(
                ManagedUserProfileCacheError,
                "Unsafe",
            ):
                load_cache(link)


class ManagedUserProfileProviderTests(unittest.TestCase):
    def test_provider_reports_semantic_live_hash_only(self):
        from libs.app.hub.sys_hub_plg import managed_user_profiles as provider
        desired = _desired()
        live = _raw()
        live["metadata"]["portable"] = False
        live["metadata"]["exported_at"] = "2026-12-11T12:00:00+00:00"
        with patch.object(
            provider,
            "load_cache",
            return_value=ManagedUserProfileCache(
                "machine-1",
                (desired,),
                ("alice",),
            ),
        ), patch.object(
            provider,
            "export_user_template",
            return_value=live,
        ):
            snapshot = provider.hub_collect(
                SimpleNamespace(machine_id="machine-1")
            )
        self.assertEqual(snapshot.min_schema_version, 14)
        item = snapshot.items[0]
        self.assertEqual(item.cached_revision, 2)
        self.assertEqual(
            item.observed_sha256,
            managed_user_profile_hash(live, require_portable=False),
        )
        self.assertEqual(item.audit_error, "")
        self.assertTrue(item.detach_requested)

    def test_provider_reports_export_failure_without_mutation(self):
        from libs.app.hub.sys_hub_plg import managed_user_profiles as provider
        desired = _desired()
        with patch.object(
            provider,
            "load_cache",
            return_value=ManagedUserProfileCache("machine-1", (desired,)),
        ), patch.object(
            provider,
            "export_user_template",
            side_effect=RuntimeError("read failed"),
        ):
            snapshot = provider.hub_collect(
                SimpleNamespace(machine_id="machine-1")
            )
        self.assertEqual(snapshot.items[0].observed_sha256, "")
        self.assertIn("RuntimeError", snapshot.items[0].audit_error)
        self.assertFalse(snapshot.items[0].detach_requested)


if __name__ == "__main__":
    unittest.main()
