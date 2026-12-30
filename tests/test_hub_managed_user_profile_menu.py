from __future__ import annotations

from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.app.hub import menu_managed_user_profiles as menu


class ManagedUserProfileHubMenuTests(unittest.TestCase):
    @staticmethod
    def _row(
        *,
        host="server-1",
        user="alice",
        mode="TEMPLATE-AUDIT",
        profile="admins",
        drift="drift",
    ):
        return SimpleNamespace(
            hostname=host,
            machine_id=f"{host}-id",
            username=user,
            ownership_mode=mode,
            profile_key=profile,
            desired_revision=4,
            desired_sha256="a" * 64,
            cached_revision=4,
            cached_sha256="a" * 64,
            observed_sha256="b" * 64,
            last_applied_revision=2,
            drift_state=drift,
            audit_error="",
            reported_at=None,
            detached_at=None,
        )

    def test_inventory_is_read_only_and_renders_revision_drift(self):
        screen = menu.HubManagedUserProfilesMenu()
        row = self._row()
        profiles = (
            SimpleNamespace(profile_key="admins", revision=4),
            SimpleNamespace(profile_key="operators", revision=2),
        )
        with patch.object(screen, "_load", return_value=(profiles, [row])):
            screen.onShowMenu()

        self.assertIn((menu.TXT_HUB_MANAGED_PROFILE_PROFILES, "2"), list(screen.subTitle))
        rendered = next(
            item for item in screen.menu
            if getattr(item, "choice", None) == "0"
        )
        self.assertIn("admins", rendered.label)
        self.assertIn("4", rendered.label)
        self.assertIn("drift", rendered.label)
        choices = {
            getattr(item, "choice", None)
            for item in screen.menu
            if item is not None and getattr(item, "choice", None)
        }
        self.assertEqual(choices, {"0", "f"})

    def test_local_cli_actor_has_read_permission_only(self):
        actor = menu.HubManagedUserProfilesMenu._actor()
        self.assertEqual(actor.subject, "sys_apps-local-read")
        self.assertIn("identity.profile.read", actor.permissions)
        self.assertNotIn("identity.profile.write", actor.permissions)

    def test_filter_matches_profile_mode_and_host(self):
        screen = menu.HubManagedUserProfilesMenu()
        rows = [
            self._row(host="server-a", profile="admins", mode="TEMPLATE-SYNC"),
            self._row(host="server-b", user="bob", profile="ops", drift="in_sync"),
        ]
        fake_admin = SimpleNamespace(
            list_profiles=lambda actor: (),
            list_host_states=lambda actor: tuple(rows),
        )
        with (
            patch.object(menu, "HubDatabase"),
            patch.object(menu, "HubSettings"),
            patch.object(
                menu,
                "HubManagedUserProfileAdmin",
                return_value=fake_admin,
            ),
        ):
            screen.filterText = "ops server-b"
            self.assertEqual([row.hostname for row in screen._load()[1]], ["server-b"])
            screen.filterText = "template-sync"
            _, filtered = screen._load()
            self.assertEqual(len(filtered), 1)
            self.assertEqual(filtered[0].hostname, "server-a")


if __name__ == "__main__":
    unittest.main()
