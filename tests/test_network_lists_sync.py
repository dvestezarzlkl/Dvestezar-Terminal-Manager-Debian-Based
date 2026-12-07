from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.app.hub.models import HubNetworkList, HubNetworkListsUpdate
from libs.app.hub.network_lists_store import network_lists_hash
from libs.app import network_lists_sync
from libs.app.network_lists import NetworkListError, NetworkLists


class NetworkListsSyncTests(unittest.TestCase):
    @staticmethod
    def _update(revision: int = 4) -> HubNetworkListsUpdate:
        lists = (
            HubNetworkList("home", ("203.0.113.8/32",)),
            HubNetworkList("vpn", ("10.8.88.0/23", "2001:db8::/64")),
            HubNetworkList("work", ("192.0.2.0/24",)),
        )
        return HubNetworkListsUpdate(
            revision=revision,
            generated_at=datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc),
            policy_hash=network_lists_hash(lists),
            lists=lists,
        )

    def test_preexisting_local_lists_are_untracked_until_reconciled(self):
        local = NetworkLists({"work": ("192.0.2.0/24",)})
        self.assertTrue(
            network_lists_sync.is_untracked_local_state(
                network_lists_sync.NetworkListsHubState(),
                local,
            )
        )
        self.assertFalse(
            network_lists_sync.is_untracked_local_state(
                network_lists_sync.NetworkListsHubState(
                    hub_revision=4,
                    hub_hash="a" * 64,
                    synced_at="2026-12-07T12:00:00+00:00",
                ),
                local,
            )
        )
        self.assertFalse(
            network_lists_sync.is_untracked_local_state(
                network_lists_sync.NetworkListsHubState(),
                NetworkLists({}),
            )
        )

    def test_provider_marks_preexisting_lists_untracked_not_dirty(self):
        from libs.app.hub.sys_hub_plg import network_lists as provider

        local = NetworkLists({"work": ("192.0.2.0/24",)})
        with patch.object(
            provider, "load_network_lists", return_value=local
        ), patch.object(
            provider, "load_state",
            return_value=network_lists_sync.NetworkListsHubState(),
        ):
            snapshot = provider.hub_collect(
                SimpleNamespace(generated_at=None, machine_id="test")
            )
        status = snapshot.items[0]
        self.assertTrue(status.untracked)
        self.assertFalse(status.dirty)

    def test_hash_is_stable_across_list_name_order(self):
        first = (
            HubNetworkList("work", ("192.0.2.0/24",)),
            HubNetworkList("home", ("203.0.113.8/32",)),
        )
        second = tuple(reversed(first))
        self.assertEqual(network_lists_hash(first), network_lists_hash(second))

    def test_hub_update_replaces_clean_local_cache_and_marks_synced(self):
        update = self._update()
        local = NetworkLists({"work": ("198.51.100.0/24",)})
        with patch.object(
            network_lists_sync, "load", return_value=local
        ), patch.object(
            network_lists_sync, "local_hash",
            return_value=network_lists_sync.local_hash(local),
        ), patch.object(
            network_lists_sync, "load_state",
            return_value=network_lists_sync.NetworkListsHubState(),
        ), patch.object(
            network_lists_sync, "save"
        ) as save, patch.object(
            network_lists_sync, "mark_synced"
        ) as mark:
            network_lists_sync.apply_hub_update(update)

        saved = save.call_args.args[0]
        self.assertEqual(saved.lists["vpn"], ("10.8.88.0/23", "2001:db8::/64"))
        mark.assert_called_once_with(update)

    def test_dirty_local_cache_is_never_overwritten_by_different_hub_revision(self):
        update = self._update()
        local = NetworkLists({"work": ("198.51.100.0/24",)})
        with patch.object(
            network_lists_sync, "load", return_value=local
        ), patch.object(
            network_lists_sync, "local_hash",
            return_value=network_lists_sync.local_hash(local),
        ), patch.object(
            network_lists_sync, "load_state",
            return_value=network_lists_sync.NetworkListsHubState(
                hub_revision=3,
                hub_hash="a" * 64,
                dirty=True,
            ),
        ), patch.object(network_lists_sync, "save") as save:
            with self.assertRaises(NetworkListError):
                network_lists_sync.apply_hub_update(update)
        save.assert_not_called()

    def test_dirty_cache_with_identical_hash_only_clears_state(self):
        update = self._update()
        local = NetworkLists({
            item.name: tuple(item.networks)
            for item in update.lists
        })
        digest = network_lists_sync.local_hash(local)
        self.assertEqual(digest, update.policy_hash)
        with patch.object(
            network_lists_sync, "load", return_value=local
        ), patch.object(
            network_lists_sync, "local_hash", return_value=digest
        ), patch.object(
            network_lists_sync, "load_state",
            return_value=network_lists_sync.NetworkListsHubState(
                hub_revision=3,
                hub_hash="b" * 64,
                dirty=True,
            ),
        ), patch.object(
            network_lists_sync, "save"
        ) as save, patch.object(
            network_lists_sync, "mark_synced"
        ) as mark:
            network_lists_sync.apply_hub_update(update)
        save.assert_not_called()
        mark.assert_called_once_with(update)


if __name__ == "__main__":
    unittest.main()
