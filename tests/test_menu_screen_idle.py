from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.JBLibs.c_menu import c_menu, MenuIdleState
from libs.app import menu_screen as screen


class DetachedMenuIdleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.home = c_menu(menu=[], quitEnable=False)
        self.home.idleExitSafe = True
        self.safe = MenuIdleState((self.home,), 1000)
        self.detached = screen.ScreenTarget("111.sysapps", False, 42)
        self.now = 0.0
        self.owner = SimpleNamespace(identity=SimpleNamespace(pid=112))
        from libs.app import cfg

        self.patches = [
            patch.object(cfg, "has_unsaved_changes", return_value=False),
            patch.object(screen, "inspect_lock_owner", return_value=self.owner),
            patch.object(screen, "target", return_value=self.detached),
            patch.object(screen, "runtime_operation_active", return_value=False),
            patch.object(screen.time, "monotonic", side_effect=lambda: self.now),
        ]
        _, self.owner_mock, self.target, self.busy, _ = [p.start() for p in self.patches]
        for p in self.patches:
            self.addCleanup(p.stop)

    def test_local_timeout_and_invalid_value_fallback(self) -> None:
        from libs.app import cfg

        for value in (0, -1, float("nan"), "invalid"):
            with patch.object(cfg, "MENU_DETACHED_IDLE_SECONDS", value):
                self.assertEqual(screen.DetachedMenuIdle().timeout_seconds, 900)
        with patch.object(cfg, "MENU_DETACHED_IDLE_SECONDS", 3):
            self.assertEqual(screen.DetachedMenuIdle().timeout_seconds, 3)

    def test_unsaved_global_config_blocks_even_a_readonly_child(self) -> None:
        from libs.app import cfg

        policy = screen.DetachedMenuIdle(10)
        policy.should_close(self.safe)
        self.now = 100
        with patch.object(cfg, "has_unsaved_changes", return_value=True):
            self.assertFalse(policy.should_close(self.safe))
        self.now = 101
        self.assertFalse(policy.should_close(self.safe))

    def test_default_and_continuous_detached_deadline(self) -> None:
        policy = screen.DetachedMenuIdle()
        self.assertEqual(policy.timeout_seconds, 900)
        self.assertFalse(policy.should_close(self.safe))
        self.now = 899
        self.assertFalse(policy.should_close(self.safe))
        self.now = 900
        self.assertTrue(policy.should_close(self.safe))
        for value in (0, -1, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                screen.DetachedMenuIdle(value)

    def test_reconnect_resets_deadline_even_if_the_terminal_does_not_type(self) -> None:
        policy = screen.DetachedMenuIdle(10)
        self.assertFalse(policy.should_close(self.safe))
        self.now = 9
        self.target.return_value = replace(self.detached, attached=True)
        self.assertFalse(policy.should_close(self.safe))
        self.target.return_value = self.detached
        self.now = 11
        self.assertFalse(policy.should_close(self.safe))
        self.now = 20
        self.assertFalse(policy.should_close(self.safe))
        self.now = 21
        self.assertTrue(policy.should_close(self.safe))

    def test_unknown_owner_draft_or_operation_cannot_expire(self) -> None:
        policy = screen.DetachedMenuIdle(10)
        self.assertFalse(policy.should_close(self.safe))
        self.now = 100
        dirty = c_menu(menu=[], quitEnable=False)
        self.assertFalse(policy.should_close(MenuIdleState((self.home, dirty), 100)))
        self.busy.return_value = True
        self.assertFalse(policy.should_close(self.safe))
        self.busy.return_value = False
        self.target.return_value = None
        self.assertFalse(policy.should_close(self.safe))
        self.target.return_value = self.detached
        self.owner_mock.return_value = None
        self.assertFalse(policy.should_close(self.safe))
        self.owner_mock.return_value = self.owner
        self.now = 101
        self.assertFalse(policy.should_close(self.safe))
        self.now = 110
        self.assertFalse(policy.should_close(self.safe))
        self.now = 111
        self.assertTrue(policy.should_close(self.safe))

    def test_work_finishing_starts_a_fresh_input_wait(self) -> None:
        policy = screen.DetachedMenuIdle(10)
        policy.should_close(self.safe)
        self.now = 1000
        self.assertFalse(policy.should_close(replace(self.safe, idle_seconds=0)))
        self.now = 1009
        self.assertFalse(policy.should_close(replace(self.safe, idle_seconds=9)))
        self.now = 1010
        self.assertTrue(policy.should_close(replace(self.safe, idle_seconds=10)))

    def test_reattach_or_changed_socket_at_the_boundary_preserves_the_menu(self) -> None:
        for changed in (None, replace(self.detached, inode=77), replace(self.detached, attached=True)):
            with self.subTest(changed=changed):
                policy = screen.DetachedMenuIdle(10)
                self.target.return_value = self.detached
                self.target.side_effect = None
                policy.should_close(self.safe)
                self.now += 20
                self.target.side_effect = [self.detached, changed]
                self.assertFalse(policy.should_close(self.safe))
