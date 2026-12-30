from __future__ import annotations

from contextlib import nullcontext
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.app import cfg
from libs.app import scheduler_state as state, scheduler_tick as tick
from libs.app import scheduled_release as gate
from libs.app import scheduler_retry as retry
from libs.app.self_updater import ReleaseTarget, UpdateAvailability


class SchedulerStateTests(unittest.TestCase):
    def test_persistent_history_and_pending_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            args = dict(path=directory / "state.json", owner_uid=os.getuid())
            history = state.load_history(**args)
            history.check.start(1000)
            history.check.finish(1002, "available", ok=True)
            history.available_version = "2.26.9"
            state.save_history(history, **args)
            self.assertEqual(state.load_history(**args), history)
            self.assertEqual(args["path"].stat().st_mode & 0o777, 0o600)
            pending_args = dict(path=directory / "pending.json", owner_uid=os.getuid())
            marker = state.begin_install("a" * 40, "b" * 40, "2.26.9", **pending_args)
            self.assertEqual(state.load_pending(**pending_args), marker)
            with self.assertRaises(state.SchedulerStateError):
                state.begin_install("a" * 40, "c" * 40, "2.26.10", **pending_args)
            state.finish_install(marker, **pending_args)
            self.assertIsNone(state.load_pending(**pending_args))
            args["path"].chmod(0o644)
            with self.assertRaises(state.SchedulerStateError):
                state.load_history(**args)

    def test_due_is_based_on_success_and_bounded_retry(self):
        job = state.Job(1000, 900, "failed")
        self.assertFalse(state.due(job, 1200, 1800))
        self.assertFalse(state.due(job, 1700, 1800))
        self.assertTrue(state.due(job, 2700, 1800))
        self.assertTrue(state.due(job, 800, 1800))

    def test_next_due_at_uses_the_later_success_and_retry_boundary(self):
        job = state.Job(1000, 900, "failed")
        self.assertEqual(state.next_due_at(job, 1200, 1800), 2700)
        self.assertEqual(state.next_due_at(job, 800, 1800), 800)
        self.assertEqual(state.next_due_at(state.Job(), 1200, 1800), 1200)


    def test_busy_release_round_trips_in_protected_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = dict(path=Path(tmp) / "retry.json", owner_uid=os.getuid())
            selected = retry.BusyRelease("a" * 40, "b" * 40, "2.26.15-rc.3", "prerelease", 4200)
            retry.save_busy_release(selected, **args)
            self.assertEqual(retry.load_busy_release(**args), retry.BusyRelease(
                selected.before_sha, selected.target_sha, selected.version, "release", selected.checked_at,
            ))
            self.assertEqual(retry.load_busy_release(**args).target.tag, "sys-apps-v2.26.15-rc.3")
            self.assertEqual(args["path"].stat().st_mode & 0o777, 0o600)
            retry.save_busy_release(None, **args)
            self.assertIsNone(retry.load_busy_release(**args))


class SchedulerTickTests(unittest.TestCase):
    def test_busy_release_retries_on_next_tick_before_due_hub_sync(self):
        history = state.History()
        history.hub.start(4300)
        history.hub.finish(4300, "ok", ok=True)
        events = []
        clock = SimpleNamespace(now=8000)
        queue = SimpleNamespace(selected=None)
        before, target_sha = "a" * 40, "b" * 40
        root = Path("/fixture")
        chosen = ReleaseTarget("2.26.15-rc.3", target_sha, "sys-apps-v2.26.15-rc.3")
        available = UpdateAvailability(
            state="available", local_head=before, remote_version=chosen.version,
            remote_tag=chosen.tag, target_sha=chosen.sha, channel="prerelease",
        )

        def install(install_root, target, progress, *, before_sha=None):
            events.append(("install", install_root, target, before_sha))
            progress.update.finish(clock.now, "busy" if clock.now < 8600 else "installed")

        def child(*args):
            events.append(("hub", *args))
            return 0

        with patch.object(cfg, "load"), patch.object(cfg, "HUB_ENABLED", True), patch.object(
            cfg, "HUB_SYNC_INTERVAL_MINUTES", 60,
        ), patch.object(tick, "effective_sync_mode", return_value="timer"), patch.object(
            cfg, "SCHEDULER_UPDATE_CHECK", True,
        ), patch.object(cfg, "SCHEDULER_AUTO_INSTALL", True), patch.object(
            cfg, "SCHEDULER_UPDATE_CHANNEL", "prerelease",
        ), patch.object(cfg, "SCHEDULER_UPDATE_CHECK_INTERVAL_MINUTES", 15), patch.object(
            tick, "time", SimpleNamespace(time=lambda: clock.now),
        ), patch.object(tick, "load_history", return_value=history), patch.object(
            tick, "load_pending", return_value=None,
        ), patch.object(tick, "save_history"), patch.object(
            tick, "load_busy_release", side_effect=lambda: queue.selected,
        ), patch.object(tick, "save_busy_release", side_effect=lambda value: setattr(queue, "selected", value)), patch.object(
            tick, "ApplicationUpdater",
        ) as updater, patch.object(tick, "_attempt_update", side_effect=install), patch.object(tick, "_child", side_effect=child):
            updater.return_value.check_availability.return_value = available
            self.assertEqual(tick.tick(root), 0)
            self.assertEqual(queue.selected, retry.BusyRelease(before, target_sha, chosen.version, "release", 8000))
            self.assertEqual(events, [("install", root, chosen, None)])

            # Both jobs were already due. Another busy result must leave the
            # Hub history untouched so it can run as soon as the update clears.
            clock.now += 300
            self.assertEqual(tick.tick(root), 0)
            self.assertEqual(events, [
                ("install", root, chosen, None),
                ("install", root, chosen, before),
            ])
            self.assertEqual(history.hub, state.Job(4300, 4300, "ok"))
            self.assertEqual(queue.selected.target, chosen)

            clock.now += 300
            self.assertEqual(tick.tick(root), 0)
            self.assertEqual(events, [
                ("install", root, chosen, None),
                ("install", root, chosen, before),
                ("install", root, chosen, before),
                ("hub", root, ["--hub-sync"], 600),
            ])
            updater.return_value.check_availability.assert_called_once_with(timeout=15, cache_ttl=0)
            self.assertEqual(history.check.success, 8000)
            self.assertIsNone(queue.selected)

    def test_invalid_or_disabled_busy_retry_does_not_hold_due_hub_sync(self):
        root = Path("/fixture")
        version = "2.26.15-rc.3"
        for channel, available, checked_at, auto_install in (
            ("main", version, 7900, True),
            ("prerelease", "2.26.15-rc.4", 7900, True),
            ("prerelease", version, 7800, True),
            ("prerelease", version, 7900, False),
        ):
            with self.subTest(channel=channel, available=available, checked_at=checked_at, auto_install=auto_install):
                history = state.History()
                history.check.finish(7900, "available", ok=True)
                history.update.finish(7900, "busy")
                history.available_version = available
                selected = retry.BusyRelease("a" * 40, "b" * 40, version, "release", checked_at)
                with patch.object(cfg, "load"), patch.object(cfg, "HUB_ENABLED", True), patch.object(
                    cfg, "HUB_SYNC_INTERVAL_MINUTES", 60,
                ), patch.object(tick, "effective_sync_mode", return_value="timer"), patch.object(
                    cfg, "SCHEDULER_UPDATE_CHECK", True,
                ), patch.object(cfg, "SCHEDULER_AUTO_INSTALL", auto_install), patch.object(
                    cfg, "SCHEDULER_UPDATE_CHANNEL", channel,
                ), patch.object(cfg, "SCHEDULER_UPDATE_CHECK_INTERVAL_MINUTES", 15), patch.object(
                    tick, "time", SimpleNamespace(time=lambda: 8000),
                ), patch.object(tick, "load_history", return_value=history), patch.object(
                    tick, "load_pending", return_value=None,
                ), patch.object(tick, "save_history"), patch.object(
                    tick, "load_busy_release", return_value=selected,
                ), patch.object(tick, "_attempt_update") as attempt, patch.object(
                    tick, "_child", return_value=0,
                ) as child:
                    self.assertEqual(tick.tick(root), 0)
                attempt.assert_not_called()
                child.assert_called_once_with(root, ["--hub-sync"], 600)

    def test_busy_retry_with_changed_base_runs_due_hub_sync(self):
        root = Path("/fixture")
        history = state.History()
        history.check.finish(7900, "available", ok=True)
        history.update.finish(7900, "busy")
        history.available_version = "2.26.16-rc.1"
        selected = retry.BusyRelease("a" * 40, "b" * 40, history.available_version, "release", 7900)
        lock = SimpleNamespace(close=lambda: None, operation_scope=lambda name: nullcontext())
        with patch.object(cfg, "load"), patch.object(cfg, "HUB_ENABLED", True), patch.object(
            cfg, "HUB_SYNC_INTERVAL_MINUTES", 60,
        ), patch.object(tick, "effective_sync_mode", return_value="timer"), patch.object(
            cfg, "SCHEDULER_UPDATE_CHECK", True,
        ), patch.object(cfg, "SCHEDULER_AUTO_INSTALL", True), patch.object(
            cfg, "SCHEDULER_UPDATE_CHANNEL", "prerelease",
        ), patch.object(cfg, "SCHEDULER_UPDATE_CHECK_INTERVAL_MINUTES", 15), patch.object(
            tick, "time", SimpleNamespace(time=lambda: 8000),
        ), patch.object(tick, "load_history", return_value=history), patch.object(
            tick, "load_pending", return_value=None,
        ), patch.object(tick, "save_history"), patch.object(
            tick, "load_busy_release", return_value=selected,
        ), patch.object(tick, "save_busy_release") as save_retry, patch.object(
            tick, "try_acquire_interactive_lock", return_value=(lock, None),
        ), patch.object(tick, "hub_sync_lock", return_value=nullcontext()), patch.object(
            tick, "ApplicationUpdater",
        ) as updater, patch.object(tick, "_child", return_value=0) as child:
            updater.return_value._head.return_value = "c" * 40
            self.assertEqual(tick.tick(root), 0)
        self.assertEqual(history.update.result, "blocked-base")
        updater.return_value.run.assert_not_called()
        save_retry.assert_called_once_with(None)
        child.assert_called_once_with(root, ["--hub-sync"], 600)

    def setUp(self):
        patcher = patch('libs.app.post_update_sync.begin', return_value=None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_busy_before_initialization_preserves_rc_and_reports_to_stderr(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        stderr, stdout = io.StringIO(), io.StringIO()
        with patch.object(tick.os, "geteuid", return_value=0), patch.object(tick, "hub_sync_lock", side_effect=tick.HubSyncBusy()), patch.object(cfg, "load") as load, redirect_stderr(stderr), redirect_stdout(stdout):
            self.assertEqual(tick.main(["--scheduler-tick"]), 0)
        load.assert_not_called()
        self.assertIn("reason=busy", stderr.getvalue())
        self.assertEqual(stdout.getvalue(), "")

    def test_policy_reason_never_logs_arbitrary_error(self):
        history = state.History()
        lock = SimpleNamespace(close=lambda: None, operation_scope=lambda name: nullcontext())
        logger = unittest.mock.Mock()
        report = SimpleNamespace(success=False, scheduled_status="blocked-policy", error="secret-sentinel")
        with patch.object(tick, "log", logger), patch.object(tick, "save_history"), patch.object(tick, "try_acquire_interactive_lock", return_value=(lock, None)), patch.object(tick, "hub_sync_lock", return_value=nullcontext()), patch.object(tick, "load_pending", return_value=None), patch.object(tick, "ApplicationUpdater") as updater:
            updater.return_value.run.return_value = report
            self.assertFalse(tick._attempt_update(Path("/fixture"), ReleaseTarget("2.26.9", "b" * 40, "sys-apps-v2.26.9"), history))
        self.assertEqual(history.update.result, "blocked-policy")
        self.assertIn("unknown", str(logger.warning.call_args_list))
        self.assertNotIn("secret-sentinel", str(logger.warning.call_args_list))

    def test_not_due_is_logged_without_starting_jobs(self):
        history = state.History()
        history.check.success = 1900
        history.hub.success = 1900
        logger = unittest.mock.Mock()
        with patch("libs.JBLibs.helper.getLogger", return_value=logger), patch.object(cfg, "load"), patch.object(cfg, "SCHEDULER_UPDATE_CHECK", True), patch.object(cfg, "SCHEDULER_AUTO_INSTALL", True), patch.object(cfg, "SCHEDULER_UPDATE_CHECK_INTERVAL_MINUTES", 15), patch.object(cfg, "HUB_ENABLED", True), patch.object(cfg, "HUB_SYNC_INTERVAL_MINUTES", 60), patch.object(tick, "effective_sync_mode", return_value="timer"), patch.object(tick, "time", SimpleNamespace(time=lambda: 2000)), patch.object(tick, "load_history", return_value=history), patch.object(tick, "load_pending", return_value=None), patch.object(tick, "save_history"), patch.object(tick, "ApplicationUpdater") as updater, patch.object(tick, "_child") as child:
            self.assertEqual(tick.tick(Path("/fixture")), 0)
        updater.assert_not_called()
        child.assert_not_called()
        messages = [str(call.args[0]) for call in logger.debug.call_args_list]
        self.assertTrue(any("release-check skipped reason=not-due" in msg for msg in messages))
        self.assertTrue(any("hub-sync skipped reason=not-due" in msg for msg in messages))
        self.assertTrue(any("Start SysApps version=" in str(call.args[1]) for call in logger.info.call_args_list if len(call.args) > 1))

    def test_lookup_failure_does_not_block_independent_hub_sync(self):
        history = state.History()
        with patch.object(cfg, "load"), patch.object(cfg, "SCHEDULER_UPDATE_CHECK", True), patch.object(
            cfg, "SCHEDULER_AUTO_INSTALL", True,
        ), patch.object(cfg, "HUB_ENABLED", True), patch.object(
            cfg, "SCHEDULER_UPDATE_CHECK_INTERVAL_MINUTES", 15,
        ), patch.object(cfg, "HUB_SYNC_INTERVAL_MINUTES", 60,
        ), patch.object(tick, "effective_sync_mode", return_value="timer"), patch.object(
            tick, "load_history", return_value=history,
        ), patch.object(tick, "load_pending", return_value=None), patch.object(
            tick, "save_history",
        ), patch.object(tick, "ApplicationUpdater") as updater, patch.object(
            tick, "_child", return_value=0,
        ) as child:
            updater.return_value.check_availability.side_effect = OSError("network")
            self.assertEqual(tick.tick(Path("/fixture")), 0)
            child.assert_called_once_with(Path("/fixture"), ["--hub-sync"], 600)
        self.assertEqual(history.check.result, "unknown")
        self.assertEqual(history.hub.result, "ok")

    def test_invalid_check_interval_does_not_skip_hub_job(self):
        history = state.History()
        with patch.object(cfg, "load"), patch.object(cfg, "SCHEDULER_UPDATE_CHECK", True), patch.object(
            cfg, "SCHEDULER_AUTO_INSTALL", False,
        ), patch.object(cfg, "SCHEDULER_UPDATE_CHECK_INTERVAL_MINUTES", 17), patch.object(
            cfg, "HUB_ENABLED", True,
        ), patch.object(cfg, "HUB_SYNC_INTERVAL_MINUTES", 60), patch.object(
            tick, "effective_sync_mode", return_value="timer"), patch.object(
            tick, "load_history", return_value=history,
        ), patch.object(tick, "load_pending", return_value=None), patch.object(
            tick, "save_history",
        ), patch.object(tick, "ApplicationUpdater") as updater, patch.object(
            tick, "_child", return_value=0,
        ) as child:
            self.assertEqual(tick.tick(Path("/fixture")), 1)
            updater.return_value.check_availability.assert_not_called()
            child.assert_called_once_with(Path("/fixture"), ["--hub-sync"], 600)
        self.assertEqual(history.check.result, "blocked")
        self.assertEqual(history.hub.result, "ok")

    def test_install_without_verified_request_does_not_force_hub_sync(self):
        history = state.History()
        history.hub.success = 1900
        history.hub.result = "ok"
        available = UpdateAvailability(
            state="available", remote_version="2.26.9",
            target_sha="b" * 40, remote_tag="sys-apps-v2.26.9",
        )
        with patch.object(cfg, "load"), patch.object(cfg, "SCHEDULER_UPDATE_CHECK", True), patch.object(
            cfg, "SCHEDULER_AUTO_INSTALL", True,
        ), patch.object(cfg, "SCHEDULER_UPDATE_CHECK_INTERVAL_MINUTES", 15), patch.object(
            cfg, "HUB_ENABLED", True,
        ), patch.object(cfg, "HUB_SYNC_INTERVAL_MINUTES", 60), patch.object(
            tick, "effective_sync_mode", return_value="timer"), patch.object(
            tick, "time", SimpleNamespace(time=lambda: 2000),
        ), patch.object(tick, "load_history", return_value=history), patch.object(
            tick, "load_pending", return_value=None,
        ), patch.object(tick, "save_history"), patch.object(
            tick, "ApplicationUpdater"
        ) as updater, patch.object(tick, "_attempt_update", return_value=True) as attempt, patch.object(
            tick, "_child", return_value=0,
        ) as child:
            updater.return_value.check_availability.return_value = available
            self.assertEqual(tick.tick(Path("/fixture")), 0)
        attempt.assert_called_once()
        child.assert_not_called()
        self.assertEqual(history.hub.success, 1900)

    def test_verified_post_update_request_bypasses_interval_once(self):
        from libs.app.post_update_sync import Request
        history = state.History()
        history.hub.success = 1900
        request = Request('a' * 40, 'b' * 32, 2000)
        with patch.object(cfg, 'load'), patch.object(cfg, 'SCHEDULER_UPDATE_CHECK', False), patch.object(cfg, 'HUB_ENABLED', True), patch.object(cfg, 'HUB_SYNC_INTERVAL_MINUTES', 60), patch.object(tick, 'effective_sync_mode', return_value='timer'), patch.object(tick, 'time', SimpleNamespace(time=lambda: 2000)), patch.object(tick, 'load_history', return_value=history), patch.object(tick, 'load_pending', return_value=None), patch.object(tick, 'save_history'), patch.object(tick, 'ApplicationUpdater') as updater, patch.object(tick, '_child', return_value=0) as child, patch('libs.app.post_update_sync.begin', return_value=request), patch('libs.app.post_update_sync.complete') as complete:
            updater.return_value._head.return_value = request.sha
            self.assertEqual(tick.tick(Path('/fixture')), 0)
        child.assert_called_once_with(Path('/fixture'), ['--hub-sync'], 600, extra_env={'SYSAPPS_POST_UPDATE_REQUEST': f'{request.sha}:{request.token}:{request.attempt}'})
        complete.assert_not_called()

    def test_failed_post_update_sync_remains_pending(self):
        from libs.app.post_update_sync import Request
        request = Request('a' * 40, 'b' * 32, 2000)
        with patch.object(cfg, 'load'), patch.object(cfg, 'SCHEDULER_UPDATE_CHECK', False), patch.object(cfg, 'HUB_ENABLED', True), patch.object(cfg, 'HUB_SYNC_INTERVAL_MINUTES', 60), patch.object(tick, 'effective_sync_mode', return_value='timer'), patch.object(tick, 'load_history', return_value=state.History()), patch.object(tick, 'load_pending', return_value=None), patch.object(tick, 'save_history'), patch.object(tick, 'ApplicationUpdater') as updater, patch.object(tick, '_child', return_value=1), patch('libs.app.post_update_sync.begin', return_value=request), patch('libs.app.post_update_sync.complete') as complete:
            updater.return_value._head.return_value = request.sha
            self.assertEqual(tick.tick(Path('/fixture')), 1)
        complete.assert_not_called()

    def test_post_update_request_for_other_sha_does_not_force_sync(self):
        from libs.app.post_update_sync import Request
        history = state.History()
        history.hub.success = 1900
        request = Request('a' * 40, 'b' * 32, 2000)
        with patch.object(cfg, 'load'), patch.object(cfg, 'SCHEDULER_UPDATE_CHECK', False), patch.object(cfg, 'HUB_ENABLED', True), patch.object(cfg, 'HUB_SYNC_INTERVAL_MINUTES', 60), patch.object(tick, 'effective_sync_mode', return_value='timer'), patch.object(tick, 'time', SimpleNamespace(time=lambda: 2000)), patch.object(tick, 'load_history', return_value=history), patch.object(tick, 'load_pending', return_value=None), patch.object(tick, 'save_history'), patch.object(tick, 'ApplicationUpdater') as updater, patch.object(tick, '_child') as child, patch('libs.app.post_update_sync.begin', return_value=request), patch('libs.app.post_update_sync.complete') as complete:
            updater.return_value._head.return_value = 'c' * 40
            self.assertEqual(tick.tick(Path('/fixture')), 0)
        child.assert_not_called()
        complete.assert_not_called()

    def test_obsolete_request_does_not_block_normally_due_hub(self):
        from libs.app.post_update_sync import Request
        history = state.History()
        request = Request('a' * 40, 'b' * 32, 2000)
        with patch.object(cfg, 'load'), patch.object(cfg, 'SCHEDULER_UPDATE_CHECK', False), patch.object(cfg, 'HUB_ENABLED', True), patch.object(cfg, 'HUB_SYNC_INTERVAL_MINUTES', 60), patch.object(tick, 'effective_sync_mode', return_value='timer'), patch.object(tick, 'load_history', return_value=history), patch.object(tick, 'load_pending', return_value=None), patch.object(tick, 'save_history'), patch.object(tick, 'ApplicationUpdater') as updater, patch.object(tick, '_child', return_value=0) as child, patch('libs.app.post_update_sync.begin', return_value=request), patch('libs.app.post_update_sync.complete') as complete:
            updater.return_value._head.return_value = 'c' * 40
            self.assertEqual(tick.tick(Path('/fixture')), 0)
        child.assert_called_once_with(Path('/fixture'), ['--hub-sync'], 600)
        self.assertEqual(history.hub.result, 'ok')
        complete.assert_not_called()

    def test_offline_fresh_verify_dispatch_does_not_relax_normal_verify(self):
        sha = 'a' * 40
        with patch.object(tick.os, 'geteuid', return_value=0), patch.object(tick, 'verify_installed', return_value=True) as verify:
            self.assertEqual(tick.main(['--scheduler-verify', sha, '2.26.9', '--offline']), 0)
            verify.assert_called_once_with(tick.APP_ROOT, sha, '2.26.9', require_hub=False)

    def test_scheduled_verify_marks_only_matching_verified_install(self):
        sha = 'a' * 40
        pending = state.PendingInstall('c' * 40, sha, '2.26.9', 100)
        with patch.object(cfg, 'load'), patch.object(cfg, 'VERSION', '2.26.9'), patch.object(cfg, 'HUB_ENABLED', False), patch('libs.JBLibs.helper.setLng'), patch.object(tick, 'load_pending', return_value=pending), patch.object(tick, 'ApplicationUpdater') as updater, patch('libs.app.post_update_sync.mark') as mark:
            updater.return_value._head.return_value = sha
            updater.return_value._read_release_version.return_value = '2.26.9'
            updater.return_value._verify_clean_worktrees.return_value = True
            updater.return_value._verify_submodule.return_value = (True, 'd' * 40)
            self.assertTrue(tick.verify_installed(Path('/fixture'), sha, '2.26.9'))
            mark.assert_called_once_with(sha)
            mark.reset_mock()
            updater.return_value._head.return_value = 'e' * 40
            self.assertFalse(tick.verify_installed(Path('/fixture'), sha, '2.26.9'))
            mark.assert_not_called()

    def test_scheduled_verify_succeeds_when_auxiliary_marker_write_fails(self):
        sha = 'a' * 40
        pending = state.PendingInstall('c' * 40, sha, '2.26.9', 100)
        with patch.object(cfg, 'load'), patch.object(cfg, 'VERSION', '2.26.9'), patch.object(cfg, 'HUB_ENABLED', False), patch('libs.JBLibs.helper.setLng'), patch.object(tick, 'load_pending', return_value=pending), patch.object(tick, 'ApplicationUpdater') as updater, patch('libs.app.post_update_sync.mark', side_effect=state.SchedulerStateError('secret-sentinel')), patch.object(tick, 'log') as logger:
            updater.return_value._head.return_value = sha
            updater.return_value._read_release_version.return_value = '2.26.9'
            updater.return_value._verify_clean_worktrees.return_value = True
            updater.return_value._verify_submodule.return_value = (True, 'd' * 40)
            self.assertTrue(tick.verify_installed(Path('/fixture'), sha, '2.26.9'))
        self.assertIn('write-failed', str(logger.warning.call_args_list))
        self.assertNotIn('secret-sentinel', str(logger.warning.call_args_list))

    def test_corrupt_auxiliary_marker_does_not_block_due_hub_sync(self):
        history = state.History()
        with patch.object(cfg, 'load'), patch.object(cfg, 'SCHEDULER_UPDATE_CHECK', False), patch.object(cfg, 'HUB_ENABLED', True), patch.object(cfg, 'HUB_SYNC_INTERVAL_MINUTES', 60), patch.object(tick, 'effective_sync_mode', return_value='timer'), patch.object(tick, 'load_history', return_value=history), patch.object(tick, 'load_pending', return_value=None), patch.object(tick, 'save_history'), patch.object(tick, '_child', return_value=0) as child, patch('libs.app.post_update_sync.begin', side_effect=state.SchedulerStateError('corrupt')):
            self.assertEqual(tick.tick(Path('/fixture')), 0)
        child.assert_called_once_with(Path('/fixture'), ['--hub-sync'], 600)
        self.assertEqual(history.hub.result, 'ok')

    def test_off_and_startup_never_consume_post_update_request(self):
        for mode in ('off', 'startup'):
            with self.subTest(mode=mode), patch.object(cfg, 'load'), patch.object(cfg, 'SCHEDULER_UPDATE_CHECK', False), patch.object(cfg, 'HUB_ENABLED', True), patch.object(tick, 'effective_sync_mode', return_value=mode), patch.object(tick, 'load_history', return_value=state.History()), patch.object(tick, 'load_pending', return_value=None), patch.object(tick, 'save_history'), patch.object(tick, '_child') as child, patch('libs.app.post_update_sync.begin') as begin:
                self.assertEqual(tick.tick(Path('/fixture')), 0)
                begin.assert_not_called()
                child.assert_not_called()

    def test_busy_interactive_menu_never_starts_install(self):
        history = state.History()
        with patch.object(tick, "save_history"), patch.object(
            tick, "try_acquire_interactive_lock", return_value=(None, object()),
        ), patch.object(tick, "ApplicationUpdater") as update:
            self.assertFalse(tick._attempt_update(Path("/fixture"), ReleaseTarget(
                "2.26.9", "b" * 40, "sys-apps-v2.26.9"
            ), history))
            update.assert_not_called()
        self.assertEqual(history.update.result, "busy")

    def test_partial_install_requires_repair_before_any_further_job(self):
        history = state.History()
        pending = state.PendingInstall("a" * 40, "b" * 40, "2.26.9", 100)
        with patch.object(cfg, "load"), patch.object(tick, "load_history", return_value=history), patch.object(
            tick, "load_pending", return_value=pending,
        ), patch.object(tick, "save_history"), patch.object(
            tick, "ApplicationUpdater",
        ) as updater, patch.object(tick, "_child") as child:
            self.assertEqual(tick.tick(Path("/fixture")), 1)
            updater.assert_not_called()
            child.assert_not_called()
        self.assertEqual(history.update.result, "repair-required")

    def test_marker_cleared_only_after_fresh_verification(self):
        target = ReleaseTarget("2.26.9", "b" * 40, "sys-apps-v2.26.9")
        pending = state.PendingInstall("a" * 40, target.sha, target.version, 100)
        for verified in (False, True):
            history = state.History()
            lock = SimpleNamespace(close=lambda: None, operation_scope=lambda name: nullcontext())
            with patch.object(tick, "save_history"), patch.object(
                tick, "try_acquire_interactive_lock", return_value=(lock, None),
            ), patch.object(tick, "hub_sync_lock", return_value=nullcontext()), patch.object(
                tick, "load_pending", side_effect=[None, pending],
            ), patch.object(tick, "ApplicationUpdater") as updater, patch.object(
                tick, "verify_installed_subprocess", return_value=verified,
            ), patch.object(tick, "finish_install") as finish:
                updater.return_value.run.return_value = SimpleNamespace(success=True, warnings=[])
                self.assertEqual(tick._attempt_update(Path("/fixture"), target, history), verified)
                if verified:
                    finish.assert_called_once_with(pending)
                else:
                    finish.assert_not_called()
            self.assertEqual(history.update.result, "installed" if verified else "repair-required")

    def test_warning_summary_never_logs_raw_details(self):
        target = ReleaseTarget("2.26.9", "b" * 40, "sys-apps-v2.26.9")
        pending = state.PendingInstall("a" * 40, target.sha, target.version, 100)
        logger = unittest.mock.Mock()
        lock = SimpleNamespace(close=lambda: None, operation_scope=lambda name: nullcontext())
        report = SimpleNamespace(success=True, warnings=["secret-sentinel", "private text"], warning_codes=["skip-private-not-installed", "optional-failure"])
        history = state.History()
        with patch.object(tick, "log", logger), patch.object(tick, "save_history"), patch.object(tick, "try_acquire_interactive_lock", return_value=(lock, None)), patch.object(tick, "hub_sync_lock", return_value=nullcontext()), patch.object(tick, "load_pending", side_effect=[None, pending]), patch.object(tick, "ApplicationUpdater") as updater, patch.object(tick, "verify_installed_subprocess", return_value=True), patch.object(tick, "finish_install"):
            updater.return_value.run.return_value = report
            self.assertTrue(tick._attempt_update(Path("/fixture"), target, history))
        self.assertEqual(history.update.result, "warning")
        calls = str(logger.info.call_args_list)
        self.assertIn("skip-private-not-installed", calls)
        self.assertIn("optional-failure", calls)
        self.assertNotIn("secret-sentinel", calls)
        self.assertNotIn("private text", calls)


class CandidatePolicyTests(unittest.TestCase):
    def test_supported_distribution_does_not_depend_on_version_number(self):
        before, target = "a" * 40, "b" * 40
        for distro, version, supported in (
            ("ubuntu", "24.04", True),
            ("ubuntu", "26.04", True),
            ("ubuntu", "26.10", True),
            ("other", "26.04", False),
        ):
            with self.subTest(distro=distro, version=version), patch.object(
                gate.platform, "freedesktop_os_release", return_value={"ID": distro, "VERSION_ID": version}
            ), patch.object(gate.sys, "prefix", "/venv"), patch.object(
                gate.sys, "base_prefix", "/usr",
            ), patch.object(gate, "_git", return_value=b"") as read_git:
                if supported:
                    self.assertIsNone(gate.verify_scheduled_target(Path("."), before=before, target=target))
                    read_git.assert_called_once()
                else:
                    with self.assertRaisesRegex(gate.ScheduledCompatibilityError, "OS is not"):
                        gate.verify_scheduled_target(Path("."), before=before, target=target)
                    read_git.assert_not_called()

    def test_runtime_change_gate_without_release_opt_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(*args):
                return subprocess.check_output(["git", "-C", str(root), *args], text=True, stderr=subprocess.DEVNULL).strip()
            def commit():
                git("add", ".")
                git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-m", "fixture")
                return git("rev-parse", "HEAD")
            git("init")
            (root / "setup.sh").write_text("baseline\n")
            before = commit()
            (root / "release.json").write_text('{"format":1,"version":"2.26.15"}\n')
            allowed = commit()
            (root / "requirements.txt").write_text("PyYAML==6.0.2\n")
            dependencies = commit()
            (root / "requirements.txt").write_text("--extra-index-url https://example.invalid\nPyYAML==6.0.2\n")
            unsafe_dependencies = commit()
            (root / "setup.sh").write_text("changed\n")
            (root / "requirements.txt").write_text("PyYAML==6.0.2\n")
            (root / "venv_run.py").write_text("# launcher\n")
            git("update-index", "--add", "--cacheinfo", f"160000,{allowed},libs/JBLibs")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-m", "pin")
            (root / "libs/JBLibs").mkdir(parents=True)
            changed = commit()
            (root / "requirements.txt").write_text("# comment\nPyYAML==6.0.2\n")
            comment = commit()
            (root / ".gitmodules").write_text('[submodule "libs/JBLibs"]\n url = https://example.invalid/x\n')
            redirect = commit()
            with patch.object(gate.platform, "freedesktop_os_release", return_value={"ID":"ubuntu", "VERSION_ID":"24.04"}), patch.object(
                gate.sys, "prefix", "/venv",
            ), patch.object(gate.sys, "base_prefix", "/usr"):
                self.assertIsNone(gate.verify_scheduled_target(root, before=before, target=allowed))
                self.assertEqual(
                    gate.verify_scheduled_target(root, before=allowed, target=dependencies),
                    "PyYAML==6.0.2\n",
                )
                with self.assertRaisesRegex(gate.ScheduledCompatibilityError, "exact package pins"):
                    gate.verify_scheduled_target(root, before=allowed, target=unsafe_dependencies)
                self.assertEqual(gate.verify_scheduled_target(root, before=allowed, target=changed),
                                 "PyYAML==6.0.2\n")
                self.assertIsNone(gate.verify_scheduled_target(root, before=changed, target=comment))
                with self.assertRaises(gate.ScheduledCompatibilityError):
                    gate.verify_scheduled_target(root, before=comment, target=redirect)
                with self.assertRaisesRegex(gate.ScheduledCompatibilityError, "Invalid release SHA"):
                    gate.verify_scheduled_target(root, before=before, target="main")
