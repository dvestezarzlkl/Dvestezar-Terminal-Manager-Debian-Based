from __future__ import annotations

from contextlib import contextmanager, nullcontext, redirect_stdout
import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from libs.app.self_updater import (
    ApplicationUpdater, ReleaseTarget, UpdateReport,
    UPDATE_CHANNEL_MAIN, UPDATE_CHANNEL_PRERELEASE,
)


class SelfUpdaterTests(unittest.TestCase):
    def test_manual_update_requests_hub_sync_only_after_fresh_verification(self) -> None:
        from libs.app.self_updater import update_application
        for success, changed, verified, expected in ((True, True, True, True), (True, True, False, False), (True, False, True, False), (False, True, True, False)):
            with self.subTest(success=success, changed=changed, verified=verified), patch('libs.app.hub.sync_lock.hub_sync_lock', return_value=nullcontext()), patch('libs.app.scheduler_state.load_pending', return_value=None), patch('libs.app.self_updater.ApplicationUpdater') as updater, patch('libs.app.scheduler_tick.verify_runtime_for_post_update', return_value=verified), patch('libs.app.cfg.HUB_ENABLED', True), patch('libs.app.hub.sync_policy.effective_sync_mode', return_value='timer'), patch('libs.app.post_update_sync.begin', return_value=None), patch('libs.app.post_update_sync.mark') as mark:
                updater.return_value.run.return_value = UpdateReport(success=success, core_changed=changed)
                updater.return_value._head.return_value = 'a' * 40
                updater.return_value._read_release_version.return_value = '2.26.12-rc.2'
                updater.return_value.root = Path('/fixture')
                update_application(Path('/fixture'))
                self.assertEqual(mark.called, expected)

    def test_failed_marker_persistence_preserves_changed_update_result(self) -> None:
        from libs.app.scheduler_state import SchedulerStateError
        from libs.app.self_updater import update_application
        with patch('libs.app.hub.sync_lock.hub_sync_lock', return_value=nullcontext()), patch('libs.app.scheduler_state.load_pending', return_value=None), patch('libs.app.self_updater.ApplicationUpdater') as updater, patch('libs.app.scheduler_tick.verify_runtime_for_post_update', return_value=True), patch('libs.app.cfg.HUB_ENABLED', True), patch('libs.app.hub.sync_policy.effective_sync_mode', return_value='timer'), patch('libs.app.post_update_sync.mark', side_effect=SchedulerStateError('unsafe')):
            updater.return_value.run.return_value = UpdateReport(success=True, core_changed=True)
            updater.return_value._head.return_value = 'a' * 40
            updater.return_value._read_release_version.return_value = '2.26.12-rc.3'
            updater.return_value.root = Path('/fixture')
            report = update_application(Path('/fixture'))
        self.assertTrue(report.success)
        self.assertTrue(report.changed)
        self.assertTrue(any('could not be saved' in warning for warning in report.warnings))

    def test_manual_update_sync_runs_after_hub_unlock(self) -> None:
        from libs.app.post_update_sync import Request
        from libs.app.self_updater import update_application

        @contextmanager
        def lock():
            events.append("locked")
            yield
            events.append("unlocked")

        def sync(root: Path, request: Request, *, interactive: bool) -> int:
            self.assertTrue(interactive)
            events.append("sync")
            self.assertEqual(root, self.root)
            self.assertEqual(request, receipt)
            return 1

        events: list[str] = []
        receipt = Request("a" * 40, "b" * 32, 8000)
        with patch("libs.app.hub.sync_lock.hub_sync_lock", side_effect=lock), patch(
            "libs.app.scheduler_state.load_pending", return_value=None,
        ), patch("libs.app.cfg.HUB_ENABLED", True), patch(
            "libs.app.hub.sync_policy.effective_sync_mode", return_value="timer",
        ), patch("libs.app.self_updater.ApplicationUpdater") as updater, patch(
            "libs.app.scheduler_tick.verify_runtime_for_post_update", return_value=True,
        ), patch("libs.app.post_update_sync.mark"), patch(
            "libs.app.post_update_sync.begin", return_value=receipt,
        ), patch("libs.app.scheduler_tick.sync_post_update_hub", side_effect=sync):
            updater.return_value.run.return_value = UpdateReport(success=True, core_changed=True)
            updater.return_value._head.return_value = receipt.sha
            updater.return_value._read_release_version.return_value = "2.26.16"
            updater.return_value.root = self.root
            report = update_application(self.root)

        self.assertEqual(events, ["locked", "unlocked", "sync"])
        self.assertTrue(report.success)
        self.assertTrue(any("scheduler will retry" in warning for warning in report.warnings))

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        (self.root / "assets/tokens").mkdir(parents=True)
        self.updater = ApplicationUpdater(self.root)
        self.default_state_path = self.updater.plugins.state_path
        self.updater.plugins.catalog_path = self.root / "pluginy.jsonc"
        self.updater.plugins.state_path = self.root / "plugins.jsonc"
        (self.root / "release.json").write_text(
            '{"format":1,"version":"2.24.0"}\n',
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _local_git(self, cwd: Path, *args: str, check: bool = True) -> str:
        env = os.environ.copy()
        env.update({
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
        })
        result = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        if check and result.returncode != 0:
            self.fail(
                f"git {' '.join(args)} failed in {cwd}:\n{result.stdout}"
            )
        return result.stdout.strip()

    def test_failed_pending_marker_clear_preserves_changed_result(self) -> None:
        from libs.app import scheduler_state
        from libs.app.self_updater import update_application
        pending = scheduler_state.PendingInstall("a" * 40, "b" * 40, "2.26.9", 100)
        changed = UpdateReport(success=True, core_changed=True)
        with patch("libs.app.hub.sync_lock.hub_sync_lock", return_value=nullcontext()), patch(
            "libs.app.scheduler_state.load_pending", return_value=pending,
        ), patch("libs.app.self_updater.ApplicationUpdater") as updater, patch(
            "libs.app.scheduler_tick.verify_installed_subprocess", return_value=True,
        ), patch("libs.app.scheduler_state.finish_install", side_effect=scheduler_state.SchedulerStateError("disk")):
            updater.return_value.run.return_value = changed
            updater.return_value._head.return_value = pending.target_sha
            updater.return_value._read_release_version.return_value = pending.version
            report = update_application(self.root)
        self.assertTrue(report.changed)
        self.assertFalse(report.success)
        self.assertIn("cannot clear", report.error)

    def test_default_plugin_state_path_has_no_runtime_side_effect(self) -> None:
        self.assertEqual(
            self.default_state_path,
            Path("/etc/jb_sys_apps/plugins.jsonc"),
        )

    def test_core_preflight_does_not_depend_on_optional_plugin_catalog(self) -> None:
        with patch.object(self.updater, "_capture", return_value=(0, "")), \
             patch.object(self.updater, "_is_initialized_submodule", return_value=False), \
             patch.object(
                 self.updater.plugins,
                 "load_catalog",
                 side_effect=AssertionError("optional catalog must not be read"),
             ):
            self.assertTrue(self.updater._verify_clean_worktrees())

    def test_update_report_changed_state(self) -> None:
        report = UpdateReport()
        self.assertFalse(report.changed)
        self.assertEqual(report.exit_code, 1)
        report.mandatory_changed = True
        self.assertTrue(report.changed)
        self.assertEqual(report.exit_code, 1)
        report.success = True
        self.assertEqual(report.exit_code, 0)

    def test_failed_partial_update_has_nonzero_exit_code(self) -> None:
        report = UpdateReport(
            success=False,
            core_changed=True,
            error="setup.sh --no-run failed.",
        )
        self.assertTrue(report.changed)
        self.assertEqual(report.exit_code, 1)

    def test_read_token_accepts_one_line_with_final_newline(self) -> None:
        token_path = self.root / "assets/tokens/private_plugin.cd"
        token_path.write_text("tester:secret-token\n", encoding="utf-8")
        self.assertEqual(
            self.updater._read_token("private_plugin"),
            ("tester", "secret-token"),
        )

    def test_read_token_rejects_multiple_lines(self) -> None:
        token_path = self.root / "assets/tokens/private_plugin.cd"
        token_path.write_text("tester:secret\nsecond:value\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.updater._read_token("private_plugin")

    def test_registry_writes_token_with_private_permissions(self) -> None:
        self.updater.plugins.set_token("private_plugin", "tester", "secret-token")
        token_path = self.root / "assets/tokens/private_plugin.cd"
        self.assertEqual(token_path.read_text(encoding="utf-8"), "tester:secret-token\n")
        self.assertEqual(stat.S_IMODE(token_path.stat().st_mode), 0o600)

    def test_private_uninstalled_plugin_without_token_is_optional_skip(self) -> None:
        plugin = {
            "adr_name": "app_50_private",
            "private": True,
            "optional": True,
            "auto_update": True,
        }
        path = "libs/app/menus/app_50_private"
        with patch.object(self.updater, "_configured_submodule_paths", return_value={path}), \
             patch.object(self.updater, "_run_live") as run_live:
            self.assertTrue(self.updater._update_plugin("private_plugin", plugin))
        run_live.assert_not_called()
        self.assertIn("has no private_plugin.cd token", self.updater.report.warnings[0])
        self.assertEqual(self.updater.report.warning_codes, ["skip-private-not-installed"])

    def test_installed_private_plugin_without_token_is_optional_failure(self) -> None:
        plugin = {"adr_name": "app_50_private", "private": True, "optional": True}
        path = "libs/app/menus/app_50_private"
        with patch.object(self.updater, "_configured_submodule_paths", return_value={path}), patch.object(self.updater, "_is_initialized_submodule", return_value=True):
            self.assertTrue(self.updater._update_plugin("private_plugin", plugin))
        self.assertEqual(self.updater.report.warning_codes, ["optional-failure"])

    def test_catalog_error_has_fixed_code(self) -> None:
        with patch.object(self.updater.plugins, "load_catalog", side_effect=ValueError("secret-sentinel")):
            self.assertEqual(self.updater._load_plugins(), {})
        self.assertEqual(self.updater.report.warning_codes, ["catalog-error"])

    def test_required_private_plugin_without_token_fails(self) -> None:
        plugin = {
            "adr_name": "app_50_private",
            "private": True,
            "optional": False,
            "auto_update": True,
            "access": {"type": "token"},
        }
        path = "libs/app/menus/app_50_private"
        with patch.object(self.updater, "_configured_submodule_paths", return_value={path}):
            self.assertFalse(self.updater._update_plugin("private_plugin", plugin))
        self.assertIsNotNone(self.updater.report.error)

    def test_public_auto_update_plugin_installs_without_token(self) -> None:
        plugin = {
            "adr_name": "app_40_public",
            "private": False,
            "optional": True,
            "auto_update": True,
        }
        path = "libs/app/menus/app_40_public"
        with patch.object(self.updater, "_configured_submodule_paths", return_value={path}), \
             patch.object(self.updater, "_run_live", return_value=True) as run_live, \
             patch.object(self.updater, "_verify_submodule", return_value=(True, "a" * 40)), \
             patch.object(self.updater, "_head", return_value=None):
            self.assertTrue(self.updater._update_plugin("public_plugin", plugin))
        self.assertEqual(run_live.call_count, 2)

    def test_locally_disabled_plugin_is_not_touched_even_with_token(self) -> None:
        plugin = {
            "adr_name": "app_50_private",
            "private": True,
            "optional": True,
            "auto_update": True,
            "access": {"type": "token"},
        }
        self.updater.plugins.save_state(
            {"private_plugin": {"enabled": False}}
        )
        self.updater.plugins.set_token("private_plugin", "tester", "secret-token")
        with patch.object(self.updater, "_run_live") as run_live:
            self.assertTrue(self.updater._update_plugin("private_plugin", plugin))
        run_live.assert_not_called()
        self.assertIn("disabled by local plugin settings", self.updater.report.warnings[0])
        self.assertEqual(self.updater.report.warning_codes, ["skip-disabled"])

    def test_catalog_auto_update_false_is_not_touched(self) -> None:
        plugin = {
            "adr_name": "app_40_public",
            "private": False,
            "optional": True,
            "auto_update": False,
        }
        with patch.object(self.updater, "_run_live") as run_live:
            self.assertTrue(self.updater._update_plugin("public_plugin", plugin))
        run_live.assert_not_called()
        self.assertEqual(self.updater.report.warning_codes, ["skip-auto-update-disabled"])

    def test_plugin_path_rejects_parent_directory(self) -> None:
        self.assertIsNone(
            self.updater.plugins.plugin_path({"adr_name": "../app_50_private"})
        )

    def test_update_availability_uses_only_ls_remote_for_current_release(self) -> None:
        (self.root / ".git").mkdir()
        local_head = "a" * 40
        commands = []

        def capture(cmd, **kwargs):
            commands.append(list(cmd))
            return 0, (
                f"{local_head}\trefs/heads/main\n"
                f"{local_head}\trefs/tags/sys-apps-v2.24.0"
            )

        with patch.object(self.updater, "_head", return_value=local_head), patch.object(
            self.updater, "_capture", side_effect=capture
        ):
            result = self.updater.check_availability(cache_ttl=0)

        self.assertEqual(result.state, "current")
        self.assertEqual(result.status_text, "up to date (2.24.0)")
        command_text = " ".join(commands[0])
        self.assertIn("ls-remote --refs origin", command_text)
        self.assertIn("refs/heads/main", command_text)
        self.assertIn("refs/tags/sys-apps-v*", command_text)
        self.assertNotIn(" pull ", f" {command_text} ")
        self.assertNotIn(" fetch ", f" {command_text} ")
        self.assertNotIn(" submodule ", f" {command_text} ")

    def test_update_availability_reports_newer_release_version(self) -> None:
        (self.root / ".git").mkdir()
        local_head = "a" * 40
        remote_head = "c" * 40
        release_head = "b" * 40
        output = (
            f"{remote_head}\trefs/heads/main\n"
            f"{release_head}\trefs/tags/sys-apps-v2.25.0"
        )
        with patch.object(self.updater, "_head", return_value=local_head), patch.object(
            self.updater,
            "_capture",
            return_value=(0, output),
        ):
            result = self.updater.check_availability(cache_ttl=0)

        self.assertEqual(result.state, "available")
        self.assertEqual(result.status_text, "2.24.0 -> 2.25.0")
        self.assertEqual(result.remote_head, remote_head)
        self.assertEqual(result.remote_version, "2.25.0")
        self.assertEqual(result.remote_tag, "sys-apps-v2.25.0")
        self.assertTrue(result.development_ahead)

    def test_update_availability_failure_is_nonfatal_unknown(self) -> None:
        (self.root / ".git").mkdir()
        with patch.object(self.updater, "_head", return_value="a" * 40), patch.object(
            self.updater, "_capture", return_value=(124, "Command timed out.")
        ):
            result = self.updater.check_availability(cache_ttl=0)

        self.assertEqual(result.state, "unknown")
        self.assertEqual(result.status_text, "check unavailable")
        self.assertIn("timed out", result.detail.lower())

    def test_update_availability_cache_avoids_repeated_remote_check(self) -> None:
        (self.root / ".git").mkdir()
        local_head = "a" * 40
        remote_head = "b" * 40
        output = (
            f"{remote_head}\trefs/heads/main\n"
            f"{remote_head}\trefs/tags/sys-apps-v2.25.0"
        )
        with patch.object(self.updater, "_head", return_value=local_head), patch.object(
            self.updater,
            "_capture",
            return_value=(0, output),
        ):
            first = self.updater.check_availability(cache_ttl=300)

        with patch.object(self.updater, "_head", return_value=local_head), patch.object(
            self.updater,
            "_capture",
            side_effect=AssertionError("remote check must be served from cache"),
        ):
            second = self.updater.check_availability(cache_ttl=300)

        self.assertEqual(first.state, "available")
        self.assertEqual(second.state, "available")
        self.assertTrue(second.cached)

    def test_update_availability_marks_development_ahead_without_offering_it(self) -> None:
        (self.root / ".git").mkdir()
        release_head = "a" * 40
        remote_main = "b" * 40
        output = (
            f"{remote_main}\trefs/heads/main\n"
            f"{release_head}\trefs/tags/sys-apps-v2.24.0"
        )
        with patch.object(self.updater, "_head", return_value=release_head), patch.object(
            self.updater, "_capture", return_value=(0, output)
        ):
            result = self.updater.check_availability(cache_ttl=0)

        self.assertEqual(result.state, "current")
        self.assertTrue(result.development_ahead)
        self.assertIn("development ahead", result.status_text)

    def test_prerelease_channel_selects_latest_rc_and_queries_prerelease_branch(self) -> None:
        updater = ApplicationUpdater(self.root, channel=UPDATE_CHANNEL_PRERELEASE)
        output = (
            "d" * 40 + "\trefs/heads/prerelease\n"
            + "a" * 40 + "\trefs/tags/sys-apps-v2.26.10-rc.1\n"
            + "b" * 40 + "\trefs/tags/sys-apps-v2.26.10-rc.2\n"
            + "c" * 40 + "\trefs/tags/sys-apps-v2.26.9\n"
        )
        branch, target = updater._parse_remote_release_refs(output)

        self.assertEqual(branch, "d" * 40)
        self.assertEqual(target.version, "2.26.10-rc.2")
        self.assertEqual(target.sha, "b" * 40)

    def test_main_channel_ignores_release_candidates(self) -> None:
        output = (
            "d" * 40 + "\trefs/heads/main\n"
            + "a" * 40 + "\trefs/tags/sys-apps-v2.26.10-rc.1\n"
            + "b" * 40 + "\trefs/tags/sys-apps-v2.26.9\n"
        )
        branch, target = self.updater._parse_remote_release_refs(output)

        self.assertEqual(branch, "d" * 40)
        self.assertEqual(target.version, "2.26.9")

    def test_prerelease_version_order_places_stable_after_rc(self) -> None:
        updater = ApplicationUpdater(self.root, channel=UPDATE_CHANNEL_PRERELEASE)
        self.assertLess(
            updater._version_key("2.26.10-rc.2"),
            updater._version_key("2.26.10"),
        )

    def test_release_origin_verification_uses_approved_branch_for_stable_and_rc(self) -> None:
        for version, branch in (("2.25.0", "main"), ("2.26.0-rc.1", "release"), ("2.26.0-rc.1", "prerelease")):
            with self.subTest(version=version, branch=branch):
                target = ReleaseTarget(
                    version=version,
                    sha="b" * 40,
                    tag=f"sys-apps-v{version}",
                )
                branch_sha = "c" * 40
                commands = []

                def capture(cmd, **kwargs):
                    commands.append(list(cmd))
                    if "ls-remote" in cmd:
                        return 0, (
                            f"{branch_sha}\trefs/heads/{branch}\n"
                            f"{target.sha}\trefs/tags/{target.tag}"
                        )
                    if cmd[:3] == ["git", "rev-parse", "--verify"]:
                        return 0, branch_sha
                    if cmd[:2] == ["git", "rev-parse"]:
                        return 0, target.sha
                    if cmd[:3] == ["git", "merge-base", "--is-ancestor"]:
                        return 0, ""
                    return 0, ""

                with patch.object(
                    self.updater, "_capture", side_effect=capture
                ), patch.object(
                    self.updater, "_run_live", return_value=True
                ) as run_live:
                    self.assertEqual(
                        self.updater._verify_remote_release_origin(
                            target, timeout=15
                        ),
                        branch_sha,
                    )

                ls_remote = next(command for command in commands if "ls-remote" in command)
                self.assertIn(f"refs/heads/{branch}", ls_remote)
                self.assertIn(f"refs/tags/{target.tag}", ls_remote)
                self.assertEqual(run_live.call_count, 2)

    def test_release_branch_cannot_fall_back_after_origin_rejection(self) -> None:
        updater = ApplicationUpdater(self.root, channel="prerelease")
        target = ReleaseTarget("2.27.0-rc.1", "b" * 40, "sys-apps-v2.27.0-rc.1")
        self.assertEqual(updater.channel, "release")
        commands = []

        def capture(cmd, **kwargs):
            if "ls-remote" in cmd:
                return 0, (
                    f"{'c' * 40}\trefs/heads/release\n"
                    f"{'d' * 40}\trefs/heads/prerelease\n"
                    f"{target.sha}\trefs/tags/{target.tag}"
                )
            if cmd[:3] == ["git", "rev-parse", "--verify"]:
                return 0, "c" * 40
            if cmd[:2] == ["git", "rev-parse"]:
                return 0, target.sha
            return 1, ""

        def run_live(label, cmd):
            commands.append(tuple(cmd))
            return True

        with patch.object(updater, "_capture", side_effect=capture), patch.object(
            updater, "_run_live", side_effect=run_live,
        ):
            self.assertIsNone(updater._verify_remote_release_origin(target, timeout=15))
        self.assertIn("refs/heads/release", commands[0])
        self.assertTrue(all("refs/heads/prerelease" not in cmd for cmd in commands))

    def test_release_origin_verification_refuses_tag_changed_after_selection(self) -> None:
        target = ReleaseTarget("2.25.0", "b" * 40, "sys-apps-v2.25.0")
        branch_sha = "c" * 40
        with patch.object(
            self.updater,
            "_capture",
            return_value=(
                0,
                f"{branch_sha}\trefs/heads/main\n"
                f"{'d' * 40}\trefs/tags/{target.tag}",
            ),
        ), patch.object(self.updater, "_run_live") as run_live:
            self.assertIsNone(
                self.updater._verify_remote_release_origin(target, timeout=15)
            )

        run_live.assert_not_called()
        self.assertIn("changed after selection", self.updater.report.error or "")

    def test_release_origin_verification_refuses_branch_changed_during_fetch(self) -> None:
        target = ReleaseTarget("2.25.0", "b" * 40, "sys-apps-v2.25.0")
        selected_branch = "c" * 40
        fetched_branch = "d" * 40

        def capture(cmd, **kwargs):
            if "ls-remote" in cmd:
                return 0, (
                    f"{selected_branch}\trefs/heads/main\n"
                    f"{target.sha}\trefs/tags/{target.tag}"
                )
            if cmd[:3] == ["git", "rev-parse", "--verify"]:
                return 0, fetched_branch
            return 0, ""

        with patch.object(self.updater, "_capture", side_effect=capture), patch.object(
            self.updater, "_run_live", return_value=True
        ) as run_live:
            self.assertIsNone(
                self.updater._verify_remote_release_origin(target, timeout=15)
            )

        self.assertEqual(run_live.call_count, 1)
        self.assertIn("changed during verification", self.updater.report.error or "")

    def test_release_origin_verification_refuses_tag_not_in_approved_branch(self) -> None:
        target = ReleaseTarget("2.25.0", "b" * 40, "sys-apps-v2.25.0")
        branch_sha = "c" * 40

        def capture(cmd, **kwargs):
            if "ls-remote" in cmd:
                return 0, (
                    f"{branch_sha}\trefs/heads/main\n"
                    f"{target.sha}\trefs/tags/{target.tag}"
                )
            if cmd[:3] == ["git", "rev-parse", "--verify"]:
                return 0, branch_sha
            if cmd[:2] == ["git", "rev-parse"]:
                return 0, target.sha
            if cmd[:3] == ["git", "merge-base", "--is-ancestor"]:
                return 1, ""
            return 0, ""

        with patch.object(self.updater, "_capture", side_effect=capture), patch.object(
            self.updater, "_run_live", return_value=True
        ) as run_live:
            self.assertIsNone(
                self.updater._verify_remote_release_origin(target, timeout=15)
            )

        self.assertEqual(run_live.call_count, 2)
        self.assertIn("not an ancestor", self.updater.report.error or "")

    def test_real_git_remote_origin_gate_with_local_bare_remote(self) -> None:
        if os.name == "nt":
            self.skipTest(
                "local Git remote transport requires the POSIX/CI Git runtime "
                "in this environment"
            )
        if shutil.which("git") is None:
            self.skipTest("git executable is required for the local remote test")

        def commit_repo(repo: Path, message: str) -> str:
            self._local_git(repo, "add", "-A")
            self._local_git(
                repo,
                "-c",
                "user.name=SysApps real-git test",
                "-c",
                "user.email=sysapps-real-git@example.invalid",
                "commit",
                "-m",
                message,
            )
            return self._local_git(repo, "rev-parse", "HEAD")

        def make_fixture() -> tuple[tempfile.TemporaryDirectory, Path, str]:
            temp = tempfile.TemporaryDirectory()
            root = Path(temp.name)
            seed = root / "seed"
            library = root / "library"
            seed.mkdir()
            library.mkdir()

            self._local_git(seed, "init")
            self._local_git(seed, "checkout", "-b", "main")
            self._local_git(library, "init")
            self._local_git(library, "checkout", "-b", "main")
            (library / "library.txt").write_text("test library\n", encoding="utf-8")
            library_sha = commit_repo(library, "library base")

            (seed / "release.json").write_text(
                '{"format":1,"version":"2.24.0"}\n',
                encoding="utf-8",
            )
            (seed / "base.txt").write_text("base\n", encoding="utf-8")
            (seed / ".gitmodules").write_text(
                "[submodule \"libs/JBLibs\"]\n"
                "\tpath = libs/JBLibs\n"
                f"\turl = {library.as_uri()}\n",
                encoding="utf-8",
            )
            self._local_git(seed, "add", ".gitmodules", "release.json", "base.txt")
            self._local_git(
                seed,
                "update-index",
                "--add",
                "--cacheinfo",
                f"160000,{library_sha},libs/JBLibs",
            )
            base_sha = commit_repo(seed, "base")
            return temp, seed, base_sha

        def finalize_fixture(
            temp: tempfile.TemporaryDirectory,
            seed: Path,
            base_sha: str,
        ) -> tuple[Path, Path]:
            root = Path(temp.name)
            remote = root / "remote.git"
            self._local_git(root, "clone", "--bare", str(seed), str(remote))
            scratch = root / "scratch"
            self._local_git(
                root,
                "clone",
                "--branch",
                "main",
                remote.as_uri(),
                str(scratch),
            )
            self._local_git(scratch, "checkout", "--detach", base_sha)
            return remote, scratch

        def release_commit(seed: Path, version: str, marker: str) -> str:
            (seed / "release.json").write_text(
                f'{{"format":1,"version":"{version}"}}\n',
                encoding="utf-8",
            )
            (seed / f"{marker}.txt").write_text(f"{marker}\n", encoding="utf-8")
            return commit_repo(seed, f"release {version}")

        def add_main_release(seed: Path, version: str) -> tuple[str, str]:
            self._local_git(seed, "checkout", "main")
            sha = release_commit(seed, version, "stable")
            tag = f"sys-apps-v{version}"
            self._local_git(seed, "tag", tag)
            return sha, tag

        def add_rc_release(seed: Path, base_sha: str, version: str) -> tuple[str, str]:
            self._local_git(seed, "checkout", "-b", "prerelease", base_sha)
            sha = release_commit(seed, version, "candidate")
            tag = f"sys-apps-v{version}"
            self._local_git(seed, "tag", tag)
            return sha, tag

        def assert_valid_update(
            scratch: Path,
            channel: str,
            version: str,
            tag: str,
        ) -> None:
            updater = ApplicationUpdater(scratch, channel=channel)
            with redirect_stdout(io.StringIO()):
                self.assertTrue(
                    updater._update_main_repository(),
                    updater.report.error or "real Git update failed",
                )
            self.assertEqual(
                self._local_git(scratch, "rev-parse", "HEAD"),
                self._local_git(scratch, "rev-parse", f"refs/tags/{tag}^{{commit}}"),
            )
            self.assertEqual(
                (scratch / "release.json").read_text(encoding="utf-8"),
                f'{{"format":1,"version":"{version}"}}\n',
            )
            self.assertEqual(
                self._local_git(
                    scratch,
                    "status",
                    "--porcelain",
                    "--untracked-files=all",
                    "--ignore-submodules=all",
                ),
                "",
            )

        def selected_target(scratch: Path, channel: str) -> ReleaseTarget:
            probe = ApplicationUpdater(scratch, channel=channel)
            code, output, _remote_head, target = probe._query_remote_release(timeout=15)
            self.assertEqual(code, 0, output)
            self.assertIsNotNone(target)
            return target

        def assert_rejected(
            scratch: Path,
            channel: str,
            expected_error: str,
        ) -> None:
            target = selected_target(scratch, channel)
            before_head = self._local_git(scratch, "rev-parse", "HEAD")
            before_gitlink = self._local_git(scratch, "ls-tree", "HEAD", "libs/JBLibs")
            before_status = self._local_git(
                scratch,
                "status",
                "--porcelain",
                "--untracked-files=all",
                "--ignore-submodules=all",
            )
            before_release = (scratch / "release.json").read_text(encoding="utf-8")
            pending_marker = Path("/etc/jb_sys_apps/scheduled_update_pending.json")
            before_pending = (
                pending_marker.read_bytes() if pending_marker.exists() else None
            )
            updater = ApplicationUpdater(
                scratch,
                scheduled_target=target,
                channel=channel,
            )
            with redirect_stdout(io.StringIO()):
                self.assertFalse(updater._update_main_repository())

            self.assertEqual(self._local_git(scratch, "rev-parse", "HEAD"), before_head)
            self.assertEqual(
                self._local_git(scratch, "ls-tree", "HEAD", "libs/JBLibs"),
                before_gitlink,
            )
            self.assertEqual(
                self._local_git(
                    scratch,
                    "status",
                    "--porcelain",
                    "--untracked-files=all",
                    "--ignore-submodules=all",
                ),
                before_status,
            )
            self.assertEqual(
                (scratch / "release.json").read_text(encoding="utf-8"),
                before_release,
            )
            self.assertEqual(
                pending_marker.read_bytes() if pending_marker.exists() else None,
                before_pending,
            )
            self.assertIn(expected_error, updater.report.error or "")

        with self.subTest("stable tag from main"):
            temp, seed, base_sha = make_fixture()
            try:
                _sha, tag = add_main_release(seed, "2.25.0")
                _remote, scratch = finalize_fixture(temp, seed, base_sha)
                assert_valid_update(scratch, UPDATE_CHANNEL_MAIN, "2.25.0", tag)
            finally:
                temp.cleanup()

        with self.subTest("RC tag from prerelease"):
            temp, seed, base_sha = make_fixture()
            try:
                _sha, tag = add_rc_release(seed, base_sha, "2.25.0-rc.1")
                _remote, scratch = finalize_fixture(temp, seed, base_sha)
                assert_valid_update(
                    scratch,
                    UPDATE_CHANNEL_PRERELEASE,
                    "2.25.0-rc.1",
                    tag,
                )
            finally:
                temp.cleanup()

        with self.subTest("stable fallback from prerelease channel"):
            temp, seed, base_sha = make_fixture()
            try:
                _sha, stable_tag = add_main_release(seed, "2.26.0")
                add_rc_release(seed, base_sha, "2.26.0-rc.1")
                _remote, scratch = finalize_fixture(temp, seed, base_sha)
                assert_valid_update(
                    scratch,
                    UPDATE_CHANNEL_PRERELEASE,
                    "2.26.0",
                    stable_tag,
                )
            finally:
                temp.cleanup()

        with self.subTest("stable tag outside main with fast-forwardable local base"):
            temp, seed, base_sha = make_fixture()
            try:
                self._local_git(seed, "checkout", "-b", "legacy", base_sha)
                _legacy_sha = release_commit(seed, "2.27.0", "legacy")
                legacy_tag = "sys-apps-v2.27.0"
                self._local_git(seed, "tag", legacy_tag)
                self._local_git(seed, "checkout", "main")
                (seed / "main-only.txt").write_text("main\n", encoding="utf-8")
                commit_repo(seed, "main moved independently")
                _remote, scratch = finalize_fixture(temp, seed, base_sha)
                assert_rejected(scratch, UPDATE_CHANNEL_MAIN, "not an ancestor")
            finally:
                temp.cleanup()

        with self.subTest("missing approved branch"):
            temp, seed, base_sha = make_fixture()
            try:
                _sha, tag = add_main_release(seed, "2.28.0")
                remote, scratch = finalize_fixture(temp, seed, base_sha)
                self._local_git(remote, "update-ref", "-d", "refs/heads/main")
                self.assertTrue(tag.startswith("sys-apps-v2.28.0"))
                assert_rejected(
                    scratch,
                    UPDATE_CHANNEL_MAIN,
                    "did not return both approved branch",
                )
            finally:
                temp.cleanup()

    def test_main_channel_can_promote_an_installed_rc_to_stable(self) -> None:
        (self.root / "release.json").write_text(
            '{"format":1,"version":"2.26.10-rc.1"}\n',
            encoding="utf-8",
        )
        self.assertEqual(self.updater._read_release_version(), "2.26.10-rc.1")

    def test_main_update_fetches_and_fast_forwards_exact_release(self) -> None:
        before = "a" * 40
        target_sha = "b" * 40
        target = ReleaseTarget(
            version="2.25.0",
            sha=target_sha,
            tag="sys-apps-v2.25.0",
        )
        captures = []

        def capture(cmd, **kwargs):
            captures.append(list(cmd))
            if cmd[:2] == ["git", "rev-parse"]:
                return 0, target_sha
            if cmd[:3] == ["git", "merge-base", "--is-ancestor"]:
                return 0, ""
            return 0, ""

        with patch.object(
            self.updater,
            "_head",
            side_effect=[before, target_sha],
        ), patch.object(
            self.updater,
            "_read_release_version",
            side_effect=["2.24.0", "2.25.0"],
        ), patch.object(
            self.updater,
            "_query_remote_release",
            return_value=(0, "", "c" * 40, target),
        ), patch.object(
            self.updater,
            "_verify_remote_release_origin",
            return_value="c" * 40,
        ) as verify_origin, patch.object(
            self.updater,
            "_capture",
            side_effect=capture,
        ), patch.object(
            self.updater,
            "_run_live",
            return_value=True,
        ) as run_live:
            self.assertTrue(self.updater._update_main_repository())

        live_commands = [call.args[1] for call in run_live.call_args_list]
        verify_origin.assert_called_once_with(target, timeout=15)
        self.assertIn(
            ["git", "-c", "submodule.recurse=false", "merge", "--ff-only", target_sha],
            live_commands,
        )
        self.assertTrue(self.updater.report.core_changed)

    def test_scheduled_release_gate_runs_before_fast_forward(self) -> None:
        from libs.app.hub.release_compatibility import ReleaseCompatibilityError

        before = "a" * 40
        target = ReleaseTarget("2.25.0", "b" * 40, "sys-apps-v2.25.0")
        for allowed in (False, True):
            with self.subTest(allowed=allowed):
                self.updater.scheduled_target = target
                self.updater.report = UpdateReport()
                events = []

                def capture(cmd, **kwargs):
                    if cmd[:2] == ["git", "rev-parse"]:
                        return 0, target.sha
                    return 0, ""

                def live(label, cmd, **kwargs):
                    events.append("fetch" if "fetch" in cmd else "merge")
                    return True

                def verify(root, *, sha, version):
                    self.assertEqual(root, self.root)
                    self.assertEqual((sha, version), (target.sha, target.version))
                    events.append("verify")
                    if not allowed:
                        raise ReleaseCompatibilityError("Incompatible Hub schema")

                with patch.object(self.updater, "_head", side_effect=[before, target.sha]), patch.object(
                    self.updater, "_read_release_version", side_effect=["2.24.0", target.version]
                ), patch.object(
                    self.updater, "_query_remote_release", return_value=(0, "", "c" * 40, target)
                ), patch.object(
                    self.updater,
                    "_verify_remote_release_origin",
                    return_value="c" * 40,
                ), patch.object(
                    self.updater, "_capture", side_effect=capture
                ), patch.object(
                    self.updater, "_run_live", side_effect=live
                ), patch(
                    "libs.app.hub.release_compatibility.verify_target_hub_compatibility", side_effect=verify
                ), patch(
                    "libs.app.scheduled_release.verify_scheduled_target", return_value=None
                ) as gate, patch.object(
                    self.updater, "_install_scheduled_runtime",
                    side_effect=lambda *args: events.append("transaction") or True,
                ) as install:
                    self.assertEqual(self.updater._update_main_repository(), allowed)
                    if allowed:
                        gate.assert_called_once_with(self.root, before=before, target=target.sha)
                        install.assert_called_once_with(before, "2.24.0", target, None)
                    else:
                        gate.assert_not_called()
                        install.assert_not_called()
                self.assertEqual(events, ["verify", "transaction"] if allowed else ["verify"])
                self.assertFalse(self.updater.report.core_changed)
                if not allowed:
                    self.assertEqual(self.updater.report.error, "Incompatible Hub schema")

    def test_scheduled_release_must_be_same_exact_newer_target(self) -> None:
        target = ReleaseTarget("2.25.0", "b" * 40, "sys-apps-v2.25.0")
        self.updater.scheduled_target = target
        changed = ReleaseTarget(target.version, "c" * 40, target.tag)
        for local_version, remote in (("2.24.0", changed), ("2.25.0", target)):
            with self.subTest(local_version=local_version), patch.object(
                self.updater, "_head", return_value="a" * 40
            ), patch.object(
                self.updater, "_read_release_version", return_value=local_version
            ), patch.object(
                self.updater, "_query_remote_release", return_value=(0, "", "d" * 40, remote)
            ), patch.object(self.updater, "_run_live") as live:
                self.assertFalse(self.updater._update_main_repository())
                live.assert_not_called()

    def test_main_update_refuses_release_downgrade(self) -> None:
        target = ReleaseTarget(
            version="2.25.0",
            sha="b" * 40,
            tag="sys-apps-v2.25.0",
        )
        with patch.object(self.updater, "_head", return_value="c" * 40), patch.object(
            self.updater, "_read_release_version", return_value="2.26.0"
        ), patch.object(
            self.updater,
            "_query_remote_release",
            return_value=(0, "", "b" * 40, target),
        ), patch.object(self.updater, "_run_live") as run_live:
            self.assertFalse(self.updater._update_main_repository())

        run_live.assert_not_called()
        self.assertIn("refusing downgrade", self.updater.report.error or "")

    def test_main_update_refuses_divergent_release_history(self) -> None:
        before = "a" * 40
        target_sha = "b" * 40
        target = ReleaseTarget(
            version="2.25.0",
            sha=target_sha,
            tag="sys-apps-v2.25.0",
        )
        merge_base_calls = 0

        def capture(cmd, **kwargs):
            nonlocal merge_base_calls
            if cmd[:2] == ["git", "rev-parse"]:
                return 0, target_sha
            if cmd[:3] == ["git", "merge-base", "--is-ancestor"]:
                merge_base_calls += 1
                return 1, ""
            return 0, ""

        with patch.object(self.updater, "_head", return_value=before), patch.object(
            self.updater, "_read_release_version", return_value="2.24.0"
        ), patch.object(
            self.updater,
            "_query_remote_release",
            return_value=(0, "", "c" * 40, target),
        ), patch.object(
            self.updater,
            "_verify_remote_release_origin",
            return_value="c" * 40,
        ), patch.object(
            self.updater,
            "_capture",
            side_effect=capture,
        ), patch.object(
            self.updater,
            "_run_live",
            return_value=True,
        ):
            self.assertFalse(self.updater._update_main_repository())

        self.assertEqual(merge_base_calls, 2)
        self.assertIn("diverged", self.updater.report.error or "")


if __name__ == "__main__":
    unittest.main()
