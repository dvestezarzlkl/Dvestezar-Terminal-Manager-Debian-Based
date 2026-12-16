from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from libs.app.self_updater import (
    ApplicationUpdater, ReleaseTarget, UpdateReport,
    UPDATE_CHANNEL_PRERELEASE,
)


class SelfUpdaterTests(unittest.TestCase):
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
        for version, branch in (("2.25.0", "main"), ("2.26.0-rc.1", "prerelease")):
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
                ), patch("libs.app.scheduled_release.verify_scheduled_target") as gate, patch("libs.app.scheduler_state.begin_install") as marker:
                    self.assertEqual(self.updater._update_main_repository(), allowed)
                    if allowed:
                        gate.assert_called_once_with(self.root, before=before, target=target.sha)
                        marker.assert_called_once_with(before, target.sha, target.version)
                    else:
                        gate.assert_not_called()
                        marker.assert_not_called()
                self.assertEqual(events, ["verify", "merge"] if allowed else ["verify"])
                self.assertEqual(self.updater.report.core_changed, allowed)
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
