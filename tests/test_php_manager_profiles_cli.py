from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.app.php_manager import cli, cli_lifecycle
from libs.app.php_manager.apt_review import AptSeries
from libs.app.php_manager.apt_runtime import Runtime
from libs.app.php_manager.managed_install import ManagedInstallError
from libs.app.php_manager.profiles import ProfileError, load_profile, make_profile, render_profile, source_profile


class ProfileTest(unittest.TestCase):
    def test_round_trip_build_pins_and_modules(self) -> None:
        build = source_profile("8.2.37")
        profile = make_profile("8.2", ("zip", "apcu"), name="JBCore", build=build)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "runtime.yaml"
            path.write_text(render_profile(profile), encoding="utf-8")
            self.assertEqual(load_profile(path), profile)
            profile.require_target("8.2", build)
            with self.assertRaisesRegex(ProfileError, "target_mismatch"):
                profile.require_target("8.2", source_profile("8.2.36"))
            path.write_text(render_profile(profile).replace(build.source_sha256, "0" * 64), encoding="utf-8")
            with self.assertRaisesRegex(ProfileError, "pin_mismatch"):
                load_profile(path)

    def test_duplicate_keys_and_aliases_do_not_select_a_different_profile(self) -> None:
        profile = make_profile("8.2", ("apcu",))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "runtime.yaml"
            valid = render_profile(profile)
            path.write_text(valid + "series: '8.3'\n", encoding="utf-8")
            with self.assertRaisesRegex(ProfileError, "invalid_profile_keys"):
                load_profile(path)
            path.write_text(valid.replace("extensions:\n- apcu", "extensions: &profile [*profile]"), encoding="utf-8")
            with self.assertRaisesRegex(ProfileError, "yaml_alias"):
                load_profile(path)

    def test_cli_writes_new_profile_and_import_plans_only_additions(self) -> None:
        snapshot = AptSeries("8.2", {"php8.2-zip": "1"}, {"php8.2-apcu": "2"}, frozenset({"php8.2-apcu"}))
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "runtime.yaml"
            copied = Path(tmp) / "normalized.yaml"
            self.assertEqual(cli.main(["8.2", "-l", str(profile), "--enable", "apcu", "--enable", "xdebug"]), 0)
            output = io.StringIO()
            simulated = SimpleNamespace(operations=("Inst php8.2-apcu",))
            with (patch.object(cli, "read_apt_series", return_value=snapshot),
                  patch.object(cli, "review_module_changes", return_value=simulated) as plan,
                  redirect_stdout(output)):
                self.assertEqual(cli.main(["--import-profile", str(profile), "-l", str(copied)]), 0)
            preview = json.loads(output.getvalue())
            self.assertEqual(preview["add"], ["apcu"])
            self.assertEqual(preview["unavailable"], [
                {"extension": "xdebug", "reason": "no_repository_candidate"},
            ])
            plan.assert_called_once_with(snapshot, {"php8.2-zip", "php8.2-apcu"})
            self.assertEqual(copied.read_bytes(), profile.read_bytes())
            with self.assertRaises(FileExistsError):
                cli._save_profile(load_profile(profile), copied)

    def test_menu_import_reuses_the_draft_confirmation(self) -> None:
        from libs.app.menus.app_45_php_manager import menu, template_menu

        snapshot = AptSeries("8.2", {"php8.2-zip": "1"}, {"php8.2-apcu": "2"}, frozenset({"php8.2-apcu"}))
        draft = menu._PackagesMenu(lambda: None)
        draft.snapshot = snapshot
        draft.selected = {"php8.2-zip"}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "runtime.yaml"
            path.write_text(render_profile(make_profile("8.2", ("apcu",))), encoding="utf-8")
            with patch.object(menu, "get_input", return_value=str(path)), patch.object(menu, "read_apt_series", return_value=snapshot):
                with patch.object(template_menu, "confirm", return_value=False):
                    draft._import_profile(SimpleNamespace())
                self.assertEqual(draft.selected, {"php8.2-zip"})
                with patch.object(template_menu, "confirm", return_value=True):
                    draft._import_profile(SimpleNamespace())
                self.assertEqual(draft.selected, {"php8.2-zip", "php8.2-apcu"})


class LifecycleTest(unittest.TestCase):
    endpoint = "example.test/health.php"

    def setUp(self) -> None:
        runtime = Runtime("8.2.37", ("apcu",), ("apcu",), ("a" * 64, "b" * 64))
        self.active = SimpleNamespace(
            build=Path("/opt/phpsys/apt82/builds/old"), managed=runtime, backup=None,
            pid=120, packages=(("php8.2-fpm", "1"),),
            baseline=SimpleNamespace(sockets=("/run/php/php8.2-fpm.sock",), websites=("example.test",), apache=1),
        )
        self.change = SimpleNamespace(
            origin=self.active,
            target=SimpleNamespace(path=Path("/opt/phpsys/apt82/builds/new"), runtime=runtime),
        )

    def invoke(self, *args: str) -> tuple[int, dict[str, object]]:
        out = io.StringIO()
        with patch.object(cli.os, "geteuid", return_value=0), redirect_stdout(out):
            rc = cli.main([*args, "--web", self.endpoint])
        return rc, json.loads(out.getvalue())

    def test_verify_uses_live_runtime_review(self) -> None:
        with patch.object(cli_lifecycle.apt_retirement, "review_migrated_runtime", return_value=self.active) as review:
            rc, result = self.invoke("--verify", "migrated")
        self.assertEqual(rc, 0)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["fpm_pid"], 120)
        self.assertEqual(result["apt_packages"], 1)
        self.assertEqual(result["current"]["cli_modules"], ["apcu"])
        self.assertEqual(review.call_args.args[0].host, "example.test")

    def test_preview_does_not_apply_or_take_global_lock(self) -> None:
        with (patch.object(cli_lifecycle, "try_acquire_interactive_lock") as lock,
              patch.object(cli_lifecycle.apt_update, "review_build_switch", return_value=self.change) as review,
              patch.object(cli_lifecycle.apt_update, "apply_build_switch") as apply):
            rc, result = self.invoke("--update", "migrated", "--artifact", "build.zip", "--dry-run")
        self.assertEqual(rc, 0)
        self.assertEqual(result["status"], "preview")
        self.assertEqual(result["candidate"]["id"], "new")
        self.assertEqual(review.call_args.args[0], Path("build.zip"))
        lock.assert_not_called()
        apply.assert_not_called()

    def test_apply_shows_active_and_previous_builds_and_releases_lock(self) -> None:
        lock_owner = SimpleNamespace(close=lambda: None)
        with (patch.object(lock_owner, "close") as close,
              patch.object(cli_lifecycle, "try_acquire_interactive_lock", return_value=(lock_owner, None)),
              patch.object(cli_lifecycle.apt_update, "review_build_switch", return_value=self.change) as review,
              patch.object(cli_lifecycle.apt_update, "apply_build_switch") as apply):
            rc, result = self.invoke("--rollback", "migrated", "--apply")
        self.assertEqual(rc, 0)
        self.assertEqual(result["status"], "applied")
        self.assertEqual(result["current"]["id"], "new")
        self.assertEqual(result["previous"]["id"], "old")
        self.assertNotIn("fpm_pid", result)
        self.assertIsNone(review.call_args.args[0])
        apply.assert_called_once_with(self.change)
        close.assert_called_once()

    def test_health_failure_reports_rollback_as_failure_and_releases_lock(self) -> None:
        lock_owner = SimpleNamespace(close=lambda: None)
        with (patch.object(lock_owner, "close") as close,
              patch.object(cli_lifecycle, "try_acquire_interactive_lock", return_value=(lock_owner, None)),
              patch.object(cli_lifecycle.apt_update, "review_build_switch", return_value=self.change),
              patch.object(cli_lifecycle.apt_update, "apply_build_switch",
                           side_effect=ManagedInstallError("restored", "HTTP 503"))):
            rc, result = self.invoke("--update", "migrated", "--artifact", "build.zip", "--apply")
        self.assertEqual(rc, 1)
        self.assertEqual(result["error"], "restored")
        self.assertEqual(result["detail"], "HTTP 503")
        close.assert_called_once()

    def test_standalone_rollback_previews_the_retained_revision(self) -> None:
        build = SimpleNamespace(version="8.2.37", unit="phpsys-php82-fpm.service", current=Path("/opt/phpsys/current"))
        source = source_profile("8.2.37")
        active = SimpleNamespace(build=build, identity="a" * 64, profile=source)
        previous = SimpleNamespace(build=build, identity="b" * 64, profile=source)
        change = SimpleNamespace(origin=active, target=previous, pid=113, sockets=("/run/phpsys-php82/www.sock",),
                                 websites=None, apache=None)
        with (patch.object(cli_lifecycle.managed_update, "review_change", return_value=change) as review,
              patch.object(cli_lifecycle.managed_update, "apply_change") as apply):
            rc, result = self.invoke("--rollback", "managed", "--dry-run")
        self.assertEqual(rc, 0)
        self.assertEqual(result["target"], "managed")
        self.assertEqual(result["candidate"]["id"], previous.identity)
        self.assertIsNone(review.call_args.args[0])
        apply.assert_not_called()

    def test_exact_managed_selector_reuses_lifecycle_for_php_85(self) -> None:
        with patch.object(cli_lifecycle, "_managed", return_value={"status": "verified"}) as backend:
            rc, result = self.invoke("--verify", "m8.5")
        self.assertEqual(rc, 0)
        self.assertEqual(result["target"], "managed")
        self.assertEqual(backend.call_args.args[-1], "8.5")
        self.assertEqual(backend.call_args.args[2].host, "example.test")

    def test_busy_process_blocks_apply_before_candidate_review(self) -> None:
        with (patch.object(cli_lifecycle, "try_acquire_interactive_lock", return_value=(None, None)),
              patch.object(cli_lifecycle.apt_update, "review_build_switch") as review):
            rc, result = self.invoke("--rollback", "migrated", "--apply")
        self.assertEqual(rc, 2)
        self.assertEqual(result["error"], "runtime_busy")
        review.assert_not_called()
