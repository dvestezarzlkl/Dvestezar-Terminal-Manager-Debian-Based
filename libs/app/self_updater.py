from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import time
from typing import Iterator, Sequence
from urllib.parse import quote

from libs.app.plugin_manager import CATALOG_NAME as PLUGINS_CONFIG, PluginRegistry
from libs.app.runtime_lock import touch_runtime_operation


CORE_TOKEN_ID = "sys_apps"
MANDATORY_SUBMODULES: dict[str, str] = {
    "libs/JBLibs": "JBLibs-python",
}
UPDATE_CHECK_BRANCH = "main"
UPDATE_CHECK_TIMEOUT_SECONDS = 3
UPDATE_CHECK_CACHE_TTL_SECONDS = 300
_UPDATE_CHECK_STATES = {"current", "available", "unknown"}


@dataclass(frozen=True)
class UpdateAvailability:
    """Best-effort comparison of the installed core revision with remote main."""

    state: str = "unknown"
    local_head: str = ""
    remote_head: str = ""
    detail: str = ""
    cached: bool = False

    @property
    def status_text(self) -> str:
        return {
            "current": "up to date",
            "available": "update available",
            "unknown": "check unavailable",
        }.get(self.state, "check unavailable")


@dataclass
class UpdateReport:
    """Result of one complete application update attempt."""

    success: bool = False
    core_changed: bool = False
    mandatory_changed: bool = False
    optional_changed: bool = False
    steps: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def changed(self) -> bool:
        return self.core_changed or self.mandatory_changed or self.optional_changed

    def print_summary(self) -> None:
        print("\n" + "=" * 72)
        print("Update summary")
        print("=" * 72)
        for step in self.steps:
            print(f"  OK   {step}")
        for warning in self.warnings:
            print(f"  WARN {warning}")
        if self.error:
            print(f"  FAIL {self.error}")
        elif self.success:
            state = "changes installed" if self.changed else "already up to date"
            print(f"  DONE Update completed: {state}.")
            print("       Restart sys_apps to load the installed code.")
        print("=" * 72)


class ApplicationUpdater:
    """Update sys_apps without letting optional plugins break core."""

    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self.report = UpdateReport()
        self.plugins = PluginRegistry(self.root)
        self._base_env = os.environ.copy()
        self._base_env["GIT_TERMINAL_PROMPT"] = "0"

    def _capture(
        self,
        cmd: Sequence[str],
        *,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> tuple[int, str]:
        try:
            proc = subprocess.run(
                list(cmd),
                cwd=str(cwd or self.root),
                env=env or self._base_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return 124, "Command timed out."
        except OSError as exc:
            return 127, str(exc)
        return proc.returncode, proc.stdout.strip()

    def _run_live(
        self,
        label: str,
        cmd: Sequence[str],
        *,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
    ) -> bool:
        print(f"\n--- {label} ---")
        print("$ " + shlex.join(list(cmd)))
        touch_runtime_operation()
        try:
            proc = subprocess.run(
                list(cmd),
                cwd=str(cwd or self.root),
                env=env or self._base_env,
                check=False,
            )
        except OSError as exc:
            print(f"Command failed to start: {exc}")
            return False
        touch_runtime_operation()
        if proc.returncode == 0:
            self.report.steps.append(label)
            return True
        return False

    def _fail(self, message: str) -> UpdateReport:
        self.report.error = message
        self.report.success = False
        return self.report

    def _head(self, path: Path | None = None) -> str | None:
        cwd = path or self.root
        code, output = self._capture(["git", "rev-parse", "HEAD"], cwd=cwd)
        return output if code == 0 and output else None

    def _update_check_cache_path(self) -> Path | None:
        git_dir = self.root / ".git"
        if not git_dir.is_dir():
            return None
        return git_dir / "sys_apps_update_check.json"

    def _load_update_check_cache(
        self,
        local_head: str,
        cache_ttl: int,
    ) -> UpdateAvailability | None:
        if cache_ttl <= 0:
            return None
        cache_path = self._update_check_cache_path()
        if cache_path is None:
            return None
        try:
            age = time.time() - cache_path.stat().st_mtime
            if age < 0 or age > cache_ttl:
                return None
            data = json.loads(cache_path.read_text(encoding="utf-8"))
        except (OSError, TypeError, ValueError):
            return None
        state = str(data.get("state", ""))
        if state not in _UPDATE_CHECK_STATES:
            return None
        if str(data.get("local_head", "")) != local_head:
            return None
        return UpdateAvailability(
            state=state,
            local_head=local_head,
            remote_head=str(data.get("remote_head", "")),
            detail=str(data.get("detail", "")),
            cached=True,
        )

    def _save_update_check_cache(self, result: UpdateAvailability) -> None:
        cache_path = self._update_check_cache_path()
        if cache_path is None:
            return
        payload = {
            "state": result.state,
            "local_head": result.local_head,
            "remote_head": result.remote_head,
            "detail": result.detail,
        }
        try:
            cache_path.write_text(
                json.dumps(payload, ensure_ascii=True, separators=(",", ":")),
                encoding="utf-8",
            )
        except OSError:
            pass

    def check_availability(
        self,
        *,
        timeout: int = UPDATE_CHECK_TIMEOUT_SECONDS,
        cache_ttl: int = UPDATE_CHECK_CACHE_TTL_SECONDS,
    ) -> UpdateAvailability:
        """Compare local HEAD with remote main without fetching or modifying the checkout."""
        if not (self.root / ".git").exists():
            return UpdateAvailability(detail="Not a Git working tree.")

        local_head = self._head()
        if not local_head:
            return UpdateAvailability(detail="Cannot resolve local HEAD.")

        cached = self._load_update_check_cache(local_head, cache_ttl)
        if cached is not None:
            return cached

        try:
            with self._git_prefix((CORE_TOKEN_ID,)) as git_cmd:
                code, output = self._capture(
                    git_cmd + [
                        "ls-remote",
                        "--heads",
                        "origin",
                        f"refs/heads/{UPDATE_CHECK_BRANCH}",
                    ],
                    timeout=timeout,
                )
        except ValueError:
            result = UpdateAvailability(
                local_head=local_head,
                detail="Core Git credential configuration is invalid.",
            )
            self._save_update_check_cache(result)
            return result

        if code != 0:
            detail = "Remote update check timed out." if code == 124 else "Remote update check failed."
            result = UpdateAvailability(local_head=local_head, detail=detail)
            self._save_update_check_cache(result)
            return result

        expected_ref = f"refs/heads/{UPDATE_CHECK_BRANCH}"
        remote_head = ""
        for line in output.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] == expected_ref:
                remote_head = parts[0].strip()
                break
        if not remote_head:
            result = UpdateAvailability(
                local_head=local_head,
                detail="Remote main revision was not returned.",
            )
            self._save_update_check_cache(result)
            return result

        result = UpdateAvailability(
            state="current" if remote_head == local_head else "available",
            local_head=local_head,
            remote_head=remote_head,
        )
        self._save_update_check_cache(result)
        return result

    def _configured_submodule_paths(self) -> set[str]:
        code, output = self._capture(
            [
                "git",
                "config",
                "--file",
                ".gitmodules",
                "--get-regexp",
                r"^submodule\..*\.path$",
            ]
        )
        if code != 0 or not output:
            return set()
        paths: set[str] = set()
        for line in output.splitlines():
            parts = line.split(maxsplit=1)
            if len(parts) == 2 and parts[1].strip():
                paths.add(parts[1].strip())
        return paths

    def _is_initialized_submodule(self, path: str) -> bool:
        return (self.root / path / ".git").exists()

    def _submodule_tracked_changes(self, path: str) -> tuple[bool, str]:
        code, output = self._capture(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=self.root / path,
        )
        if code != 0:
            return False, f"Cannot read working tree state for {path}."
        if output:
            return False, (
                f"Submodule {path} contains tracked local changes. "
                "Commit or revert them before updating:\n" + output
            )
        return True, ""

    def _verify_clean_worktrees(self) -> bool:
        code, output = self._capture(
            [
                "git",
                "status",
                "--porcelain",
                "--untracked-files=no",
                "--ignore-submodules=all",
            ]
        )
        if code != 0:
            self.report.error = "Cannot read the main repository working tree state."
            return False
        if output:
            self.report.error = (
                "The main repository contains tracked local changes. "
                "Commit or revert them before updating:\n" + output
            )
            return False

        # Only core and mandatory libraries participate in the fatal preflight.
        # Each plugin validates its own worktree later, so an optional dirty or
        # temporarily unreadable plugin cannot block a core security update.
        relevant_paths = set(MANDATORY_SUBMODULES)

        for path in sorted(relevant_paths):
            if not self._is_initialized_submodule(path):
                continue
            clean, detail = self._submodule_tracked_changes(path)
            if not clean:
                self.report.error = detail
                return False

        self.report.steps.append(
            "Main and mandatory submodule worktrees are clean"
        )
        return True

    def _token_path(self, token_id: str) -> Path:
        return self.plugins.token_path(token_id)

    def _read_token(self, token_id: str) -> tuple[str, str] | None:
        token_path = self._token_path(token_id)
        if not token_path.is_file():
            return None
        try:
            raw = token_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"cannot read token file: {exc}") from exc

        lines = raw.splitlines()
        if len(lines) != 1 or ":" not in lines[0]:
            raise ValueError("token file must contain exactly one username:token line")
        username, token = lines[0].split(":", 1)
        if not username or not token or username.strip() != username or token.strip() != token:
            raise ValueError("token file must contain non-empty username:token without spaces")
        return username, token

    def _resolve_token(self, token_ids: Sequence[str]) -> tuple[str, str] | None:
        for token_id in token_ids:
            if self._token_path(token_id).is_file():
                return self._read_token(token_id)
        return None

    def _credential_file(self, username: str, token: str) -> str:
        fd, path = tempfile.mkstemp(prefix="sys_apps_git_credential_")
        try:
            os.fchmod(fd, 0o600)
            credential = (
                "https://"
                + quote(username, safe="")
                + ":"
                + quote(token, safe="")
                + "@github.com\n"
            )
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(credential)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        return path

    @contextmanager
    def _git_prefix(self, token_ids: Sequence[str] = ()) -> Iterator[list[str]]:
        credential_file: str | None = None
        try:
            token = self._resolve_token(token_ids)
            prefix = ["git"]
            if token is not None:
                credential_file = self._credential_file(*token)
                prefix.extend(
                    [
                        "-c",
                        "credential.helper=",
                        "-c",
                        f"credential.helper=store --file={credential_file}",
                    ]
                )
            yield prefix
        finally:
            if credential_file:
                try:
                    os.unlink(credential_file)
                except OSError:
                    pass

    def _verify_submodule(self, path: str) -> tuple[bool, str]:
        code_expected, expected = self._capture(
            ["git", "rev-parse", f"HEAD:{path}"]
        )
        code_actual, actual = self._capture(
            ["git", "-C", path, "rev-parse", "HEAD"]
        )
        if code_expected != 0 or not expected:
            return False, f"Cannot resolve expected gitlink for {path}."
        if code_actual != 0 or not actual:
            return False, f"Cannot resolve installed commit for {path}."
        if expected != actual:
            return False, (
                f"{path} commit mismatch: expected {expected[:12]}, "
                f"installed {actual[:12]}."
            )
        return True, expected

    def _update_main_repository(self) -> bool:
        before = self._head()
        try:
            with self._git_prefix((CORE_TOKEN_ID,)) as git_cmd:
                cmd = git_cmd + [
                    "-c",
                    "submodule.recurse=false",
                    "pull",
                    "--ff-only",
                ]
                if not self._run_live("Update main sys_apps repository", cmd):
                    self.report.error = "Main repository update failed."
                    return False
        except ValueError as exc:
            self.report.error = f"Core token {CORE_TOKEN_ID}.cd is invalid: {exc}"
            return False

        after = self._head()
        if before != after:
            self.report.core_changed = True
        return True

    def _update_mandatory_submodule(self, path: str, token_id: str) -> bool:
        if path not in self._configured_submodule_paths():
            self.report.error = f"Mandatory submodule {path} is missing from .gitmodules."
            return False

        before = self._head(self.root / path)
        if not self._run_live(
            f"Synchronize mandatory submodule {path}",
            ["git", "submodule", "sync", "--recursive", "--", path],
        ):
            self.report.error = f"Failed to synchronize mandatory submodule {path}."
            return False

        try:
            with self._git_prefix((token_id, CORE_TOKEN_ID)) as git_cmd:
                cmd = git_cmd + [
                    "submodule",
                    "update",
                    "--init",
                    "--checkout",
                    "--recursive",
                    "--",
                    path,
                ]
                if not self._run_live(f"Install mandatory submodule {path}", cmd):
                    self.report.error = f"Failed to install mandatory submodule {path}."
                    return False
        except ValueError as exc:
            self.report.error = f"Token for mandatory submodule {path} is invalid: {exc}"
            return False

        valid, detail = self._verify_submodule(path)
        if not valid:
            self.report.error = detail
            return False
        self.report.steps.append(f"Verified mandatory submodule {path} at {detail[:12]}")
        after = self._head(self.root / path)
        if before != after:
            self.report.mandatory_changed = True
        return True

    def _load_plugins(self) -> dict[str, dict]:
        try:
            return self.plugins.load_catalog()
        except Exception as exc:
            self.report.warnings.append(
                f"Plugin config {PLUGINS_CONFIG} cannot be read: {exc}"
            )
            return {}

    def _plugin_path(self, plugin: dict) -> str | None:
        return self.plugins.plugin_path(plugin)

    def _plugin_failure(self, plugin_id: str, optional: bool, message: str) -> bool:
        full_message = f"Plugin {plugin_id}: {message}"
        if optional:
            self.report.warnings.append(full_message + " Core update continues.")
            return True
        self.report.error = full_message
        return False

    def _update_plugin(self, plugin_id: str, plugin: dict) -> bool:
        auto_update = bool(plugin.get("auto_update", True))
        optional = bool(plugin.get("optional", True))
        private = bool(plugin.get("private", False))

        try:
            enabled = self.plugins.is_enabled(plugin_id, plugin)
        except Exception as exc:
            return self._plugin_failure(
                plugin_id,
                optional,
                f"local enabled state cannot be read: {exc}",
            )
        if not enabled:
            self.report.warnings.append(
                f"Plugin {plugin_id} is disabled by local plugin settings; skipped."
            )
            return True

        if not auto_update:
            self.report.warnings.append(
                f"Plugin {plugin_id} auto-update is disabled by {PLUGINS_CONFIG}; skipped."
            )
            return True

        path = self._plugin_path(plugin)
        if path is None:
            return self._plugin_failure(
                plugin_id,
                optional,
                "has no valid adr_name and was skipped.",
            )
        if path not in self._configured_submodule_paths():
            return self._plugin_failure(
                plugin_id,
                optional,
                f"path {path} is missing from .gitmodules.",
            )

        initialized = self._is_initialized_submodule(path)
        has_token = self._token_path(plugin_id).is_file()
        access = plugin.get("access")
        access_type = access.get("type") if isinstance(access, dict) else None
        requires_token = private or access_type == "token"

        if requires_token and not has_token:
            install_state = "installed" if initialized else "not installed"
            return self._plugin_failure(
                plugin_id,
                optional,
                f"is private, {install_state} and has no {plugin_id}.cd token; skipped.",
            )

        if initialized:
            clean, detail = self._submodule_tracked_changes(path)
            if not clean:
                return self._plugin_failure(plugin_id, optional, detail)

        before = self._head(self.root / path) if initialized else None
        if not self._run_live(
            f"Synchronize plugin {plugin_id}",
            ["git", "submodule", "sync", "--recursive", "--", path],
        ):
            return self._plugin_failure(plugin_id, optional, "synchronization failed.")

        token_ids = (plugin_id,) if has_token else ()
        try:
            with self._git_prefix(token_ids) as git_cmd:
                cmd = git_cmd + [
                    "submodule",
                    "update",
                    "--init",
                    "--checkout",
                    "--recursive",
                    "--",
                    path,
                ]
                if not self._run_live(f"Install/update plugin {plugin_id}", cmd):
                    return self._plugin_failure(plugin_id, optional, "update failed.")
        except ValueError as exc:
            return self._plugin_failure(plugin_id, optional, f"token file is invalid: {exc}")

        valid, detail = self._verify_submodule(path)
        if not valid:
            return self._plugin_failure(plugin_id, optional, detail)
        self.report.steps.append(f"Verified plugin {plugin_id} at {detail[:12]}")
        after = self._head(self.root / path)
        if before != after:
            self.report.optional_changed = True
        return True

    def _run_setup(self) -> bool:
        setup_path = self.root / "setup.sh"
        if not setup_path.is_file():
            self.report.error = "setup.sh is missing after the repository update."
            return False
        env = self._base_env.copy()
        env["DEBIAN_FRONTEND"] = "noninteractive"
        if not self._run_live(
            "Install/update runtime dependencies",
            ["bash", "setup.sh", "--no-run"],
            env=env,
        ):
            self.report.error = "setup.sh --no-run failed."
            return False
        return True

    def run(self) -> UpdateReport:
        if not (self.root / ".git").exists():
            return self._fail(f"{self.root} is not a Git working tree.")
        if not self._verify_clean_worktrees():
            return self.report
        touch_runtime_operation()
        if not self._update_main_repository():
            return self.report
        touch_runtime_operation()

        for path, token_id in MANDATORY_SUBMODULES.items():
            if not self._update_mandatory_submodule(path, token_id):
                return self.report
            touch_runtime_operation()

        for plugin_id, plugin in self._load_plugins().items():
            if not self._update_plugin(plugin_id, plugin):
                return self.report
            touch_runtime_operation()

        if not self._run_setup():
            return self.report

        touch_runtime_operation()
        self.report.success = True
        return self.report


def check_update_availability(
    root: str | Path,
    *,
    timeout: int = UPDATE_CHECK_TIMEOUT_SECONDS,
    cache_ttl: int = UPDATE_CHECK_CACHE_TTL_SECONDS,
) -> UpdateAvailability:
    """Return the cached/best-effort remote-main availability state."""

    return ApplicationUpdater(root).check_availability(
        timeout=timeout,
        cache_ttl=cache_ttl,
    )


def update_application(root: str | Path) -> UpdateReport:
    """Run the complete sys_apps update and return its structured result."""

    return ApplicationUpdater(root).run()
