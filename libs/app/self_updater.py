from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time
from typing import Iterator, Sequence
from urllib.parse import quote

from libs.app.plugin_manager import CATALOG_NAME as PLUGINS_CONFIG, PluginRegistry
from libs.app.process_utils import run_bounded
from libs.app.runtime_lock import touch_runtime_operation


CORE_TOKEN_ID = "sys_apps"
MANDATORY_SUBMODULES: dict[str, str] = {
    "libs/JBLibs": "JBLibs-python",
}
UPDATE_CHECK_BRANCH = "main"
UPDATE_RELEASE_BRANCH = "release"
UPDATE_PRERELEASE_BRANCH = "prerelease"
UPDATE_CHANNEL_MAIN = "main"
UPDATE_CHANNEL_RELEASE = "release"
UPDATE_CHANNEL_PRERELEASE = "prerelease"  # Legacy local config and deferred state.
UPDATE_CHANNELS = (UPDATE_CHANNEL_MAIN, UPDATE_CHANNEL_RELEASE)
UPDATE_CHECK_TIMEOUT_SECONDS = 3
UPDATE_CHECK_CACHE_TTL_SECONDS = 300
UPDATE_RELEASE_TIMEOUT_SECONDS = 15
RELEASE_METADATA_NAME = "release.json"
RELEASE_METADATA_FORMAT = 1
RELEASE_TAG_PREFIX = "sys-apps-v"
_UPDATE_CHECK_STATES = {"current", "available", "local_ahead", "unknown"}
_VERSION_RE = re.compile(
    r"^(?P<base>[0-9]+\.[0-9]+\.[0-9]+)"
    r"(?:-rc\.(?P<rc>[1-9][0-9]*))?$"
)


def normalize_update_channel(value: object) -> str:
    """Return a safe local update channel, defaulting to stable main."""
    selected = str(value or UPDATE_CHANNEL_MAIN).strip().lower()
    if selected == UPDATE_CHANNEL_PRERELEASE:
        return UPDATE_CHANNEL_RELEASE
    return selected if selected in UPDATE_CHANNELS else UPDATE_CHANNEL_MAIN


@dataclass(frozen=True)
class ReleaseTarget:
    """Immutable SysApps release selected from a versioned Git tag."""

    version: str
    sha: str
    tag: str


@dataclass(frozen=True)
class UpdateAvailability:
    """Best-effort comparison with immutable tags from one update channel."""

    state: str = "unknown"
    local_head: str = ""
    remote_head: str = ""
    local_version: str = ""
    remote_version: str = ""
    remote_tag: str = ""
    development_ahead: bool = False
    detail: str = ""
    cached: bool = False
    target_sha: str = ""
    channel: str = UPDATE_CHANNEL_MAIN

    @property
    def status_text(self) -> str:
        if self.state == "available" and self.local_version and self.remote_version:
            return f"{self.local_version} -> {self.remote_version}"
        if self.state == "current":
            suffix = "; development ahead" if self.development_ahead else ""
            return f"up to date ({self.local_version or '?'}){suffix}"
        if self.state == "local_ahead":
            remote = self.remote_version or "?"
            return f"local differs/ahead ({self.local_version or '?'}; {self.channel} {remote})"
        return "check unavailable"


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
    scheduled_status: str = "blocked"
    scheduled_verified: bool = False
    failure_phase: str = ""
    rollback_state: str = "not-needed"
    warning_codes: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return self.core_changed or self.mandatory_changed or self.optional_changed

    @property
    def exit_code(self) -> int:
        """Process status when changed code requires the current process to exit."""
        return 0 if self.success else 1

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
            if self.changed:
                print(
                    "  STATE Repository/submodule content changed before the failure; "
                    "runtime setup is incomplete."
                )
                print(
                    "        Correct the reported problem and rerun Update/setup "
                    "before treating the installed version as healthy."
                )
        elif self.success:
            state = "changes installed" if self.changed else "already up to date"
            print(f"  DONE Update completed: {state}.")
            print("       Restart sys_apps to load the installed code.")
        print("=" * 72)


class ApplicationUpdater:
    """Update sys_apps without letting optional plugins break core."""

    def __init__(
        self,
        root: str | Path,
        *,
        scheduled_target: ReleaseTarget | None = None,
        channel: str | None = None,
    ):
        self.root = Path(root).resolve()
        # The future scheduler must pass the exact target it selected, with
        # configuration loaded and runtime locks held. Manual updates retain
        # their existing behavior.
        self.scheduled_target = scheduled_target
        if channel is None:
            from libs.app import cfg
            channel = getattr(cfg, "SCHEDULER_UPDATE_CHANNEL", UPDATE_CHANNEL_MAIN)
        self.channel = normalize_update_channel(channel)
        self.report = UpdateReport()
        self.plugins = PluginRegistry(self.root)
        self._base_env = os.environ.copy()
        self._base_env["GIT_TERMINAL_PROMPT"] = "0"
        self._base_env["GIT_NO_REPLACE_OBJECTS"] = "1"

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
                timeout=timeout if timeout is not None else (60 if self.scheduled_target else None),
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
        if self.scheduled_target is None:
            print("$ " + shlex.join(list(cmd)))
        touch_runtime_operation()
        try:
            return_code = run_bounded(
                list(cmd),
                cwd=str(cwd or self.root),
                env=env or self._base_env,
                **({
                    "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
                    "stderr": subprocess.DEVNULL, "timeout": 600,
                } if self.scheduled_target is not None else {}),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            print("Scheduled update command failed or timed out." if self.scheduled_target else f"Command failed to start: {exc}")
            return False
        touch_runtime_operation()
        if return_code == 0:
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
        if not isinstance(data, dict):
            return None
        state = str(data.get("state", ""))
        if state not in _UPDATE_CHECK_STATES:
            return None
        if str(data.get("local_head", "")) != local_head:
            return None
        if normalize_update_channel(data.get("channel", UPDATE_CHANNEL_MAIN)) != self.channel:
            return None
        return UpdateAvailability(
            state=state,
            local_head=local_head,
            remote_head=str(data.get("remote_head", "")),
            local_version=str(data.get("local_version", "")),
            remote_version=str(data.get("remote_version", "")),
            remote_tag=str(data.get("remote_tag", "")),
            development_ahead=bool(data.get("development_ahead", False)),
            detail=str(data.get("detail", "")),
            cached=True,
            target_sha=str(data.get("target_sha", "")),
            channel=self.channel,
        )

    def _save_update_check_cache(self, result: UpdateAvailability) -> None:
        cache_path = self._update_check_cache_path()
        if cache_path is None:
            return
        payload = {
            "state": result.state,
            "local_head": result.local_head,
            "remote_head": result.remote_head,
            "local_version": result.local_version,
            "remote_version": result.remote_version,
            "remote_tag": result.remote_tag,
            "target_sha": result.target_sha,
            "development_ahead": result.development_ahead,
            "detail": result.detail,
            "channel": self.channel,
        }
        try:
            cache_path.write_text(
                json.dumps(payload, ensure_ascii=True, separators=(",", ":")),
                encoding="utf-8",
            )
        except OSError:
            pass

    @staticmethod
    def _version_key(version: str) -> tuple[int, int, int, int, int] | None:
        value = str(version).strip()
        match = _VERSION_RE.fullmatch(value)
        if match is None:
            return None
        major, minor, patch = (int(part) for part in match.group("base").split("."))
        rc = match.group("rc")
        # A stable release sorts after all RCs for the same base version.
        return (major, minor, patch, 0 if rc is not None else 1, int(rc or 0))

    def _version_allowed(self, version: str) -> bool:
        if self._version_key(version) is None:
            return False
        return self.channel == UPDATE_CHANNEL_RELEASE or "-rc." not in version

    @staticmethod
    def _approved_release_branch(version: str) -> str:
        """Return the immutable source branch allowed to publish a release."""

        return (
            UPDATE_RELEASE_BRANCH
            if "-rc." in str(version)
            else UPDATE_CHECK_BRANCH
        )

    def _read_release_version(self) -> str | None:
        path = self.root / RELEASE_METADATA_NAME
        try:
            if path.is_symlink() or not path.is_file():
                return None
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, TypeError, ValueError):
            return None
        if not isinstance(raw, dict) or raw.get("format") != RELEASE_METADATA_FORMAT:
            return None
        version = str(raw.get("version", "")).strip()
        # A stable-channel client may be running an RC and must still be able
        # to promote it to the later stable tag. The channel filters remote
        # candidates, not the installed release identity.
        return version if self._version_key(version) is not None else None

    def _parse_remote_release_refs(
        self,
        output: str,
    ) -> tuple[str, ReleaseTarget | None]:
        remote_head = ""
        releases: list[tuple[tuple[int, int, int, int, int], ReleaseTarget]] = []
        branch_refs = self._channel_branch_refs()
        branch_heads: dict[str, str] = {}
        tag_ref_prefix = f"refs/tags/{RELEASE_TAG_PREFIX}"

        for line in output.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            sha, ref = parts[0].strip(), parts[1].strip()
            if ref in branch_refs:
                branch_heads[ref] = sha
                continue
            if not ref.startswith(tag_ref_prefix):
                continue
            version = ref[len(tag_ref_prefix):]
            key = self._version_key(version)
            if key is None or not self._version_allowed(version):
                continue
            releases.append((
                key,
                ReleaseTarget(
                    version=version,
                    sha=sha,
                    tag=f"{RELEASE_TAG_PREFIX}{version}",
                ),
            ))

        remote_head = next((branch_heads[ref] for ref in branch_refs if ref in branch_heads), "")
        if not releases:
            return remote_head, None
        releases.sort(key=lambda item: item[0])
        return remote_head, releases[-1][1]

    def _channel_branch_refs(self) -> tuple[str, ...]:
        if self.channel == UPDATE_CHANNEL_RELEASE:
            return (f"refs/heads/{UPDATE_RELEASE_BRANCH}", f"refs/heads/{UPDATE_PRERELEASE_BRANCH}")
        return (f"refs/heads/{UPDATE_CHECK_BRANCH}",)

    def _query_remote_release(
        self,
        *,
        timeout: int,
    ) -> tuple[int, str, str, ReleaseTarget | None]:
        with self._git_prefix((CORE_TOKEN_ID,)) as git_cmd:
            code, output = self._capture(
                git_cmd + [
                    "ls-remote",
                    "--refs",
                    "origin",
                    *self._channel_branch_refs(),
                    f"refs/tags/{RELEASE_TAG_PREFIX}*",
                ],
                timeout=timeout,
            )
        if code != 0:
            return code, output, "", None
        remote_head, target = self._parse_remote_release_refs(output)
        return code, output, remote_head, target

    def _verify_remote_release_origin(
        self,
        target: ReleaseTarget,
        *,
        timeout: int,
    ) -> str | None:
        """Verify that the selected tag is an ancestor of its approved branch.

        Release selection is intentionally best-effort and uses a single
        ``ls-remote`` call.  Before changing the checkout, repeat the exact
        tag lookup together with the branch selected from the release type,
        fetch that branch without moving a local branch, and prove the tag
        commit is in the fetched branch history.  Every mismatch fails closed
        so a tag or branch changed between selection and fetch cannot be
        installed accidentally.
        """

        branch = self._approved_release_branch(target.version)
        branch_ref = f"refs/heads/{branch}"
        tag_ref = f"refs/tags/{target.tag}"
        lookup = (branch_ref, tag_ref)
        legacy_ref = f"refs/heads/{UPDATE_PRERELEASE_BRANCH}"
        if branch == UPDATE_RELEASE_BRANCH:
            lookup += (legacy_ref,)

        try:
            with self._git_prefix((CORE_TOKEN_ID,)) as git_cmd:
                code, output = self._capture(
                    git_cmd + [
                        "ls-remote",
                        "--refs",
                        "origin",
                        *lookup,
                    ],
                    timeout=timeout,
                )
        except ValueError as exc:
            self.report.error = f"Core token {CORE_TOKEN_ID}.cd is invalid: {exc}"
            return None

        if code != 0:
            detail = "timed out" if code == 124 else "failed"
            self.report.error = f"Release origin verification {detail}: {output}"
            return None

        refs: dict[str, str] = {}
        for line in output.splitlines():
            parts = line.split()
            if len(parts) < 2 or parts[1] not in lookup:
                continue
            sha, ref = parts[0].strip(), parts[1].strip()
            if ref in refs:
                self.report.error = f"Remote returned duplicate {ref}; refusing update."
                return None
            refs[ref] = sha

        # A development mirror is a compatibility path only while the new
        # branch is absent. Never retry a failed release ancestry on it.
        if branch == UPDATE_RELEASE_BRANCH and branch_ref not in refs and legacy_ref in refs:
            branch, branch_ref = UPDATE_PRERELEASE_BRANCH, legacy_ref
        remote_branch = refs.get(branch_ref)
        remote_tag = refs.get(tag_ref)
        if not remote_branch or not re.fullmatch(r"[0-9a-f]{40}", remote_branch) or not remote_tag:
            self.report.error = (
                f"Remote did not return both approved branch {branch} and tag "
                f"{target.tag}; refusing update."
            )
            return None
        if remote_tag != target.sha:
            self.report.error = (
                f"Release tag {target.tag} changed after selection; refusing update."
            )
            return None

        try:
            with self._git_prefix((CORE_TOKEN_ID,)) as git_cmd:
                branch_fetch = git_cmd + [
                    "fetch",
                    "--no-tags",
                    "origin",
                    branch_ref,
                ]
                if not self._run_live(
                    f"Fetch approved release branch {branch}",
                    branch_fetch,
                ):
                    self.report.error = "Approved release branch fetch failed."
                    return None
        except ValueError as exc:
            self.report.error = f"Core token {CORE_TOKEN_ID}.cd is invalid: {exc}"
            return None

        code, fetched_branch = self._capture(
            ["git", "rev-parse", "--verify", "FETCH_HEAD^{commit}"]
        )
        if code != 0 or fetched_branch != remote_branch:
            self.report.error = (
                f"Approved release branch {branch} changed during verification; "
                "refusing update."
            )
            return None

        try:
            with self._git_prefix((CORE_TOKEN_ID,)) as git_cmd:
                tag_fetch = git_cmd + [
                    "fetch",
                    "--no-tags",
                    "origin",
                    f"{tag_ref}:refs/tags/{target.tag}",
                ]
                if not self._run_live(
                    f"Fetch SysApps release {target.version}",
                    tag_fetch,
                ):
                    self.report.error = "Release tag fetch failed."
                    return None
        except ValueError as exc:
            self.report.error = f"Core token {CORE_TOKEN_ID}.cd is invalid: {exc}"
            return None

        code, resolved = self._capture([
            "git",
            "rev-parse",
            f"refs/tags/{target.tag}^{{commit}}",
        ])
        if code != 0 or resolved != target.sha:
            self.report.error = (
                f"Fetched release tag {target.tag} does not resolve to "
                f"expected SHA {target.sha[:12]}."
            )
            return None

        code, _ = self._capture([
            "git",
            "merge-base",
            "--is-ancestor",
            target.sha,
            remote_branch,
        ])
        if code != 0:
            self.report.error = (
                f"Release tag {target.tag} is not an ancestor of approved remote "
                f"branch {branch}; refusing update."
            )
            return None

        self.report.steps.append(
            f"Verified release {target.version} originates from remote {branch}"
        )
        return remote_branch

    def check_availability(
        self,
        *,
        timeout: int = UPDATE_CHECK_TIMEOUT_SECONDS,
        cache_ttl: int = UPDATE_CHECK_CACHE_TTL_SECONDS,
    ) -> UpdateAvailability:
        """Compare local release metadata with remote immutable release tags."""
        def make_result(**values: object) -> UpdateAvailability:
            return UpdateAvailability(channel=self.channel, **values)

        if not (self.root / ".git").exists():
            return make_result(detail="Not a Git working tree.")

        local_head = self._head()
        if not local_head:
            return make_result(detail="Cannot resolve local HEAD.")

        local_version = self._read_release_version()
        if not local_version:
            return make_result(
                local_head=local_head,
                detail=f"Missing or invalid {RELEASE_METADATA_NAME}.",
            )

        cached = self._load_update_check_cache(local_head, cache_ttl)
        if cached is not None:
            return cached

        try:
            code, output, remote_head, target = self._query_remote_release(
                timeout=timeout
            )
        except ValueError:
            result = make_result(
                local_head=local_head,
                local_version=local_version,
                detail="Core Git credential configuration is invalid.",
            )
            self._save_update_check_cache(result)
            return result

        if code != 0:
            detail = "Remote update check timed out." if code == 124 else "Remote update check failed."
            result = make_result(
                local_head=local_head,
                local_version=local_version,
                detail=detail,
            )
            self._save_update_check_cache(result)
            return result

        if target is None:
            result = make_result(
                local_head=local_head,
                remote_head=remote_head,
                local_version=local_version,
                detail="No valid SysApps release tag was returned.",
            )
            self._save_update_check_cache(result)
            return result

        local_key = self._version_key(local_version)
        remote_key = self._version_key(target.version)
        if local_key is None or remote_key is None:
            result = make_result(
                local_head=local_head,
                remote_head=remote_head,
                local_version=local_version,
                remote_version=target.version,
                remote_tag=target.tag,
                detail="Invalid release version metadata.",
            )
            self._save_update_check_cache(result)
            return result

        if remote_key > local_key:
            state = "available"
        elif remote_key < local_key:
            state = "local_ahead"
        else:
            state = "current" if local_head == target.sha else "local_ahead"

        result = make_result(
            state=state,
            local_head=local_head,
            remote_head=remote_head,
            local_version=local_version,
            remote_version=target.version,
            remote_tag=target.tag,
            target_sha=target.sha,
            development_ahead=bool(remote_head and remote_head != target.sha),
            detail=(
                ""
                if state != "local_ahead"
                else f"Local HEAD/version does not match release tag {target.tag}."
            ),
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
        if not before:
            self.report.error = "Cannot resolve current sys_apps HEAD."
            return False

        local_version = self._read_release_version()
        if not local_version:
            self.report.error = f"Missing or invalid {RELEASE_METADATA_NAME}."
            return False

        try:
            code, output, _remote_head, target = self._query_remote_release(
                timeout=UPDATE_RELEASE_TIMEOUT_SECONDS
            )
        except ValueError as exc:
            self.report.error = f"Core token {CORE_TOKEN_ID}.cd is invalid: {exc}"
            return False

        if code != 0:
            detail = "timed out" if code == 124 else "failed"
            self.report.error = f"Release lookup {detail}: {output}"
            return False
        if target is None:
            self.report.error = "No valid SysApps release tag is available."
            return False

        local_key = self._version_key(local_version)
        target_key = self._version_key(target.version)
        if local_key is None or target_key is None:
            self.report.error = "Invalid local or remote release version."
            return False
        if self.scheduled_target is not None:
            if target != self.scheduled_target:
                self.report.error = "Scheduled release changed; recheck before updating."
                return False
            if target_key <= local_key:
                self.report.error = "Scheduled update requires a newer release."
                return False
        if target_key < local_key:
            self.report.error = (
                f"Release {target.version} is older than installed "
                f"{local_version}; refusing downgrade."
            )
            return False
        if target_key == local_key and before == target.sha:
            self.report.steps.append(
                f"Main sys_apps already at release {target.version} ({target.sha[:12]})"
            )
            return True

        if self._verify_remote_release_origin(
            target,
            timeout=UPDATE_RELEASE_TIMEOUT_SECONDS,
        ) is None:
            return False

        code, _ = self._capture([
            "git",
            "merge-base",
            "--is-ancestor",
            before,
            target.sha,
        ])
        if code != 0:
            reverse_code, _ = self._capture([
                "git",
                "merge-base",
                "--is-ancestor",
                target.sha,
                before,
            ])
            if reverse_code == 0:
                self.report.error = (
                    f"Local checkout is ahead of release {target.version}; "
                    "refusing downgrade."
                )
            elif reverse_code == 1:
                self.report.error = (
                    f"Local checkout diverged from release {target.version}; "
                    "manual review is required."
                )
            else:
                self.report.error = "Cannot verify release ancestry."
            return False

        if self.scheduled_target is not None:
            from libs.app.hub.release_compatibility import (
                ReleaseCompatibilityError, verify_target_hub_compatibility,
            )
            try:
                verify_target_hub_compatibility(
                    self.root, sha=target.sha, version=target.version,
                )
            except ReleaseCompatibilityError as exc:
                self.report.scheduled_status = "blocked-hub"
                self.report.error = str(exc)
                return False
            self.report.steps.append("Verified scheduled release Hub schema compatibility")
            from libs.app.scheduled_release import ScheduledCompatibilityError, verify_scheduled_target
            try:
                requirements = verify_scheduled_target(self.root, before=before, target=target.sha)
                return self._install_scheduled_runtime(before, local_version, target, requirements)
            except ScheduledCompatibilityError as exc:
                self.report.scheduled_status = "blocked-policy"
                self.report.error = str(exc)
                return False

        return self._fast_forward_release(before, target)

    def _fast_forward_release(self, before: str, target: ReleaseTarget) -> bool:
        if before != target.sha:
            if not self._run_live(
                f"Fast-forward sys_apps to release {target.version}",
                ["git", "-c", "submodule.recurse=false", "merge", "--ff-only", target.sha],
            ):
                self.report.error = "Main repository release fast-forward failed."
                return False

        after = self._head()
        if after != target.sha:
            self.report.error = (
                f"Updated HEAD {str(after)[:12]} does not match release "
                f"{target.sha[:12]}."
            )
            return False
        installed_version = self._read_release_version()
        if installed_version != target.version:
            self.report.error = (
                f"Installed release metadata {installed_version!r} does not match "
                f"target {target.version}."
            )
            return False
        if before != after:
            self.report.core_changed = True
        return True

    def _stage_library_pin(self, target: ReleaseTarget) -> str | None:
        """Fetch the pinned object using the installed, trusted URL, without moving HEAD."""
        path = "libs/JBLibs"
        code, entry = self._capture(["git", "ls-tree", target.sha, "--", path])
        match = re.fullmatch(r"160000 commit ([a-f0-9]{40})\tlibs/JBLibs", entry)
        if code or match is None:
            return None
        pin = match.group(1)
        check = ["git", "-C", path, "cat-file", "-t", pin]
        if self._capture(check) != (0, "commit"):
            code, url = self._capture(["git", "config", "--blob", "HEAD:.gitmodules",
                                       "--get", f"submodule.{path}.url"])
            if code or not url.startswith("https://") or "\n" in url:
                return None
            try:
                with self._git_prefix((MANDATORY_SUBMODULES[path], CORE_TOKEN_ID)) as prefix:
                    if not self._run_live("Fetch verified JBLibs revision", prefix + [
                        "-C", path, "fetch", "--no-tags", "--no-recurse-submodules", url, pin,
                    ]):
                        return None
            except (OSError, ValueError):
                return None
        return pin if self._capture(check) == (0, "commit") else None

    def _checkout_library(self, expected: str, wanted: str) -> bool:
        """Only switch between the two transaction pins. Never discard local edits."""
        path = "libs/JBLibs"
        head = self._head(self.root / path)
        if head not in (expected, wanted) or not self._submodule_tracked_changes(path)[0]:
            return False
        if head != wanted and not self._run_live(
            "Activate exact JBLibs revision",
            ["git", "-C", path, "checkout", "--no-overwrite-ignore", "--detach", wanted],
        ):
            return False
        return self._verify_submodule(path) == (True, wanted)

    def _install_scheduled_runtime(
        self, before: str, local_version: str, target: ReleaseTarget, requirements: str | None,
    ) -> bool:
        from libs.JBLibs.helper import getLogger
        from libs.app.scheduled_runtime import ScheduledRuntime, ScheduledRuntimeError
        from libs.app.scheduler_state import SchedulerStateError, begin_install, finish_install
        from libs.app.scheduler_tick import verify_installed_subprocess

        log = getLogger(__name__)
        old_pin = self._head(self.root / "libs/JBLibs")
        pin = self._stage_library_pin(target)
        if not old_pin or not pin:
            self.report.failure_phase = "submodule-stage"
            self.report.error = "Unable to prepare exact library revision."
            return False
        try:
            staged = ScheduledRuntime(self.root)
        except (OSError, ScheduledRuntimeError):
            self.report.scheduled_status = "blocked-policy"
            self.report.error = "Candidate runtime preparation failed."
            return False
        try:
            print("\n--- Prepare and verify candidate Python environment ---")
            staged.prepare(target.sha, target.version, pin, requirements)
        except (OSError, ImportError, ScheduledRuntimeError):
            log.warning("scheduler runtime update failed phase=prepare")
            self.report.failure_phase = "dependency-stage-failed" if requirements else "candidate-verification"
            staged.discard()
            self.report.scheduled_status = "blocked-policy"
            self.report.error = "Candidate runtime preparation failed."
            return False

        # The installation may spend minutes in setup. Confirm the same approved
        # release and unchanged installed base again before mutating live paths.
        if (
            self._verify_remote_release_origin(target, timeout=UPDATE_RELEASE_TIMEOUT_SECONDS) is None
            or self._head() != before
            or not self._verify_scheduled_base()
            or not self._verify_clean_worktrees()
        ):
            staged.discard()
            self.report.error = self.report.error or "Installed base changed during runtime preparation."
            return False
        try:
            pending = begin_install(before, target.sha, target.version)
        except (OSError, SchedulerStateError):
            staged.discard()
            self.report.scheduled_status = "repair-required"
            self.report.error = "Cannot record the scheduled runtime installation."
            return False

        phase = "source-activation"
        try:
            if not self._fast_forward_release(before, target):
                raise ScheduledRuntimeError("Candidate source activation failed.")
            phase = "submodule-activation"
            if not self._checkout_library(old_pin, pin):
                raise ScheduledRuntimeError("Candidate library activation failed.")
            self.report.mandatory_changed = old_pin != pin
            phase = "runtime-activation"
            staged.activate()
            phase = "setup"
            if not self._run_setup(dependencies_prepared=True):
                raise ScheduledRuntimeError("Candidate setup failed.")
            phase = "dependency-check"
            if not staged.verify_dependencies():
                raise ScheduledRuntimeError("Activated dependencies could not be verified.")
            phase = "installed-verification"
            if not verify_installed_subprocess(self.root, target.sha, target.version):
                raise ScheduledRuntimeError("Activated runtime verification failed.")
            phase = "pending-marker"
            finish_install(pending)
        except (OSError, ScheduledRuntimeError, SchedulerStateError):
            self.report.failure_phase = phase
            log.warning("scheduler runtime update failed phase=%s", phase)
            try:
                staged.restore()
                head = self._head()
                if head == target.sha and self._verify_clean_worktrees():
                    self._run_live(
                        "Restore previous SysApps checkout",
                        ["git", "-c", "submodule.recurse=false", "reset", "--merge", before],
                    )
                if (
                    self._head() != before or not self._checkout_library(pin, old_pin)
                    or not self._verify_scheduled_base()
                    or not verify_installed_subprocess(self.root, before, local_version)
                ):
                    raise ScheduledRuntimeError("Previous runtime could not be verified.")
                finish_install(pending)
            except (OSError, ScheduledRuntimeError, SchedulerStateError):
                self.report.scheduled_status = "repair-required"
                self.report.error = "Scheduled runtime rollback requires repair."
                self.report.rollback_state = "failed"
                return False
            staged.discard()
            self.report.rollback_state = "verified"
            self.report.core_changed = self.report.mandatory_changed = False
            self.report.scheduled_status = "failed"
            self.report.error = "Candidate failed; previous runtime was restored and verified."
            return False

        staged.retain_runtime()
        self.report.scheduled_verified = True
        self.report.steps.append("Verified installed release, library and Python dependencies")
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
            self.report.warning_codes.append("catalog-error")
            self.report.warnings.append(
                f"Plugin config {PLUGINS_CONFIG} cannot be read: {exc}"
            )
            return {}

    def _plugin_path(self, plugin: dict) -> str | None:
        return self.plugins.plugin_path(plugin)

    def _plugin_failure(self, plugin_id: str, optional: bool, message: str, *, warning_code: str = "optional-failure") -> bool:
        full_message = f"Plugin {plugin_id}: {message}"
        if optional:
            self.report.warning_codes.append(warning_code)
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
            self.report.warning_codes.append("skip-disabled")
            self.report.warnings.append(
                f"Plugin {plugin_id} is disabled by local plugin settings; skipped."
            )
            return True

        if not auto_update:
            self.report.warning_codes.append("skip-auto-update-disabled")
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
                warning_code="optional-failure" if initialized else "skip-private-not-installed",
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

    def _run_setup(self, *, dependencies_prepared: bool = False) -> bool:
        setup_path = self.root / "setup.sh"
        if not setup_path.is_file():
            self.report.error = "setup.sh is missing after the repository update."
            return False
        env = self._base_env.copy()
        env["DEBIAN_FRONTEND"] = "noninteractive"
        if dependencies_prepared:
            env.update(PIP_NO_INDEX="1", PIP_NO_INPUT="1", PIP_ONLY_BINARY=":all:")
        if not self._run_live(
            "Install/update runtime dependencies",
            ["bash", "setup.sh", "--no-run"],
            env=env,
        ):
            self.report.error = "setup.sh --no-run failed."
            return False
        return True

    def _verify_scheduled_base(self) -> bool:
        """Unattended installs require an intact, trusted released base."""
        if os.geteuid() != 0:
            return False
        for path in (self.root, self.root / ".git", self.root / "libs", self.root / "libs/JBLibs"):
            try:
                meta = path.stat()
                if path.is_symlink() or meta.st_uid != 0 or meta.st_mode & 0o022:
                    return False
            except OSError:
                return False
        version = self._read_release_version()
        head = self._head()
        if not version or not head:
            return False
        code, tag = self._capture(["git", "rev-parse", f"refs/tags/{RELEASE_TAG_PREFIX}{version}^{{commit}}"])
        if code or tag != head or not self._verify_submodule("libs/JBLibs")[0]:
            return False
        for path in (self.root, self.root / "libs/JBLibs"):
            code, status = self._capture(["git", "status", "--porcelain", "--untracked-files=normal", "--ignore-submodules=all"], cwd=path)
            if code or status:
                return False
        return True

    def run(self) -> UpdateReport:
        if not (self.root / ".git").exists():
            return self._fail(f"{self.root} is not a Git working tree.")
        if not self._verify_clean_worktrees():
            return self.report
        if self.scheduled_target is not None and not self._verify_scheduled_base():
            self.report.scheduled_status = "blocked-base"
            return self._fail("Installed release or runtime ownership cannot be verified.")
        touch_runtime_operation()
        if not self._update_main_repository():
            return self.report
        touch_runtime_operation()

        if not self.report.scheduled_verified:
            for path, token_id in MANDATORY_SUBMODULES.items():
                if not self._update_mandatory_submodule(path, token_id):
                    return self.report
                touch_runtime_operation()

        for plugin_id, plugin in self._load_plugins().items():
            if not self._update_plugin(plugin_id, plugin):
                return self.report
            touch_runtime_operation()

        if not self.report.scheduled_verified and not self._run_setup():
            self.report.failure_phase = "setup"
            return self.report

        touch_runtime_operation()
        self.report.success = True
        return self.report


def check_update_availability(
    root: str | Path,
    *,
    timeout: int = UPDATE_CHECK_TIMEOUT_SECONDS,
    cache_ttl: int = UPDATE_CHECK_CACHE_TTL_SECONDS,
    channel: str | None = None,
) -> UpdateAvailability:
    """Return the cached/best-effort availability for the selected channel."""

    return ApplicationUpdater(root, channel=channel).check_availability(
        timeout=timeout,
        cache_ttl=cache_ttl,
    )


def update_application(
    root: str | Path, *, channel: str | None = None,
) -> UpdateReport:
    """Run the complete sys_apps update and return its structured result."""

    from libs.app import cfg, update_progress
    from libs.app.hub.sync_lock import HubSyncBusy, hub_sync_lock
    from libs.app.hub.sync_policy import effective_sync_mode
    from libs.app.post_update_sync import Request, begin, mark
    from libs.app.scheduler_state import SchedulerStateError, finish_install, load_pending

    request: Request | None = None
    try:
        with hub_sync_lock():
            pending = load_pending()
            updater = ApplicationUpdater(root, channel=channel)
            report = updater.run()
            if pending is not None and report.success:
                from libs.app.scheduler_tick import verify_installed_subprocess
                sha, version = updater._head(), updater._read_release_version()
                if not sha or not version or not update_progress.verify(
                    lambda: verify_installed_subprocess(updater.root, sha, version), repair=True,
                ):
                    report.success = False
                    report.error = "Pending automatic update repair: fresh runtime verification failed."
                else:
                    try:
                        finish_install(pending)
                    except (OSError, SchedulerStateError):
                        report.success = False
                        report.error = "Pending automatic update repair: cannot clear verified marker."
                    else:
                        report.steps.append("Verified and cleared interrupted automatic install")
            if report.success and (report.core_changed or pending is not None) and cfg.HUB_ENABLED and effective_sync_mode() == "timer":
                from libs.app.scheduler_tick import verify_runtime_for_post_update

                sha, version = updater._head(), updater._read_release_version()
                if sha and version and update_progress.verify(
                    lambda: verify_runtime_for_post_update(updater.root, sha, version),
                ):
                    try:
                        mark(sha)
                        request = begin()
                    except (OSError, SchedulerStateError):
                        report.warnings.append("Post-update Hub request could not be saved; normal Hub schedule remains active.")
                else:
                    report.warnings.append("Post-update Hub sync not scheduled: runtime verification failed.")
    except HubSyncBusy:
        return UpdateReport(error="Hub synchronization is running; retry Update after it completes.")
    except (OSError, SchedulerStateError):
        return UpdateReport(error="Cannot verify automatic-update recovery state; review scheduler state.")

    if request is not None:
        # The collector takes its own Hub lock and loads the newly installed code.
        from libs.app.scheduler_tick import sync_post_update_hub

        if update_progress.synchronize(
            lambda: sync_post_update_hub(updater.root, request, interactive=True),
        ):
            report.warnings.append("Post-update Hub sync did not finish successfully; the scheduler will retry.")
    return report
