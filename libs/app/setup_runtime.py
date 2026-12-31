"""Use the same physical environment installer from setup.sh and the scheduler."""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
import sys
from typing import Iterator

from libs.app.hub.sync_lock import _lock_path, hub_sync_lock
from libs.app.process_utils import run_bounded
from libs.app.runtime_lock import _flock_owner_pid, owner_still_matches, try_acquire_interactive_lock
from libs.app.scheduled_release import _requirements
from libs.app.scheduled_runtime import ScheduledRuntime, ScheduledRuntimeError, _stable_interpreter


@contextmanager
def setup_locks() -> Iterator[None]:
    """Direct setup takes both locks. Update already holds both in the parent."""
    lock, owner = try_acquire_interactive_lock()
    if lock is None:
        parent = os.getppid()
        if (owner is None or not owner.metadata_valid or parent <= 1 or owner.identity.pid != parent
                or not owner_still_matches(owner) or _flock_owner_pid(_lock_path().lstat()) != parent):
            raise ScheduledRuntimeError("SysApps právě používá jiný proces.")
        yield
        return
    try:
        with lock.operation_scope("sysapps.setup"), hub_sync_lock():
            yield
    finally:
        lock.close()


def install(root: Path) -> None:
    """Keep the original untouched until the replacement passes pip check."""
    if os.geteuid() != 0 or root != Path.cwd():
        raise ScheduledRuntimeError("Setup vyžaduje root a adresář aplikace.")
    with setup_locks():
        pins = _requirements(root, "HEAD")
        runtime = ScheduledRuntime(root)
        try:
            if not runtime._run("git", "diff", "--quiet", "HEAD", "--", "requirements.txt"):
                raise ScheduledRuntimeError("Místní requirements.txt se liší od instalované verze.")
            binary = _stable_interpreter(root)
            if runtime.live.is_symlink() and not os.environ.get("SYS_APPS_PYTHON_BIN"):
                binary = runtime.usable_python() or binary
            print(f"Ověřuji závislosti pro {binary} mimo aktivní prostředí...", flush=True)
            runtime.prepare_venv(pins, binary)
            print(f"Vytvářím fyzický adresář {runtime.live} z ověřených balíků...", flush=True)
            runtime.activate()
            code = run_bounded(
                ["bash", "setup.sh", "--no-run"], cwd=root, timeout=600,
                env=dict(runtime.env, SYS_APPS_PREPARED_VENV="1", PIP_NO_INDEX="1"),
            )
            if code or not runtime.verify_dependencies():
                raise ScheduledRuntimeError("Instalace nebo závěrečná kontrola prostředí selhala.")
        except BaseException:
            # A failed restore must leave the transaction available for diagnosis.
            runtime.restore()
            runtime.discard()
            raise
        runtime.retain_runtime()
        print(f"Ověřeno {runtime.live} ({binary}).", flush=True)


if __name__ == "__main__":
    try:
        install(Path(__file__).resolve().parents[2])
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as exc:
        print(f"Instalace prostředí se nezdařila. {exc}", file=sys.stderr)
        raise SystemExit(1)
