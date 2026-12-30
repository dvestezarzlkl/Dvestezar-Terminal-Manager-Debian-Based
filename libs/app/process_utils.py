"""Small helpers for bounded child processes used by headless jobs.

Scheduled operations must not release their locks while a timed-out child is
still able to mutate the checkout or publish a Hub result.  POSIX jobs get a
private process group so timeout cleanup can reap descendants as well as the
direct child.
"""
from __future__ import annotations

import os
import signal
import subprocess
from collections.abc import Sequence
from pathlib import Path


def _process_group_kwargs() -> dict[str, int | bool]:
    if os.name == "posix":
        return {"start_new_session": True}
    flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    return {"creationflags": flags} if flags else {}


def _signal_process_group(process: subprocess.Popen, sig: signal.Signals) -> None:
    if os.name == "posix":
        try:
            os.killpg(process.pid, sig)
            return
        except ProcessLookupError:
            return
        except OSError:
            # Fall back to the direct child if the group disappeared or the
            # platform refuses killpg.  The final wait still reaps it.
            pass
    try:
        process.send_signal(sig)
    except (OSError, ProcessLookupError):
        pass


def terminate_process_group(process: subprocess.Popen, *, grace_seconds: float = 5) -> None:
    """Terminate a child and its descendants, then reap the direct child."""
    if process.poll() is not None:
        return
    _signal_process_group(process, signal.SIGTERM)
    try:
        process.wait(timeout=grace_seconds)
        return
    except subprocess.TimeoutExpired:
        pass

    if os.name == "posix":
        _signal_process_group(process, signal.SIGKILL)
    else:
        # SIGKILL is not exposed by the Windows signal module.  The process
        # group flag still gives the child its own console group, while kill()
        # guarantees the direct process is not left behind on this host.
        try:
            process.kill()
        except (OSError, ProcessLookupError):
            pass
    try:
        process.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        # The caller still reports the original timeout.  There is no safe
        # success path when a process cannot be reaped.
        pass


def run_bounded(
    command: Sequence[str],
    *,
    cwd: str | Path | None = None,
    env: dict[str, str] | None = None,
    stdin=None,
    stdout=None,
    stderr=None,
    timeout: float | None = None,
    pass_fds: tuple[int, ...] = (),
) -> int:
    """Run one command and clean up its process group if it times out."""
    process = subprocess.Popen(
        list(command),
        cwd=None if cwd is None else str(cwd),
        env=env,
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
        pass_fds=pass_fds,
        **_process_group_kwargs(),
    )
    try:
        return process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        terminate_process_group(process)
        raise
