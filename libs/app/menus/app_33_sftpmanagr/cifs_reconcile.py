from __future__ import annotations

import os
import sys
import time

from libs.JBLibs.helper import getLogger
from libs.JBLibs.sftp.sambaPoint import (
    ManagedCIFSInvariantError,
    ManagedCIFSTargetNotEmptyError,
    smbHelp,
)

log = getLogger("sftp_cifs_reconcile")

BOOT_RECONCILE_ATTEMPTS = 4
BOOT_RECONCILE_RETRY_SECONDS = 5.0
BOOT_RECONCILE_SETTLE_SECONDS = 10.0


def _retryable(exc: Exception) -> bool:
    """Retry only failures that may resolve as boot/network/Samba settles."""
    if isinstance(exc, ManagedCIFSTargetNotEmptyError):
        return False
    if isinstance(exc, ManagedCIFSInvariantError) and exc.unexpected:
        return False
    return True


def main() -> int:
    """Headless post-boot recovery for SysApps-managed SFTP CIFS mounts.

    Retry is deliberately implemented here instead of systemd Restart= so the
    same Type=oneshot unit remains valid on systemd 237 / Ubuntu 18.04.
    """
    if os.geteuid() != 0:
        print(
            "SFTP CIFS reconcile requires root privileges.",
            file=sys.stderr,
        )
        return 77

    from libs.app import cfg
    from libs.app.runtime_log import start_record
    log.info("%s", start_record(cfg.VERSION, "sftp-cifs-reconcile"))

    last_error: Exception | None = None
    for attempt in range(1, BOOT_RECONCILE_ATTEMPTS + 1):
        try:
            count = smbHelp.reconcileAllManagedCIFS(
                allow_samba_restart=True,
                settle_timeout=BOOT_RECONCILE_SETTLE_SECONDS,
            )
        except Exception as exc:
            last_error = exc
            final_attempt = attempt >= BOOT_RECONCILE_ATTEMPTS
            if final_attempt or not _retryable(exc):
                log.exception(
                    "Managed SFTP CIFS reconcile failed on attempt %d/%d: %s",
                    attempt,
                    BOOT_RECONCILE_ATTEMPTS,
                    exc,
                )
                print(
                    "Managed SFTP CIFS reconcile failed "
                    f"after {attempt} attempt(s): {exc}",
                    file=sys.stderr,
                )
                return 1

            log.warning(
                "Managed SFTP CIFS reconcile attempt %d/%d failed: %s; "
                "retrying in %.1fs.",
                attempt,
                BOOT_RECONCILE_ATTEMPTS,
                exc,
                BOOT_RECONCILE_RETRY_SECONDS,
            )
            time.sleep(BOOT_RECONCILE_RETRY_SECONDS)
            continue

        log.info(
            "Managed SFTP CIFS reconcile succeeded on attempt %d/%d: %d mount(s).",
            attempt,
            BOOT_RECONCILE_ATTEMPTS,
            count,
        )
        return 0

    # Defensive fallback; the loop always returns on success or final failure.
    if last_error is not None:
        print(f"Managed SFTP CIFS reconcile failed: {last_error}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
