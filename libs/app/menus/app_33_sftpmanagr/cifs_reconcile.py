from __future__ import annotations

import os
import sys

from libs.JBLibs.helper import getLogger
from libs.JBLibs.sftp.sambaPoint import smbHelp

log = getLogger("sftp_cifs_reconcile")


def main() -> int:
    """Headless post-boot recovery for SysApps-managed SFTP CIFS mounts."""
    if os.geteuid() != 0:
        print(
            "SFTP CIFS reconcile requires root privileges.",
            file=sys.stderr,
        )
        return 77

    try:
        count = smbHelp.reconcileAllManagedCIFS(
            allow_samba_restart=True,
            settle_timeout=15.0,
        )
    except Exception as exc:
        log.exception("Managed SFTP CIFS reconcile failed: %s", exc)
        print(f"Managed SFTP CIFS reconcile failed: {exc}", file=sys.stderr)
        return 1

    log.info("Managed SFTP CIFS reconcile succeeded: %d mount(s).", count)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
