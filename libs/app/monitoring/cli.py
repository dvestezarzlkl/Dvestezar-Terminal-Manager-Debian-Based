"""Public status CLI. Live collection is root-only; the cache is agent-readable."""

from __future__ import annotations

import os
import sys
from typing import Sequence


def main(args: Sequence[str] | None = None) -> int:
    """Return 0 for an observed snapshot, 1 for incomplete collection, 2 misuse.

    A known stopped service/missing mount is valid measured data and returns 0.
    Unknown observations return 1, but are published so Zabbix can alert on them.
    """
    values = tuple(sys.argv[1:] if args is None else args)
    if values == ("--help",):
        print("Usage: sys_apps status [--json | --write-cache | --enable | --disable]\n"
              "--json         Read live state (default), no system changes.\n"
              "--write-cache  Atomically refresh the public agent status file.\n"
              "--enable       Install and enable the local one-minute collector.\n"
              "--disable      Stop/disable the collector timer; keep the last status.\n"
              "No command applies configuration, repairs mounts or starts application services.")
        return 0
    if values not in ((), ("--json",), ("--write-cache",), ("--enable",), ("--disable",)):
        print("Invalid status arguments; use sys_apps status --help.", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("Live SysApps status requires root. Zabbix reads /var/lib/sysapps-monitoring/status.json.",
              file=sys.stderr)
        return 77
    try:
        if values == ("--disable",):
            from .service import disable
            disable()
            return 0
        from .runtime import collect_snapshot, encode_snapshot, write_cache
        snapshot = collect_snapshot()
        if values in (("--write-cache",), ("--enable",)):
            write_cache(snapshot)
        if values == ("--enable",):
            from .service import enable
            enable()
        if values in ((), ("--json",)):
            print(encode_snapshot(snapshot), end="")
        return 0 if snapshot.collection_ok else 1
    except Exception:
        # Keep internal/backend errors and any potential credentials off stdout.
        print("SysApps status failed; no application configuration was changed.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
