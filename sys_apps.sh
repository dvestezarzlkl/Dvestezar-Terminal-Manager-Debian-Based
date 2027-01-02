#!/bin/bash

# Kontrola, zda je skript spuštěn přes symlink
if [ ! -L "${BASH_SOURCE[0]}" ]; then
    echo
    echo "Tento skript je určen pouze pro spuštění přes symlink." >&2
    echo
    exit 1
fi

# Zjistí skutečný adresář, kde je skript (i pokud je spuštěn přes symlink)
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"

# Přesune se do adresáře, kde je skript
cd "$SCRIPT_DIR"

# Public bootstrap commands bypass the generated interactive run.sh wrapper.
# This keeps CLI behavior available without importing the menu and leaves the
# long-lived venv_run.py bootstrap unchanged for unattended compatibility.
if [ "${1:-}" = "status" ]; then
    exec "$SCRIPT_DIR/venv310/bin/python" -m libs.app.cli "$@"
fi
if [ "$#" -eq 1 ]; then
    case "$1" in
        -v|--version|-h|--help|--update)
            exec "$SCRIPT_DIR/venv310/bin/python" -m libs.app.cli "$1"
            ;;
    esac
fi

# Spustí app
./run.sh "$@"
