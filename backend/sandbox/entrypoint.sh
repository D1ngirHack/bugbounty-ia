#!/bin/sh
# Prepara el HOME temporal del contenedor y ejecuta la herramienta indicada.
set -eu

if [ -d /opt/nuclei-templates ] && [ -d "${HOME:-/tmp}" ] && [ ! -e "$HOME/nuclei-templates" ]; then
    ln -s /opt/nuclei-templates "$HOME/nuclei-templates" 2>/dev/null || true
fi

if [ "$#" -eq 0 ]; then
    echo "Uso: bb-entrypoint <herramienta> [argumentos...]" >&2
    exit 2
fi

exec "$@"
