#!/usr/bin/env bash
# =============================================================================
# desjanjador — wrapper: provisionamento do servidor
# =============================================================================
# Atalho para `server/provisioning/install-server.sh`, para quem prefere rodar
# tudo a partir do diretório `scripts/`. Todos os argumentos são repassados.
#
#   sudo ./scripts/install-server.sh --endpoint 203.0.113.10:51820
#   sudo ./scripts/install-server.sh --uninstall
#   sudo ./scripts/install-server.sh --binary ./dist/desjanjador-server
#
# Veja `./scripts/install-server.sh --help` para a lista completa.
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
TARGET="${SCRIPT_DIR}/../server/provisioning/install-server.sh"

if [[ ! -f "$TARGET" ]]; then
    printf 'erro: %s não encontrado (este script precisa rodar de dentro do repositório)\n' "$TARGET" >&2
    exit 1
fi

exec bash "$TARGET" "$@"
