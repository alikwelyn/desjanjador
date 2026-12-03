#!/usr/bin/env bash
# =============================================================================
# desjanjador — regera e aplica a configuração do servidor em um passo
# =============================================================================
# Faz o ciclo completo depois de adicionar/revogar um amigo:
#
#   1. valida a configuração        (desjanjador-server check)
#   2. renderiza os artefatos       (desjanjador-server render)
#   3. instala o wg0.conf em /etc/wireguard com permissão 0600
#   4. aplica o firewall            (nft -f /etc/fio/nftables.conf)
#   5. recarrega os peers no wg     (wg syncconf, SEM derrubar o túnel)
#   6. confere o checksum do wg0.conf gerado
#
# Uso:
#   sudo ./scripts/render-server-config.sh
#   sudo ./scripts/render-server-config.sh --dir /etc/fio --no-reload
#   ./scripts/render-server-config.sh --dry-run        # só mostra o que faria
#
# Opções:
#   --dir DIR       diretório de configuração (padrão /etc/fio)
#   --iface IFACE   força a interface (padrão: lê do server.toml)
#   --no-reload     apenas gera os arquivos, não aplica nada
#   --dry-run       não escreve nem aplica; só valida e mostra
#   -h | --help     ajuda
# =============================================================================

set -euo pipefail

FIO_DIR="/etc/fio"
WG_DIR="/etc/wireguard"
IFACE_OVERRIDE=""
RELOAD=1
DRY_RUN=0
FIO_SERVER="${FIO_SERVER_BIN:-$(command -v desjanjador-server || echo /usr/local/bin/desjanjador-server)}"

log()  { printf '[fio-render] %s\n' "$*"; }
warn() { printf '[fio-render] aviso: %s\n' "$*" >&2; }
die()  { printf '[fio-render] erro: %s\n' "$*" >&2; exit 1; }

usage() {
    # Imprime o cabeçalho comentado deste arquivo (fonte única da verdade).
    awk '
        NR < 3 { next }
        /^set -euo pipefail/ { exit }
        /^# =+$/ { next }
        { sub(/^# ?/, ""); print }
    ' "${BASH_SOURCE[0]}"
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dir)       FIO_DIR="${2:?--dir precisa de valor}"; shift 2 ;;
        --iface)     IFACE_OVERRIDE="${2:?--iface precisa de valor}"; shift 2 ;;
        --no-reload) RELOAD=0; shift ;;
        --dry-run)   DRY_RUN=1; RELOAD=0; shift ;;
        -h|--help)   usage ;;
        *)           die "opção desconhecida: $1 (use --help)" ;;
    esac
done

[[ -x "$FIO_SERVER" ]] || die "desjanjador-server não encontrado em '$FIO_SERVER' (use FIO_SERVER_BIN=...)"
[[ -f "$FIO_DIR/server.toml" ]] || die "$FIO_DIR/server.toml não existe; rode install-server.sh primeiro"

# Interface: a do server.toml manda, salvo --iface explícito.
if [[ -n "$IFACE_OVERRIDE" ]]; then
    IFACE="$IFACE_OVERRIDE"
else
    IFACE="$(awk -F'"' '/^interface *=/ {print $2; exit}' "$FIO_DIR/server.toml")"
    [[ -n "$IFACE" ]] || die "não consegui ler [wireguard].interface de $FIO_DIR/server.toml"
fi

if [[ $RELOAD -eq 1 && ${EUID:-$(id -u)} -ne 0 ]]; then
    die "aplicar em /etc exige root (use sudo) — ou rode com --no-reload/--dry-run"
fi

log "configuração: $FIO_DIR"
log "interface   : $IFACE"

# --- 1) validação -----------------------------------------------------------
log "1/6 validando (desjanjador-server check)"
if ! "$FIO_SERVER" check --dir "$FIO_DIR"; then
    die "a validação falhou; nada foi aplicado (corrija os problemas acima)"
fi

if [[ $DRY_RUN -eq 1 ]]; then
    log "--dry-run: parando aqui (nada foi escrito nem aplicado)"
    exit 0
fi

# --- 2) render --------------------------------------------------------------
log "2/6 renderizando (desjanjador-server render)"
"$FIO_SERVER" render --dir "$FIO_DIR" >/dev/null
GENERATED="$FIO_DIR/${IFACE}.conf"
[[ -f "$GENERATED" ]] || die "render não gerou $GENERATED"

# --- 3) instalação do wg0.conf ---------------------------------------------
log "3/6 instalando $GENERATED em $WG_DIR/${IFACE}.conf (0600)"
install -d -m 0700 "$WG_DIR"
install -m 0600 "$GENERATED" "$WG_DIR/${IFACE}.conf"

# --- 6 (adiantado) checksum -------------------------------------------------
if [[ -f "$FIO_DIR/${IFACE}.conf.sha256" ]] && command -v sha256sum >/dev/null 2>&1; then
    ( cd "$FIO_DIR" && sha256sum -c "${IFACE}.conf.sha256" >/dev/null ) \
        && log "checksum do ${IFACE}.conf confere" \
        || warn "checksum do ${IFACE}.conf NÃO confere — o arquivo foi editado à mão?"
fi

if [[ $RELOAD -eq 0 ]]; then
    log "arquivos gerados; --no-reload pediu para não aplicar nada"
    warn "para aplicar: nft -f $FIO_DIR/nftables.conf && systemctl restart fio-wg"
    exit 0
fi

# --- 4) firewall ------------------------------------------------------------
log "4/6 aplicando firewall (nft -f $FIO_DIR/nftables.conf)"
nft -f "$FIO_DIR/nftables.conf"

# --- 5) recarrega os peers --------------------------------------------------
log "5/6 recarregando peers no WireGuard"
if ! command -v wg >/dev/null 2>&1 || ! command -v wg-quick >/dev/null 2>&1; then
    warn "wg/wg-quick ausentes; reiniciando via systemd"
    systemctl restart fio-wg.service
elif wg show "$IFACE" public-key >/dev/null 2>&1; then
    # `syncconf` aplica peers sem derrubar o túnel (ninguém perde a conexão).
    if wg syncconf "$IFACE" <(wg-quick strip "$IFACE"); then
        log "peers sincronizados sem derrubar a interface"
    else
        warn "wg syncconf falhou; reiniciando a interface"
        systemctl restart fio-wg.service
    fi
else
    log "interface $IFACE não está no ar; subindo"
    systemctl restart fio-wg.service
fi

log "6/6 conferindo"
systemctl is-active --quiet fio-wg.service \
    && log "fio-wg.service ativo" \
    || warn "fio-wg.service não está ativo (journalctl -u fio-wg -n 50)"
"$FIO_SERVER" health --dir "$FIO_DIR" || warn "health reportou falhas (veja acima)"
log "pronto"
