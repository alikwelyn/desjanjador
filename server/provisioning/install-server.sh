#!/usr/bin/env bash
# =============================================================================
# desjanjador — provisionamento do servidor (bare metal Debian/Ubuntu)
# =============================================================================
# Instala e configura, de forma IDEMPOTENTE, tudo que o servidor do desjanjador precisa:
#
#   1. pacotes: wireguard, wireguard-tools, nftables, curl, jq
#   2. sysctl:   net.ipv4.ip_forward=1 e net.ipv6.conf.all.forwarding=1
#   3. binário:  desjanjador-server em /usr/local/bin (cópia ou build)
#   4. config:   /etc/fio/{server.toml,server.key,peers.json} (init se faltar)
#   5. artefatos: /etc/fio/{wg0.conf,nftables.conf,peers.nft} + /etc/wireguard
#   6. units:    fio-firewall, fio-wg, fio-health(.timer), fio-monitor(.timer)
#   7. sobe tudo e imprime os próximos passos
#
# Uso:
#   sudo ./install-server.sh --endpoint 203.0.113.10:51820
#   sudo ./install-server.sh --binary ./desjanjador-server            # binário pronto
#   sudo ./install-server.sh --uninstall                      # remove (mantém /etc/fio)
#   sudo ./install-server.sh --uninstall --purge              # remove TUDO
#
# Opções:
#   --endpoint HOST:PORTA   endpoint público usado no `init` (só na 1ª execução)
#   --network CIDR          rede do túnel (padrão 10.66.0.0/24)
#   --interface IFACE       interface WireGuard (padrão wg0)
#   --port PORTA            porta UDP do WireGuard (padrão 51820)
#   --ssh-port PORTA        porta SSH a liberar no firewall (padrão 22)
#   --wan IFACE             interface WAN do firewall (padrão auto)
#   --dir DIR               diretório de configuração (padrão /etc/fio)
#   --binary ARQUIVO        instala este `desjanjador-server` já compilado
#   --no-monitor            não instala o coletor de métricas
#   --no-health             não instala o timer de diagnóstico
#   --force                 segue em distro não suportada / refaz config
#   --purge                 com --uninstall, remove também /etc/fio e /var/lib/fio
#   -h | --help             esta ajuda
#
# Requisitos: root, systemd, nftables >= 0.9.8, kernel com módulo wireguard.
# Testado em Debian 12 e Ubuntu 22.04/24.04. Nada aqui é específico do desjanjador
# Cloud: é o seu próprio servidor.
# =============================================================================

set -euo pipefail

# ---------------------------------------------------------------------------
# Configuração padrão (sobrescrita por flags)
# ---------------------------------------------------------------------------
FIO_DIR="/etc/fio"
WG_DIR="/etc/wireguard"
BIN_PATH="/usr/local/bin/desjanjador-server"
MONITOR_PATH="/usr/local/lib/fio/fio-monitor.sh"
STATE_DIR="/var/lib/fio"
SYSCTL_FILE="/etc/sysctl.d/99-fio.conf"
UNIT_DIR="/etc/systemd/system"

ENDPOINT=""
NETWORK="10.66.0.0/24"
IFACE="wg0"
WG_PORT="51820"
SSH_PORT="22"
WAN="auto"
BINARY_SRC=""
INSTALL_MONITOR=1
INSTALL_HEALTH=1
FORCE=0
UNINSTALL=0
PURGE=0

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"
UNIT_SRC="${REPO_ROOT}/server/systemd"

# ---------------------------------------------------------------------------
# Saída
# ---------------------------------------------------------------------------
if [[ -t 1 ]]; then
    C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_RED=$'\033[31m'
    C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_BLUE=$'\033[34m'
else
    C_RESET=""; C_BOLD=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""
fi

log()  { printf '%s[fio]%s %s\n' "$C_BLUE" "$C_RESET" "$*"; }
ok()   { printf '%s[fio]%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '%s[fio]%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
die()  { printf '%s[fio] erro:%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; exit 1; }

usage() {
    # Imprime o cabeçalho comentado deste próprio arquivo (fonte única da
    # verdade para a ajuda): tudo entre a 3ª linha e o primeiro `set`.
    awk '
        NR < 3 { next }
        /^set -euo pipefail/ { exit }
        /^# =+$/ { next }
        { sub(/^# ?/, ""); print }
    ' "${BASH_SOURCE[0]}"
    exit 0
}

# ---------------------------------------------------------------------------
# Parsing de argumentos
# ---------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
    case "$1" in
        --endpoint)   ENDPOINT="${2:?--endpoint precisa de valor}"; shift 2 ;;
        --network)    NETWORK="${2:?--network precisa de valor}"; shift 2 ;;
        --interface)  IFACE="${2:?--interface precisa de valor}"; shift 2 ;;
        --port)       WG_PORT="${2:?--port precisa de valor}"; shift 2 ;;
        --ssh-port)   SSH_PORT="${2:?--ssh-port precisa de valor}"; shift 2 ;;
        --wan)        WAN="${2:?--wan precisa de valor}"; shift 2 ;;
        --dir)        FIO_DIR="${2:?--dir precisa de valor}"; shift 2 ;;
        --binary)     BINARY_SRC="${2:?--binary precisa de valor}"; shift 2 ;;
        --no-monitor) INSTALL_MONITOR=0; shift ;;
        --no-health)  INSTALL_HEALTH=0; shift ;;
        --force)      FORCE=1; shift ;;
        --uninstall)  UNINSTALL=1; shift ;;
        --purge)      PURGE=1; shift ;;
        -h|--help)    usage ;;
        *)            die "opção desconhecida: $1 (use --help)" ;;
    esac
done

# ---------------------------------------------------------------------------
# Pré-checagens
# ---------------------------------------------------------------------------
require_root() {
    [[ ${EUID:-$(id -u)} -eq 0 ]] || die "precisa ser root (use: sudo $0 ...)"
}

require_systemd() {
    [[ -d /run/systemd/system ]] || die "este host não está com systemd ativo; o desjanjador depende dele"
    command -v systemctl >/dev/null 2>&1 || die "systemctl não encontrado"
}

check_distro() {
    [[ -r /etc/os-release ]] || die "/etc/os-release não encontrado; distro desconhecida"
    # shellcheck disable=SC1091
    . /etc/os-release
    local id_like="${ID_LIKE:-}"
    case "${ID:-}" in
        debian|ubuntu|raspbian|linuxmint|pop) return 0 ;;
    esac
    case " ${id_like} " in
        *debian*) return 0 ;;
    esac
    if [[ $FORCE -eq 1 ]]; then
        warn "distro '${ID:-?}' não é Debian/Ubuntu; seguindo por causa de --force"
        return 0
    fi
    die "distro '${ID:-?}' não suportada (esperado Debian/Ubuntu). Use --force se souber o que está fazendo."
}

validate_inputs() {
    [[ "$IFACE" =~ ^[A-Za-z0-9_=+.-]{1,15}$ ]] || die "interface inválida: '$IFACE' (máx. 15 caracteres)"
    [[ "$WG_PORT" =~ ^[0-9]+$ ]] && (( WG_PORT > 0 && WG_PORT < 65536 )) || die "porta WireGuard inválida: $WG_PORT"
    [[ "$SSH_PORT" =~ ^[0-9]+$ ]] && (( SSH_PORT > 0 && SSH_PORT < 65536 )) || die "porta SSH inválida: $SSH_PORT"
    [[ "$NETWORK" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/([0-9]|[12][0-9]|3[0-2])$ ]] || die "rede inválida: '$NETWORK' (ex.: 10.66.0.0/24)"
    if [[ -n "$ENDPOINT" && ! "$ENDPOINT" =~ ^.+:[0-9]+$ ]]; then
        die "endpoint inválido: '$ENDPOINT' (esperado host:porta)"
    fi
}

# ---------------------------------------------------------------------------
# Instalação/atualização do binário desjanjador-server
# ---------------------------------------------------------------------------
install_binary() {
    local source_bin=""

    if [[ -n "$BINARY_SRC" ]]; then
        [[ -f "$BINARY_SRC" ]] || die "--binary: arquivo não encontrado: $BINARY_SRC"
        source_bin="$BINARY_SRC"
        log "usando binário informado: $source_bin"
    elif command -v desjanjador-server >/dev/null 2>&1; then
        source_bin="$(command -v desjanjador-server)"
        log "usando desjanjador-server do PATH: $source_bin"
    elif command -v cargo >/dev/null 2>&1 && [[ -f "${REPO_ROOT}/Cargo.toml" ]]; then
        log "compilando desjanjador-server a partir do repositório (pode levar alguns minutos)"
        ( cd "$REPO_ROOT" && cargo build --release -p fio-server-cli )
        source_bin="${REPO_ROOT}/target/release/desjanjador-server"
        [[ -f "$source_bin" ]] || die "build não produziu $source_bin"
    else
        die "não encontrei o binário desjanjador-server. Opções: --binary <arquivo>, \
instalar em /usr/local/bin antes, ou rodar a partir do repositório com cargo instalado."
    fi

    install -d -m 0755 "$(dirname "$BIN_PATH")"
    install -m 0755 "$source_bin" "$BIN_PATH"
    ok "binário instalado em $BIN_PATH ($("$BIN_PATH" version | head -n1))"
}

# ---------------------------------------------------------------------------
# Pacotes
# ---------------------------------------------------------------------------
install_packages() {
    local pkgs=(wireguard wireguard-tools nftables curl jq)
    local missing=()
    local pkg

    if ! command -v apt-get >/dev/null 2>&1; then
        die "apt-get não encontrado; esta versão suporta apenas Debian/Ubuntu"
    fi

    for pkg in "${pkgs[@]}"; do
        if ! dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null | grep -q '^installed$'; then
            missing+=("$pkg")
        fi
    done

    if [[ ${#missing[@]} -eq 0 ]]; then
        ok "pacotes já instalados: ${pkgs[*]}"
        return 0
    fi

    log "instalando pacotes: ${missing[*]}"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y --no-install-recommends "${missing[@]}"
    ok "pacotes instalados"

    [[ -f /usr/bin/wg-quick || -f /usr/local/bin/wg-quick ]] \
        || die "wg-quick não apareceu após instalar wireguard-tools"
}

# ---------------------------------------------------------------------------
# sysctl (forwarding)
# ---------------------------------------------------------------------------
configure_sysctl() {
    local tmp
    tmp="$(mktemp)"
    cat > "$tmp" <<'EOF'
# desjanjador — encaminhamento de pacotes para os peers do túnel WireGuard.
# Gerado por server/provisioning/install-server.sh. Pode ser removido junto
# com o desjanjador (o script --uninstall --purge faz isso).
#
# Sem estas duas linhas os peers conectam no túnel mas não alcançam a
# internet: o kernel recebe o pacote e não encaminha.

# IPv4: encaminhamento dos peers para a WAN (obrigatório).
net.ipv4.ip_forward = 1

# IPv6: só é necessário se você configurar IPv6 dentro do túnel.
net.ipv6.conf.all.forwarding = 1

# Descomente se você usa NAT e vê pacotes chegando fora de ordem em jogos:
# net.netfilter.nf_conntrack_udp_timeout = 30
# net.netfilter.nf_conntrack_udp_timeout_stream = 120
EOF
    install -m 0644 "$tmp" "$SYSCTL_FILE"
    rm -f "$tmp"
    sysctl --system >/dev/null
    local forward
    forward="$(sysctl -n net.ipv4.ip_forward)"
    [[ "$forward" = "1" ]] || die "net.ipv4.ip_forward não ficou em 1 (leia $SYSCTL_FILE)"
    ok "sysctl configurado ($SYSCTL_FILE): net.ipv4.ip_forward = 1"
}

# ---------------------------------------------------------------------------
# Configuração do desjanjador (/etc/fio)
# ---------------------------------------------------------------------------
ensure_config() {
    install -d -m 0700 "$FIO_DIR"

    if [[ -f "$FIO_DIR/server.toml" && $FORCE -eq 0 ]]; then
        ok "configuração existente preservada em $FIO_DIR/server.toml"
    else
        local args=(init --dir "$FIO_DIR" --network "$NETWORK" --interface "$IFACE"
                    --port "$WG_PORT" --ssh-port "$SSH_PORT" --wan "$WAN")
        if [[ -n "$ENDPOINT" ]]; then
            args+=(--endpoint "$ENDPOINT")
        fi
        if [[ -f "$FIO_DIR/server.toml" && $FORCE -eq 1 ]]; then
            args+=(--force)
            warn "--force: a configuração e a chave do servidor serão REGERADAS"
            warn "todos os perfis já entregues vão parar de funcionar"
        fi
        "$BIN_PATH" "${args[@]}"
        ok "configuração criada em $FIO_DIR"
    fi

    # Validação: abortamos antes de tocar no firewall/wireguard.
    if ! "$BIN_PATH" check --dir "$FIO_DIR"; then
        die "validação falhou; corrija os problemas acima e rode de novo"
    fi
}

# ---------------------------------------------------------------------------
# Renderização dos artefatos e instalação do wg0.conf
# ---------------------------------------------------------------------------
render_artifacts() {
    "$BIN_PATH" render --dir "$FIO_DIR" >/dev/null
    ok "artefatos renderizados em $FIO_DIR"

    if ! "$BIN_PATH" check --dir "$FIO_DIR" >/dev/null; then
        warn "check reportou problemas (rode: $BIN_PATH check --dir $FIO_DIR)"
    fi

    local generated
    generated="$FIO_DIR/${IFACE}.conf"
    [[ -f "$generated" ]] || die "render não gerou $generated"

    install -d -m 0700 "$WG_DIR"
    # `install -m 600` mantém a chave privada fora de olhares alheios.
    install -m 0600 "$generated" "$WG_DIR/${IFACE}.conf"
    ok "configuração do wg-quick instalada em $WG_DIR/${IFACE}.conf (0600)"
}

# ---------------------------------------------------------------------------
# Firewall
# ---------------------------------------------------------------------------
apply_firewall() {
    [[ -f "$FIO_DIR/nftables.conf" ]] || die "nftables.conf não foi renderizado"
    # Aviso honesto: o ruleset tem `policy drop` no input.
    warn "aplicando o firewall do desjanjador: a chain INPUT entra com policy drop."
    warn "As portas liberadas são apenas SSH ($SSH_PORT), WireGuard/udp ($WG_PORT) e ICMP."
    warn "Se você expõe outros serviços (HTTP, rsync...), abra as portas em"
    warn "$FIO_DIR/nftables.conf ANTES de reiniciar a máquina."

    # `nft -f` é idempotente (o ruleset recria a tabela inet fio).
    nft -f "$FIO_DIR/nftables.conf"
    ok "firewall aplicado (table inet fio)"
}

# ---------------------------------------------------------------------------
# systemd
# ---------------------------------------------------------------------------
install_unit() {
    local source="$1" target="$2" iface_subst="${3:-}"
    [[ -f "$source" ]] || die "unit não encontrada no repositório: $source"
    # As units no repositório usam os caminhos padrão (/etc/fio, wg0 e
    # /usr/local/bin/desjanjador-server); aqui ajustamos para o que foi configurado.
    sed -e "s#/etc/fio#${FIO_DIR}#g" \
        -e "s#/usr/local/bin/desjanjador-server#${BIN_PATH}#g" \
        "$source" > "$target"
    if [[ -n "$iface_subst" ]]; then
        # A unit é escrita para wg0; ajustamos para a interface configurada.
        sed -i "s/\bwg0\b/${iface_subst}/g" "$target"
    fi
    chmod 0644 "$target"
}

install_units() {
    [[ -d "$UNIT_SRC" ]] || die "diretório de units não encontrado: $UNIT_SRC"

    install_unit "$UNIT_SRC/fio-firewall.service" "$UNIT_DIR/fio-firewall.service"
    install_unit "$UNIT_SRC/fio-wg.service"       "$UNIT_DIR/fio-wg.service" "$IFACE"

    if [[ $INSTALL_HEALTH -eq 1 ]]; then
        install_unit "$UNIT_SRC/fio-health.service" "$UNIT_DIR/fio-health.service"
        install_unit "$UNIT_SRC/fio-health.timer"   "$UNIT_DIR/fio-health.timer"
    fi
    if [[ $INSTALL_MONITOR -eq 1 ]]; then
        install -d -m 0755 "$(dirname "$MONITOR_PATH")"
        install -m 0755 "${SCRIPT_DIR}/fio-monitor.sh" "$MONITOR_PATH"
        install -d -m 0750 "$STATE_DIR"
        install_unit "$UNIT_SRC/fio-monitor.service" "$UNIT_DIR/fio-monitor.service"
        install_unit "$UNIT_SRC/fio-monitor.timer"   "$UNIT_DIR/fio-monitor.timer"
    fi

    systemctl daemon-reload
    ok "units instaladas em $UNIT_DIR"
}

start_units() {
    systemctl enable --now fio-firewall.service
    systemctl enable --now fio-wg.service
    if [[ $INSTALL_HEALTH -eq 1 ]]; then
        systemctl enable --now fio-health.timer
    fi
    if [[ $INSTALL_MONITOR -eq 1 ]]; then
        systemctl enable --now fio-monitor.timer
    fi
    ok "serviços habilitados e iniciados"

    sleep 1
    if systemctl is-active --quiet fio-wg.service; then
        ok "fio-wg.service está ativo"
    else
        warn "fio-wg.service NÃO está ativo. Diagnóstico:"
        systemctl status fio-wg.service --no-pager --lines=15 || true
        warn "veja também: journalctl -u fio-wg.service -n 50 --no-pager"
    fi
}

# ---------------------------------------------------------------------------
# Próximos passos
# ---------------------------------------------------------------------------
print_next_steps() {
    cat <<EOF

${C_BOLD}Instalação concluída.${C_RESET}

O túnel está de pé com a interface ${C_BOLD}${IFACE}${C_RESET} na rede ${C_BOLD}${NETWORK}${C_RESET}.

Próximos passos — crie o primeiro amigo e entregue o perfil:

  ${C_BOLD}1.${C_RESET} criar o peer e salvar o perfil num arquivo:
       sudo desjanjador-server peer add --dir ${FIO_DIR} --name "Fulano-PC" \\
            --note "notebook do Fulano" --out /tmp/Fulano-PC.conf

  ${C_BOLD}2.${C_RESET} renderizar e recarregar o servidor com o novo peer:
       sudo desjanjador-server render --dir ${FIO_DIR}
       sudo systemctl restart fio-firewall.service
       sudo wg syncconf ${IFACE} <(wg-quick strip ${IFACE})   # sem derrubar o túnel

  ${C_BOLD}3.${C_RESET} validar depois de qualquer mudança:
       sudo desjanjador-server check --dir ${FIO_DIR}
       sudo desjanjador-server health --dir ${FIO_DIR}

  ${C_BOLD}4.${C_RESET} entregar /tmp/Fulano-PC.conf ao amigo (canal privado) e
     importar no app desjanjador. Apague o arquivo depois do import.

Diagnóstico rápido:
  systemctl status fio-wg fio-firewall --no-pager
  journalctl -u fio-wg.service -n 50 --no-pager
  journalctl -u fio-health.service -n 30 --no-pager
  nft list table inet fio

Lembrete: o RTT é o da ROTA FÍSICA entre o seu amigo e este servidor
(normalmente 200–300 ms de outro país). Nenhum software reduz a distância.
EOF
}

# ---------------------------------------------------------------------------
# Desinstalação
# ---------------------------------------------------------------------------
uninstall() {
    log "removendo o desjanjador deste host"

    local units=(fio-monitor.timer fio-monitor.service fio-health.timer fio-health.service
                 fio-wg.service fio-firewall.service)
    local unit
    for unit in "${units[@]}"; do
        if systemctl list-unit-files "$unit" >/dev/null 2>&1; then
            systemctl disable --now "$unit" 2>/dev/null || true
        fi
    done

    # Derruba a interface antes de apagar o arquivo de configuração.
    if command -v wg-quick >/dev/null 2>&1 && [[ -f "${WG_DIR}/${IFACE}.conf" ]]; then
        wg-quick down "$IFACE" 2>/dev/null || true
    fi
    if command -v nft >/dev/null 2>&1; then
        nft delete table inet fio 2>/dev/null || true
    fi

    for unit in "${units[@]}"; do
        rm -f "${UNIT_DIR}/${unit}"
    done
    rm -f "${WG_DIR}/${IFACE}.conf"
    rm -f "$MONITOR_PATH"
    rmdir "$(dirname "$MONITOR_PATH")" 2>/dev/null || true
    rm -f "$BIN_PATH"
    systemctl daemon-reload
    ok "units, binário, firewall e arquivo do wg-quick removidos"

    if [[ $PURGE -eq 1 ]]; then
        warn "--purge: apagando $FIO_DIR (chaves privadas!) e $STATE_DIR"
        rm -rf "$FIO_DIR" "$STATE_DIR"
        if [[ -f "$SYSCTL_FILE" ]]; then
            rm -f "$SYSCTL_FILE"
            sysctl --system >/dev/null 2>&1 || true
            ok "sysctl do desjanjador removido ($SYSCTL_FILE)"
        fi
        ok "configuração e métricas apagadas"
    else
        warn "as chaves e a configuração continuam em $FIO_DIR"
        warn "para apagar tudo: sudo $0 --uninstall --purge"
    fi

    ok "desinstalação concluída"
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    require_root
    validate_inputs

    if [[ $UNINSTALL -eq 1 ]]; then
        require_systemd
        uninstall
        exit 0
    fi

    check_distro
    require_systemd

    log "desjanjador — provisionamento do servidor"
    log "  diretório   : $FIO_DIR"
    log "  interface   : $IFACE"
    log "  rede        : $NETWORK"
    log "  porta WG    : $WG_PORT/udp"
    log "  SSH         : $SSH_PORT/tcp"
    log "  WAN         : $WAN"
    log "  endpoint    : ${ENDPOINT:-<placeholder — definir no server.toml>}"

    install_packages
    install_binary
    ensure_config
    render_artifacts
    apply_firewall
    install_units
    start_units
    print_next_steps
}

main "$@"
