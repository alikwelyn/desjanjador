#!/usr/bin/env bash
# =============================================================================
# desjanjador — coletor de métricas local (leve, sem agente externo)
# =============================================================================
# Instalado em /usr/local/lib/fio/fio-monitor.sh por install-server.sh e
# executado pelo systemd (fio-monitor.timer) a cada minuto.
#
# O que faz:
#   - roda `desjanjador-server health --json` (diagnóstico completo, já tolerante a
#     falha) e acrescenta uptime, load average, memória e contadores do nft;
#   - grava o resultado em /var/lib/fio/metrics.json de forma atômica;
#   - mantém uma geração anterior em /var/lib/fio/metrics.1.json.
#
# O que NÃO faz:
#   - não abre porta, não expõe HTTP, não envia nada para fora;
#   - não fala com Prometheus/node_exporter (proposital: sem dependência);
#   - não loga segredo nenhum (o health já nunca imprime chave privada).
#
# Ler:
#   cat /var/lib/fio/metrics.json | jq .
#   jq -r '.wg.peers[].latest_handshake_at' /var/lib/fio/metrics.json
# =============================================================================

set -euo pipefail

STATE_DIR="${FIO_STATE_DIR:-/var/lib/fio}"
METRICS_FILE="${STATE_DIR}/metrics.json"
PREV_FILE="${STATE_DIR}/metrics.1.json"
FIO_SERVER="${FIO_SERVER_BIN:-/usr/local/bin/desjanjador-server}"
FIO_DIR="${FIO_CONFIG_DIR:-/etc/fio}"

log()  { printf '[fio-monitor] %s\n' "$*" >&2; }
die()  { log "erro: $*"; exit 1; }

command -v jq >/dev/null 2>&1 || die "jq é obrigatório (instale com: apt-get install -y jq)"

mkdir -p "$STATE_DIR"
chmod 0750 "$STATE_DIR" 2>/dev/null || true

tmp_file="$(mktemp "${STATE_DIR}/.metrics.XXXXXX")"
trap 'rm -f "$tmp_file"' EXIT

# --- 1) diagnóstico do desjanjador ----------------------------------------------------
health_json="{}"
if [[ -x "$FIO_SERVER" ]]; then
    # `|| true`: o health devolve 1 quando algo crítico falhou, mas o JSON é
    # justamente o que queremos registrar nesse caso.
    health_json="$("$FIO_SERVER" health --dir "$FIO_DIR" --json 2>/dev/null || true)"
    [[ -n "$health_json" ]] || health_json="{}"
    # Garante que é JSON válido antes de continuar.
    if ! printf '%s' "$health_json" | jq -e . >/dev/null 2>&1; then
        health_json="{}"
        log "aviso: saída do desjanjador-server health não é JSON válido"
    fi
else
    log "aviso: $FIO_SERVER não encontrado; gravando só métricas do sistema"
fi

# --- 2) métricas do sistema ---------------------------------------------------
uptime_s="$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0)"
load1="$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo 0)"
mem_total="$(awk '/^MemTotal:/ {print $2 * 1024}' /proc/meminfo 2>/dev/null || echo 0)"
mem_avail="$(awk '/^MemAvailable:/ {print $2 * 1024}' /proc/meminfo 2>/dev/null || echo 0)"

# Contadores por peer no nftables (tráfego real encaminhado).
nft_counters="{}"
if command -v nft >/dev/null 2>&1; then
    # `-j` = JSON; se a tabela não existe, usamos objeto vazio.
    nft_counters="$(nft -j list counters table inet fio 2>/dev/null || echo '{}')"
    printf '%s' "$nft_counters" | jq -e . >/dev/null 2>&1 || nft_counters="{}"
fi

# Transferência por peer segundo o WireGuard (bytes enviados/recebidos).
wg_transfer="[]"
if command -v wg >/dev/null 2>&1; then
    iface="$(printf '%s' "$health_json" | jq -r '.config.interface // empty' 2>/dev/null || true)"
    [[ -n "$iface" ]] || iface="wg0"
    if raw_transfer="$(wg show "$iface" transfer 2>/dev/null)"; then
        wg_transfer="$(printf '%s\n' "$raw_transfer" | awk 'NF==3 {printf "{\"public_key\":\"%s\",\"rx_bytes\":%s,\"tx_bytes\":%s}\n", $1, $2, $3}' | jq -s '.')"
    fi
fi

# --- 3) monta o JSON final ----------------------------------------------------
jq -n \
    --argjson health "$health_json" \
    --argjson nft "$nft_counters" \
    --argjson transfer "$wg_transfer" \
    --argjson uptime_s "${uptime_s:-0}" \
    --argjson load1 "${load1:-0}" \
    --argjson mem_total "${mem_total:-0}" \
    --argjson mem_avail "${mem_avail:-0}" \
    --arg generated_at "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
    '{
        schema: 1,
        generated_at: $generated_at,
        generated_unix: (now | floor),
        system: {
            uptime_seconds: $uptime_s,
            load1: $load1,
            mem_total_bytes: $mem_total,
            mem_available_bytes: $mem_avail
        },
        wg: {
            peers: ($transfer | map({public_key, rx_bytes, tx_bytes}))
        },
        nft: $nft,
        health: $health
    }' > "$tmp_file"

# Rotação caseira: a geração anterior fica em metrics.1.json.
if [[ -f "$METRICS_FILE" ]]; then
    mv -f "$METRICS_FILE" "$PREV_FILE"
fi
chmod 0640 "$tmp_file" 2>/dev/null || true
mv -f "$tmp_file" "$METRICS_FILE"
trap - EXIT

log "métricas gravadas em $METRICS_FILE"
