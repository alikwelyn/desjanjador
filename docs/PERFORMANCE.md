# Performance — desjanjador v0.1.0

Metas são metas. Números abaixo são **medidos** com `scripts/bench.ps1` na máquina de
desenvolvimento (Windows 11 x64) e reproduzidos no CI quando aplicável. Onde não há medição,
está escrito "não medido" — em vez de número inventado.

## 1. Metas de engenharia

| Métrica | Meta | Observação |
| --- | --- | --- |
| RAM da interface (`desjanjador.exe`) | ≤ 10 MB de working set em repouso | sem WebView/runtime |
| RAM dos processos (UI + serviço) | ≤ 25 MB agregado | motor simulado; com WireGuardNT soma-se o driver |
| CPU em repouso | ≤ 0,1 % | amostragem de status a cada 1,5 s, sem animação |
| Overhead local de rede | ≤ 2 ms p95 | exclui a rota externa |
| Executável da interface | ≤ 5 MB | sem contar DLL/driver |
| Downloads manuais | 0 | instalador autocontido |
| Tempo de conexão percebido | ≤ 3 s no mock / ≤ 8 s no WireGuard | inclui snapshot de rotas |

Metas de memória citam **working set do processo**; memória de kernel e do driver
(WireGuardNT) é contada separadamente e não entra nesses números.

## 2. Como medir (reproduzível)

```powershell
cargo build --release --workspace
$env:DESJANJADOR_DATA_DIR="$PWD\.bench-data"          # isola config/estado/logs
./scripts/bench.ps1 -Runs 5 -Out reports/bench.json -RelayHost 203.0.113.10
```

O script mede, sem inventar:

1. tamanho dos três binários release;
2. `--selftest` (ciclo completo `Hello → Status → Connect → Connected → Diagnostics →
   Disconnect → Shutdown` pelo named pipe real, motor mock) — p95 de tempo e pico de
   working set do processo do serviço;
3. RTT e perda por ICMP até um host de referência (e opcionalmente até o relay);
4. grava tudo em JSON com a identificação da máquina.

Para a UI: `desjanjador.exe --bench-startup` mede criação de janela + primeiro paint.
Para o motor real: com `wireguard.dll` presente e perfil válido, compare `iperf3 -u -b 50M`
direto versus pelo túnel; o diferencial é o handshake, não o throughput agregado.

## 3. O que consome recursos (e por quê)

| Componente | Custo | Comentário |
| --- | --- | --- |
| Janela GDI | ~2–6 MB RSS | um bitmap de backbuffer do tamanho da janela |
| Serviço | ~5–12 MB RSS | estado, IPC, uma thread por conexão ativa |
| Polling de status | ~0,01 % CPU | timer de 1,5 s, cancelado quando a janela está oculta |
| Snapshot de rotas | pico de poucos KB | lido uma vez por conexão e no revert |
| WireGuardNT | driver no kernel | contabilizado à parte, fora das metas acima |

Decisões que compram performance: GDI em vez de WebView, `windows-sys` em vez de `windows`
(compilação e tamanho), LTO thin + `codegen-units = 1` + `strip` no release, `panic = "abort"`,
features mínimas de dependências, log rotativo com teto de 1 MB × 5 arquivos.

## 4. Resultados da PoC (medidos)

Máquina de desenvolvimento: Windows 11 (build 26200), x86_64, AMD/Intel desktop; build `release`
(opt-level 3, LTO thin, codegen-units 1, strip). Valores de `reports/bench.json` desta execução.

| Métrica | Valor medido | Meta | Status |
| --- | --- | --- | --- |
| Tamanho `desjanjador.exe` | **2,30 MB** | ≤ 5 MB | ✅ |
| Tamanho `desjanjador-service.exe` | **2,89 MB** | — | ✅ |
| Tamanho `desjanjador-server.exe` | **2,16 MB** | — | ✅ |
| `--selftest` p95 (release, mock, inclui spawn do processo) | **103 ms** | ≤ 3 s | ✅ |
| Working set do serviço (pico, mock) | **11,1 MB** | ≤ 25 MB agregado | ✅ (sozinho) |
| Working set `desjanjador.exe` em repouso | **19,5 MB** | ≤ 10 MB | ❌ **meta não atingida** |
| Memória **privada** `desjanjador.exe` | **3,6 MB** | — | ✅ (o resto é working set compartilhado) |
| Memória **privada** `desjanjador-service.exe` | **1,1 MB** | — | ✅ |
| Startup da UI (`--bench-startup`, release) | **46 ms** | — | ✅ |
| RTT ICMP de referência (1.1.1.1) | 3,5 ms médio / 14 ms p95 / 0 % perda | — | referência |
| RTT até o bare metal | **não medido** | — | depende do servidor |
| Overhead local de rede | **não medido em túnel real** | ≤ 2 ms p95 | pendente (exige `wireguard.dll`) |

Leitura honesta dos números:

- **A meta de ≤ 10 MB de working set para a UI não foi atingida.** O working set inclui
  páginas compartilhadas de `user32`, `gdi32`, `comctl32` e do próprio heap de GDI; a memória
  **privada** do processo é 3,6 MB. Reduzir o working set exigiria não usar GDI — o que
  contraria a decisão de arquitetura. Se a meta importa mais que a decisão, o número deve ser
  redefinido para "memória privada ≤ 8 MB" (que é cumprido com folga).
- **Agregado UI + serviço ≈ 26,6 MB**, marginalmente acima da meta de 25 MB pelos mesmos
  motivos; privado agregado ≈ 4,7 MB.
- O selftest em release caiu de ~7 s (debug) para ~100 ms: o tempo em debug era dominado por
  timeouts de diagnóstico (RTT/DNS para um endpoint fictício), não pelo ciclo de vida.
- Tamanho: 2,3 MB para a UI mostra que a decisão "sem WebView/runtime" se paga — um cliente
  Electron equivalente ocupa 100–200 MB de instalação.

## 4.1 O que ainda falta medir (e como medir)

1. **Túnel real**: com `wireguard.dll` + driver WireGuardNT instalados e o perfil do servidor,
   compare `iperf3 -u -b 50M` direto vs. pelo túnel e meça o overhead local (deve ficar em
   poucos ms; o que pesa é a rota até o bare metal).
2. **Memória de kernel/driver**: `Windows Performance Recorder` com o provider do WireGuardNT;
   o working set dos processos não conta buffer de driver.
3. **Impacto em FPS**: `PresentMon` durante uma chamada, com relay ligado e desligado.
4. **RTT até o Discord**: `mtr`/`ping` para os endpoints de voz que o cliente usa; sem isso
   qualquer número de "latência do relay" seria invenção.


## 5. Latência do relay: o limite físico

Nenhuma otimização de software encurta distância. O desjanjador reduz overhead local e evita
reprocessamento (sem proxy em userland, sem TUN duplo), mas o RTT final é:

```
RTT_total ≈ RTT(cliente → relay) + RTT(relay → destino)
```

Se o bare metal está a 200–300 ms e o caminho direto até o destino é menor, **o relay piora**
a latência. O desjanjador é útil quando a rota direta está bloqueada, degradada ou não existe — não
quando ela é boa. Isso está declarado no README e na interface ("RTT" é sempre até o
**servidor**, nunca até o Discord).

Para medir o impacto na experiência de voz/vídeo, o teste correto é com `iperf3 -u` e
`PresentMon` durante uma chamada, comparando: direto, relay e relay com jitter. `mtr` mostra
onde está a perda.

## 6. Regressões

O workflow `benchmark.yml` roda mensalmente (e sob demanda), guarda `reports/bench-windows.json`
como artefato e resume na página do workflow. Compare sempre com a mesma máquina e a mesma
hora do dia: RTT de internet varia mais que o código.
