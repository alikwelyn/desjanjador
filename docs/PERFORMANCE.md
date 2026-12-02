# Performance — Fio v0.1.0

Metas são metas. Números abaixo são **medidos** com `scripts/bench.ps1` na máquina de
desenvolvimento (Windows 11 x64) e reproduzidos no CI quando aplicável. Onde não há medição,
está escrito "não medido" — em vez de número inventado.

## 1. Metas de engenharia

| Métrica | Meta | Observação |
| --- | --- | --- |
| RAM da interface (`Fio.exe`) | ≤ 10 MB de working set em repouso | sem WebView/runtime |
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
$env:FIO_DATA_DIR="$PWD\.bench-data"          # isola config/estado/logs
./scripts/bench.ps1 -Runs 5 -Out reports/bench.json -RelayHost 203.0.113.10
```

O script mede, sem inventar:

1. tamanho dos três binários release;
2. `--selftest` (ciclo completo `Hello → Status → Connect → Connected → Diagnostics →
   Disconnect → Shutdown` pelo named pipe real, motor mock) — p95 de tempo e pico de
   working set do processo do serviço;
3. RTT e perda por ICMP até um host de referência (e opcionalmente até o relay);
4. grava tudo em JSON com a identificação da máquina.

Para a UI: `Fio.exe --bench-startup` mede criação de janela + primeiro paint.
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

> Preenchido por `scripts/bench.ps1` durante a integração. Valores de referência da máquina
> de desenvolvimento; o seu hardware e a sua rota vão diferir.

| Métrica | Valor medido | Meta | Status |
| --- | --- | --- | --- |
| Tamanho `Fio.exe` | a preencher | ≤ 5 MB | — |
| Tamanho `FioService.exe` | a preencher | — | — |
| Tamanho `fio-server.exe` | a preencher | — | — |
| `--selftest` p95 (mock) | a preencher | ≤ 3 s | — |
| Pico de working set do serviço | a preencher | ≤ 25 MB | — |
| Startup da UI (`--bench-startup`) | a preencher | — | — |
| RTT ICMP internet (referência) | a preencher | — | — |

## 5. Latência do relay: o limite físico

Nenhuma otimização de software encurta distância. O Fio reduz overhead local e evita
reprocessamento (sem proxy em userland, sem TUN duplo), mas o RTT final é:

```
RTT_total ≈ RTT(cliente → relay) + RTT(relay → destino)
```

Se o bare metal está a 200–300 ms e o caminho direto até o destino é menor, **o relay piora**
a latência. O Fio é útil quando a rota direta está bloqueada, degradada ou não existe — não
quando ela é boa. Isso está declarado no README e na interface ("RTT" é sempre até o
**servidor**, nunca até o Discord).

Para medir o impacto na experiência de voz/vídeo, o teste correto é com `iperf3 -u` e
`PresentMon` durante uma chamada, comparando: direto, relay e relay com jitter. `mtr` mostra
onde está a perda.

## 6. Regressões

O workflow `benchmark.yml` roda mensalmente (e sob demanda), guarda `reports/bench-windows.json`
como artefato e resume na página do workflow. Compare sempre com a mesma máquina e a mesma
hora do dia: RTT de internet varia mais que o código.
