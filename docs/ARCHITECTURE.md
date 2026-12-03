# Arquitetura — desjanjador v0.1.0

Este documento registra **decisões**, não intenções. Onde algo é pesquisa, está marcado.

## 1. Princípios

1. **Transporte ≠ política.** WireGuard resolve cifra e túnel; seleção por aplicativo é
   outro problema (WFP/driver) e vive em `fio-network::policy`.
2. **O estado aplicado na rede é persistido antes de ser aplicado.** Se o processo morrer
   no meio, a inicialização reconcilia (`Recovering` → rollback → `Disconnected`).
3. **Falha explícita.** Nada de `unwrap()` em produção, nada de "conectado" sem handshake.
   Se uma métrica não pode ser lida, ela é `None` e o diagnóstico diz por quê.
4. **Interface não processa pacotes.** `desjanjador.exe` só fala JSON com o serviço.
5. **Sem criptografia própria.** Nunca.
6. **Sem dependências de runtime.** Nenhum Node, Electron, WebView, .NET gerenciado.

## 2. Crates

| Crate | Tipo | Responsabilidade | Depende de |
| --- | --- | --- | --- |
| `fio-core` | lib | modelos, `Config`, `StateMachine`, perfis WG, IPC, auditoria, sanitização | — |
| `fio-http` | lib | HTTP mínimo sobre WinHTTP/Schannel (GET/POST, `file://` para testes) | core |
| `fio-security` | lib | DPAPI, cofre de segredos, ACL de pipe, SID do dono, SHA-256 | core |
| `fio-network` | lib | `TunnelEngine` (WireGuard real + mock), `PolicyEngine`, rollback, diagnóstico | core, security |
| `fio-update` | lib | manifesto, decisão de atualização, download verificado, cache | core, http |
| `fio-telemetry` | lib | relatório sanitizado, payload de webhook, fila offline | core, http |
| `fio-service` | bin `desjanjador-service.exe` | SCM, IPC, lifecycle, health, recovery, update gate | todas as libs |
| `fio-app` | bin `desjanjador.exe` | Win32 (GDI), tray, tela única, gate de atualização | core, update, telemetry |
| `fio-server-cli` | bin `desjanjador-server` | provisionamento de peers, render de config, health do bare metal | core |

## 3. Máquina de estados

```
                 ┌────────────────┐
     connect ───►│   Preparing    │
                 └───────┬────────┘
                         ▼
                 ┌────────────────┐   handshake ok   ┌────────────┐
                 │   Connecting   │─────────────────►│ Connected  │◄─┐
                 └───────┬────────┘                  └─────┬──────┘  │
             falha/      │                           perda │         │ recupera
             timeout     ▼                                 ▼         │
                 ┌────────────────┐                 ┌────────────┐   │
                 │   Recovering   │◄────────────────│  Degraded  │───┘
                 └───────┬────────┘   watchdog      └────────────┘
                         ▼
                 ┌────────────────┐        ┌────────────┐
                 │  Disconnected  │        │ UpdateReq. │◄── manifesto exige versão
                 └────────────────┘        └────────────┘
```

Propriedades garantidas por `fio_core::state`:

- transições validadas (`is_valid_transition`) — `Disconnected → Connected` é impossível;
- `StateMachine::force` existe **apenas** para recuperação (e é auditado);
- `generation` monotônica identifica cada aplicação de política;
- `StateSnapshot` em `%ProgramData%\desjanjador\state.toml` guarda `network_applied`,
  `policy_applied`, `adapter_created` e `partial`; `needs_reconciliation()` decide se o
  start precisa desfazer antes de aceitar comandos.

## 4. IPC (Named Pipe)

- Nome: `\\.\pipe\desjanjador-service-v1`; `PIPE_NAME_LOCAL = desjanjador-service-v1`.
- Formato: **JSON por linha**, `{"id":N,"req":{...}}` → `{"id":N,"res":{...}}`.
- ACL: DACL explícita (SYSTEM + Administradores + usuário interativo). Não há SID de rede
  no DACL, então o pipe **não** é acessível remotamente, mesmo com `\\pipe\\` mapeado.
- Handshake: `Hello { build, pid }` obrigatório; o serviço resolve o SID do cliente
  (`GetNamedPipeClientProcessId` → `OpenProcess` → `OpenProcessToken` → `TokenUser`) e
  compara com o dono gravado no install.
- Limite: `MAX_LINE_BYTES = 64 KiB`; linha inválida derruba a conexão, não o serviço.
- Auditoria: requisições aceitas/recusadas viram `EventKind::IpcAccepted/IpcRejected`.

Requisições (`fio_core::ipc::Request`): `Hello`, `Ping`, `Status`, `Connect`, `Disconnect`,
`Recover`, `Diagnostics`, `UpdateCheck`, `UpdateApply`, `GetConfig`, `SetConfig`,
`ImportProfile`, `ExportProfile`, `SendReport`, `Shutdown`.

## 5. Ciclo de conexão (ordem que importa)

```
connect:
  1. update gate            (manifesto → se obrigatório, recusa com update_required)
  2. valida config/perfil   (chave, endpoint, CIDR, MTU)
  3. StateSnapshot          (persistir ANTES: network_applied=false, partial=true)
  4. policy.plan/apply      (rotas/DNS; só o necessário)
  5. engine.start           (adapter WireGuard UP + config + estado UP)
  6. handshake                (timeout configurável → recover)
  7. state.Connected + snapshot final (network_applied=true)

disconnect:
  6'. state.Disconnecting
  5'. engine.stop
  4'. policy.revert
  3'. route restore (idempotente) + verificação
  2'. snapshot limpo (network_applied=false, partial=false)
  1'. state.Disconnected
```

Qualquer falha entre 3 e 7 dispara `Recovering`, que executa a mesma sequência de baixo
para cima e só então decide entre `Error` (com motivo) e nova tentativa (backoff).

## 6. Network Engine

### 6.1 Transporte

- `WireGuardEngine`: carrega `wireguard.dll` por caminho absoluto
  (`LoadLibraryExW` com `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`),
  verifica SHA-256 quando configurado, e usa a ABI oficial do *embeddable-dll-service*
  (`WireGuardCreateAdapter`, `WireGuardSetConfiguration`, `WireGuardSetAdapterState`,
  `WireGuardGetConfiguration`, `WireGuardCloseAdapter`, `WireGuardFreeMemory`).
- `MockEngine`: determinístico, sem tocar no SO. É o que roda em CI, testes e `--dry-run`.
  Ele simula latência de handshake, contadores de bytes e falhas injetáveis.
- `EngineKind::Auto` escolhe WireGuard se a DLL existir e estiver íntegra; caso contrário
  **falha com mensagem clara** (não inventa túnel). O modo simulado precisa ser explícito.

### 6.2 Política (a parte difícil, marcada como pesquisa)

| Implementação | O que faz | Status |
| --- | --- | --- |
| `DestinationRoutes` | rotas por destino (CIDR) via IP Helper + DNS por interface, com snapshot/revert | implementado |
| `WfpPolicy` | filtragem/redirecionamento por aplicativo (WFP callout) | **PESQUISA** — `NotSupported` explícito, com diagnóstico de disponibilidade |
| `NoopPolicy` | não altera nada (modo direto/simulado) | implementado |

Modos de `routing.mode` e o que realmente acontece:

| Modo | Plano gerado | Resultado |
| --- | --- | --- |
| `full-tunnel` (**padrão**) | uma rota `0.0.0.0/0` pelo adaptador do túnel | todo o tráfego IPv4 pelo relay |
| `selective` | uma rota por `cidr` configurado | split tunneling por destino (CIDR) |
| `direct` | nenhuma rota | túnel de pé, nada roteado (medição/saúde) |

Regra com `executable` (ex.: `Discord.exe`) **não** é cumprível só com tabela de rotas: o
`plan()` devolve `NotSupported` com a explicação, e o item continua "pendente de validação"
no veredito. `Block`/`kill_switch` idem (rota não descarta pacotes).

Por que o padrão é túnel integral: o Windows roteia por destino, então é a única forma de
o túnel ser realmente usado sem driver. A UI mostra cada linha como `Via relay`, e a
seleção fina por aplicativo fica para quando a camada WFP estiver validada com números.


O `PolicyEngine` é um trait com `plan/apply/revert/verify`; o serviço nunca chama o SO
direto. Toda escrita na tabela de rotas passa por `RouteOs`, que tem implementação real
(IP Helper: `GetIpForwardTable2`/`CreateIpForwardEntry2`/`DeleteIpForwardEntry2`) e uma
implementação falsa em memória usada nos testes — os testes **não** alteram a máquina.

Limitação declarada: sem WFP, "só o Discord passa pelo relay" não é garantido no nível de
processo; a PoC entrega seleção por destino (CIDR) e mede o impacto. É exatamente o item
"Pendente" do veredito.

### 6.3 Rollback

`RouteSnapshot` guarda rotas, DNS por interface, MTU e métricas; `restore()` é idempotente
e devolve relatório do que não conseguiu desfazer (nunca silencia). O snapshot é persistido
em disco antes de aplicar e removido apenas depois de restaurar.

## 7. Atualização obrigatória

```
dist/manifest.json (main)  ──► fio-update::UpdateChecker::check()
                                   │
              latest > instalada  │  min_supported > instalada  │  mandatory=true
                                   ▼
                    UpdateDecision { required, reason, asset, sha256 }
                                   │
        enforcement=hard ──────────┴──────────►  app: banner + Conectar desabilitado
                                                 serviço: Connect → IpcError::update_required
                                   │
        download_installer() ──► verifica SHA-256 ──► executa /SILENT
                                   │
                        após reiniciar: check() não exige mais nada
```

- `enforcement = "soft"` existe para desenvolvimento (avisa, não bloqueia). Produção usa `hard`.
- Sem rede: usa `update-cache.json`; se a última checagem exigia atualização, continua bloqueado.
- O manifesto e o instalador vêm do GitHub Releases; o hash é conferido antes de executar.
- Assinatura Authenticode do instalador é o próximo passo (o workflow já tem o passo de
  `SignTool` documentado); hoje a integridade é garantida por SHA-256 do manifesto sobre TLS.

## 8. Persistência

| Arquivo | Local | Conteúdo | ACL |
| --- | --- | --- | --- |
| `config.toml` | `%ProgramData%\desjanjador` | configuração, perfil (sem chaves) | Admins/SYSTEM |
| `secrets.dat` | `%ProgramData%\desjanjador` | blobs DPAPI das chaves privadas | Admins/SYSTEM |
| `state.toml` | `%ProgramData%\desjanjador` | snapshot de reconciliação | Admins/SYSTEM |
| `audit.jsonl` | `%ProgramData%\desjanjador\logs` | auditoria rotativa (JSONL) | Admins/SYSTEM |
| `update-cache.json` | `%LOCALAPPDATA%\desjanjador` | última decisão de atualização | usuário |
| `telemetry-queue.jsonl` | `%LOCALAPPDATA%\desjanjador` | relatórios pendentes | usuário |

`DESJANJADOR_DATA_DIR` move tudo para uma raiz isolada (usado por testes, CI e `--selftest`).

## 9. Decisões e trade-offs

| Decisão | Alternativa descartada | Motivo |
| --- | --- | --- |
| Win32 + GDI puro | WPF, Tauri, Electron | runtime desnecessário; meta ≤ 10 MB de RSS na UI |
| WinHTTP/Schannel | reqwest+rustls | binário menor; TLS mantido pelo SO; sem OpenSSL |
| JSON por linha no pipe | Protobuf/gRPC | depurável à mão, zero geração de código, suficiente para 1 cliente |
| Serviço separado da UI | tudo num processo só | UI pode fechar; elevação só onde precisa |
| WireGuard oficial embeddable | WireGuardNT direto / cripto própria | menos superfície, ABI suportada |
| TOML + DPAPI | SQLite/registry | auditável, versionável, sem servidor |
| Rollback por snapshot | "desconectar e rezar" | requisito de confiabilidade do produto |

## 10. Riscos abertos

1. **WFP**: seleção por aplicativo sem driver próprio ainda não tem prova de conceito com
   números. É o maior risco técnico do produto.
2. **Latência**: o relay só melhora a rota se a rota até o bare metal for melhor que a
   direta. Um servidor a 250 ms não vira 25 ms; nenhuma otimização de software muda isso.
3. **wireguard.dll**: precisa ser obtida e licenciada pelo administrador; sem ela, só o
   motor simulado funciona.
4. **Assinatura de código**: um instalador não assinado gera aviso do SmartScreen. O
   pipeline já prevê `SignTool`, mas o certificado é custo externo.
5. **Drivers e políticas da Microsoft**: qualquer driver de terceiro precisa ser assinado
   e compatível; o desjanjador não exige desativar Defender/Secure Boot em nenhum cenário.
