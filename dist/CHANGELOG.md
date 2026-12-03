# Changelog — desjanjador

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/); versão segue SemVer.

## [1.1.4] — 2026-12-03 · **beta**

### Corrigido (segurança de dependência)

- **RUSTSEC-2026-0620**: o `ed25519-dalek` 2.x arrastava `curve25519-dalek` 4.1.3 (bug
  aritmético no backend AVX-512). Trocado por `ed25519-dalek` 3.0.0 → `curve25519-dalek`
  5.1.0. O Security (cargo-deny/cargo-audit) volta a passar.
- 1.1.3 fica superseded: publiquei antes desse ajuste; use a 1.1.4.
## [1.1.3] — 2026-12-03 · **beta**

Resposta à revisão da tag 1.1.2: autenticidade real dos componentes, FlowRegistry O(1),
script de validação sem falsos positivos e manifesto assinado com Ed25519.

### Segurança dos componentes (P0)

- `app_routing::probe` **não classifica mais por existência/tamanho**: exige assinatura
  Authenticode válida (**cadeia completa**, `WinVerifyTrust`) da DLL **e** do driver; pin de
  SHA-256 quando existir (`PINNED_SHA256`). Sem evidência, o estado é `Untrusted` com motivo.
- Teste positivo com binário assinado do sistema (`kernel32.dll` → `Trusted`) e negativo com
  arquivos falsos de tamanho plausível → `Untrusted`. A API de assinatura foi exercitada de verdade.

### FlowRegistry (P0 de engenharia)

- Consulta **O(1)** (chave do `HashMap` é protocolo+5-tuple → PID), sem varredura linear.
- **Expiração checada na consulta** (não depende de `prune`), reutilização de PID tratada,
  teto de memória com despejo do mais antigo e `Mutex` interno para uso multi-thread.
- Testes: expiração sem prune, PID reciclado, teto, IPv6 e **concorrência com 8 threads**.

### `verify-production.ps1` (P0 de QA)

- `try/finally` garantindo **desconexão e restauração** mesmo com exceção.
- Leitura do Named Pipe com **timeout efetivo** (`ReadLineAsync` + `Wait`).
- Comparação do **conjunto** de rotas (`prefixo|interface|gateway`), não da quantidade.
- Handshake **recente e posterior ao connect** (janela configurável).
- Tráfego **bidirecional** (TX>0 **e** RX>0), não a soma.
- Latência **antes/durante/depois** com Δ e meta de overhead local ≤ 2 ms.
- IPv6 com **conectividade TCP real**, não só resolução.
- Classificação `passed/failed/skipped/not_run`; **aprovação só com todas as obrigatórias
  executadas e aprovadas** (mock nunca aprova).
- Relatório local sem PII: caminho do perfil e endpoint viram **hash curto** (`-IncludeIdentity`
  é opt-in explícito).

### Atualização assinada (P1)

- Manifesto ganhou `signature` Ed25519: payload canônico (sem o campo) assinado; verificação
  com **chave pública embutida**; assinatura inválida é **sempre** rejeitada, ausente só passa
  com `require_signature = false` (padrão do beta).
- **Enforcement padrão agora é `soft`** — atualização obrigatória desligada por padrão.
- Chave privada nunca entra no repositório/binário (`%USERPROFILE%\.desjanjador` ou secret
  `DESJANJADOR_MANIFEST_KEY`); `scripts/sign-manifest.ps1` e passo opcional no workflow.
- Testes: assinatura válida, adulteração, ausente, lixo, payload canônico estável.

### Distribuição / webhook

- `docs/SECURITY.md` traz a ação obrigatória de **revogar o webhook antigo** no Discord.
## [1.1.2] — 2026-12-03 · **beta**

### Corrigido (privacidade)

- **O relatório local vazava hostname/usuário** mesmo com `include_identity = false`: o
  mascaramento só era aplicado no envio. Agora `--report` grava o arquivo
  (`reports/desjanjador-report.json`) já sem identidade por padrão, e o mesmo relatório
  preparado é o enviado. Verificado: campos saem como `[oculto]`.
- Confirmado por inspeção dos binários: o token do webhook **não está mais embutido**
  (a string `discord.com/api/webhooks` que resta é o padrão de *redação* do
  `sanitize`, não uma credencial).
## [1.1.1] — 2026-12-03 · **beta**

Resposta à revisão: webhook fora do binário, validação local completa e pesquisa de
roteamento por aplicação aberta com critérios de aceite.

### Segurança (webhook embutido — corrigido)

- **Removido o endpoint compilado** (`default_report_endpoint()` agora devolve vazio). Um
  token embutido em qualquer build distribuída era extraível e utilizável por terceiros.
- `--report` passa a **gravar sempre em arquivo local** (`reports/desjanjador-report.json`);
  envio pela rede só com `[telemetry] endpoint` configurado ou `--webhook <url>`.
- `scripts/send-report.ps1` exige `DESJANJADOR_REPORT_WEBHOOK` (não decodifica mais
  constante do código).

### Validação de produção (`verify-production.ps1` reescrito)

- Relatório **local** por padrão, sem PII (hostname/usuário/IP público/chaves) e sem webhook;
  envio opcional com `-Webhook`.
- Mede: RTT/jitter/perda de controle e do bare metal, handshake real, TX/RX, adaptador,
  memória privada e working set de UI+serviço, CPU em repouso, estado do driver, rotas e DNS
  antes/durante/depois, restauração, reinício do serviço, healthcheck, throughgput opcional
  via iperf3.
- Recusa declarar sucesso com motor simulado (`dry_run`) — mock não é validação.
- 20 verificações com prioridade P0/P1/P2; exit 0 só com todos os P0 ok.

### Pesquisa de roteamento por aplicação

- `docs/RESEARCH-APP-ROUTING.md`: fatos verificados na documentação oficial do WinDivert
  (camadas, PID indisponível em NETWORK/NETWORK_FORWARD, PID em FLOW/SOCKET, driver oficial
  pré-assinado, licença LGPLv3/GPLv2), arquitetura candidata, limitações e critérios de aceite.
- `crates/fio-network/src/app_routing.rs`: sonda de disponibilidade (DLL+driver, tamanho,
  diagnóstico honesto de indisponível) e `FlowRegistry` (PID → 5-tuple com limite/TTL),
  com testes unitários. **Nenhuma captura de pacotes**: regra por `executable` continua
  `NotSupported` até a PoC passar os critérios.
## [1.1.0] — 2026-12-03 · **beta**

Versão de correção de rumo após revisão externa: empacotamento, privacidade e política de
atualização. O roteamento por aplicativo (WFP) continua pendente — por isso o rótulo beta.

### Empacotamento (P0)

- **Instalador único como download oficial.** O ZIP portátil e a CLI do servidor saíram da
  release para usuários finais.
- O pacote Windows **não leva mais** `desjanjador-server.exe`, `docs/` de desenvolvimento
  nem `wireguard.h`: só interface, serviço, `wireguard.dll`, licenças e CHANGELOG.
- **Bug corrigido no `SHA256SUMS.json`**: os caminhos saíam como `janjador-1.0.0/…`
  (dois caracteres comidos) porque o cálculo usava o destino relativo contra caminho
  absoluto. Agora os 15 caminhos batem com o conteúdo do pacote.
- A CLI administrativa do servidor passa a ser obtida no Linux pelo próprio
  `server/provisioning/install-server.sh` (compila do fonte no bare metal).

### Privacidade (P1)

- **Telemetria desligada por padrão** (`[telemetry] enabled = false`).
- **Sem identidade por padrão**: hostname, nome de usuário e caminho/SHA do executável só
  são enviados com `include_identity = true`; sem `include_system_info` o inventário de
  hardware também é omitido. Relatório manual continua exigindo ação do usuário.
- Testes garantem que chave privada nunca entra no relatório (mantido).

### Roteamento (P0)

- **Padrão agora é `direct`** (nada passa pelo túnel) — acabou o fallback silencioso para
  `full-tunnel`. `full-tunnel` e `selective` (por `cidr`) só por escolha explícita.
- Documentação corrigida: não afirmamos mais que regra por `executable` funciona;
  `NotSupported` é o comportamento e está descrito em INSTALLATION/ARCHITECTURE/PRODUCTION.

### Atualização (P1)

- **Atualização comum é opcional** (não bloqueia o uso). Bloqueio fica restrito a
  `min_supported` (incompatibilidade) ou `mandatory = true` (correção crítica).
- Novo estágio `Available` no status para a UI distinguir opcional de obrigatório.

### Observação

- A release é marcada como **pre-release** e o manifesto vai com `channel = beta`.
  Clientes estáveis (1.0.0) não são forçados a migrar.
## [1.0.0] — 2026-12-03

Primeira versão marcada como **pronta para produção** no escopo declarado (Windows + servidor
próprio), com as pendências externas explicitamente documentadas.

### Adicionado

- **Recuperação automática no SCM**: o instalador configura `sc failure` (reinício em 5 s,
  10 s e 30 s; reset em 24 h) e **início atrasado** (~2 min após o boot) para não competir
  com a pilha de rede. Um crash do serviço não deixa mais o túnel desligado.
- **`--healthcheck [--json]`**: health check externo com códigos de saída estáveis
  (0 saudável, 1 precisa de ação, 2 inacessível), pronto para Task Scheduler/Zabbix/monitoração.
- **`docs/PRODUCTION.md`**: runbook completo — instalação silenciosa, modos de roteamento,
  monitoramento, atualização, backup/restauração de chaves, revogação, diagnóstico,
  desinstalação, checklist e limites.
- **`scripts/verify-production.ps1`**: validação end-to-end **elevada** (instala/sobe o
  serviço, importa perfil, conecta no túnel real, mede TX/RX e RTT, desconecta, confere a
  restauração de rotas, reinicia o serviço e roda o healthcheck), saindo com 0 só se tudo passar.

### Notas de produção

- O que ainda depende de você: **certificado Authenticode** do instalador (o passo de
  assinatura já está no workflow) e **roteamento por aplicativo (WFP)**, que segue como
  pesquisa — hoje o seletivo é por destino (`routing.mode`/`cidr`).
- Rode `scripts/verify-production.ps1` como administrador na sua máquina antes de
  distribuir para os amigos; ele grava `reports/verify-production.json` e manda o resumo
  para o webhook do projeto.
## [0.2.2] — 2026-12-03

### Corrigido

- **Instalador da 0.2.1 saiu sem a wireguard.dll**: o job do instalador parte de um checkout
  limpo e a DLL (não versionada) não estava lá; o skipifsourcedoesntexist a omitia em
  silêncio. Agora o instalador pega a DLL do **staging** (que o empacotamento garante) e o
  pipeline falha se ela não estiver presente antes de compilar.
- Zip da 0.2.1 já estava correto (continha a DLL) — só o instalador era afetado.
## [0.2.1] — 2026-12-03

### Adicionado

- **Instalador e zip autocontidos de verdade**: a `wireguard.dll` oficial (WireGuardNT 1.1,
  amd64, SHA-256 `b1b85e07…61d3`) passa a ser embutida no pacote, com a licença oficial em
  `licenses/WireGuardNT-LICENSE.txt`. Com isso o transporte real funciona sem baixar nada
  além do próprio instalador — o driver é instalado pela DLL na primeira conexão.
- `scripts/fetch-wireguard.ps1` reescrito para a distribuição oficial WireGuardNT
  (hash do zip e da DLL pinados) com `-VerifyOnly` para auditar o que está em disco.
- Pipeline de release baixa e verifica a DLL antes de empacotar e **falha** se ela não
  estiver íntegra (`DESJANJADOR_RELEASE=1`).

### Corrigido

- `kind = "wireguard"` no `config.toml` era rejeitado (o `rename_all` gerava
  `wire_guard`) e a config inteira caía para os padrões em silêncio — inclusive
  reativando a telemetria. Agora `wireguard` é o nome canônico (`wire_guard`
  continua aceito) e uma config inválida é preservada como `config.invalid.toml`
  em vez de ser sobrescrita.
- Nome do adaptador inconsistente entre o motor e a política de rotas quando o
  perfil era importado depois de o serviço subir (falha `policy_failure`).
  Motor e política usam o mesmo `[engine] adapter_name`.
- `routing.mode = "full-tunnel"` (com hífen) passou a ser aceito como alias.

### Alterado

- Tamanho do pacote sobe ~1,3 MB (DLL embutida): instalador ~4,5 MB, zip ~4,8 MB.
## [0.2.0] — 2026-12-03

### Alterado

- **Nome do produto: desjanjador.** Binários `desjanjador.exe`, `desjanjador-service.exe`,
  `desjanjador-server.exe`; serviço `DesjanjadorService`; pipe `\\.\pipe\desjanjador-service-v1`;
  dados em `%ProgramData%\desjanjador` e `%LOCALAPPDATA%\desjanjador`; instalador
  `Desjanjador-Setup-x64.exe`. Os crates internos do workspace continuam com o prefixo
  histórico `fio-*` (nenhuma mudança de runtime ou de arquitetura).
- Versão 0.2.0 para forçar a atualização de quem instalou a 0.1.0 — o bloqueio de uso até
  atualizar é o comportamento esperado e foi exercitado.

### Adicionado

- **Telemetria automática de erro** (com opt-out): falha de conexão, rollback incompleto,
  reconexão esgotada e falha de atualização geram relatório `Error`/`Update` sanitizado para
  o webhook do projeto, com campo `erro_code`, limite de 1 relatório a cada 5 minutos e fila
  local quando não há rede. Controlado por `[telemetry] send_on_error` e `send_on_update`.
- Testes unitários e `--selftest` rodam com telemetria desligada (CI nunca envia relatório).

## [0.1.0] — 2026-12-03

### Adicionado

- **fio-core**: configuração TOML (schema versionado), importação de perfil WireGuard
  (`[Interface]`/`[Peer]`), máquina de estados explícita com snapshot de reconciliação,
  protocolo IPC JSON-por-linha, sanitização de segredos e log de auditoria rotativo.
- **fio-security**: DPAPI (escopo máquina/usuário), cofre de segredos com escrita atômica,
  ACL de Named Pipe sem exposição de rede, identidade do dono (SID), SHA-256 de binários
  e endurecimento de permissões.
- **fio-network**: abstração `TunnelEngine` com motor WireGuard real (embeddable DLL service,
  carregamento por caminho + verificação de hash) e motor Mock determinístico;
  camada de política de rotas independente do transporte; snapshot/rollback de rotas;
  diagnóstico com RTT p50/p95/p99, jitter e perda.
- **fio-service**: serviço Windows (SCM), IPC autenticado por SID, ciclo de vida com
  rollback garantido, watchdog de saúde, reconexão com backoff e auditoria.
- **fio-app**: interface nativa Win32, janela única, ícone de bandeja com estados,
  banner de atualização obrigatória e bloqueio de conexão.
- **fio-http**: cliente HTTP mínimo sobre WinHTTP/Schannel (sem TLS próprio).
- **fio-update**: manifesto de versão, decisão de atualização obrigatória, download
  verificado por SHA-256, cache offline.
- **fio-telemetry**: relatório de diagnóstico sanitizado para o webhook do dono do projeto,
  com fila local e limites do Discord.
- **fio-server-cli** + `server/`: provisionamento de peers, render de `wg0.conf`/nftables,
  units systemd, script de instalação Debian/Ubuntu.
- **installer/**: script Inno Setup do instalador único autocontido.
- **.github/workflows**: CI, segurança (audit/deny), release e benchmark.

### Segurança

- Chaves privadas nunca são escritas em TOML, log ou relatório.
- Nenhuma telemetria para terceiros: apenas webhook do próprio projeto, com opt-out.
- Nenhuma modificação em clientes de terceiros; nenhuma criptografia própria.

### Limitações conhecidas

- Roteamento **por aplicativo** depende da camada WFP: nesta versão o PoC entrega split
  tunneling **por destino** (`routing.mode` + `cidr`) e a interface `PolicyEngine` preparada
  para WFP (pesquisa). Regra por `executable` retorna `NotSupported` com mensagem explícita.
- Modo padrão é `full-tunnel` (rota `0.0.0.0/0`), porque a tabela de rotas do Windows só
  roteia por destino; é a única forma de o túnel ser usado de verdade sem driver.
- Sem `wireguard.dll` oficial no diretório de instalação, o motor real fica indisponível
  e o app só opera em modo simulado (`--dry-run`).
- Latência depende da rota física até o bare metal; não há promessa de latência baixa.

### Correções de integração (mesma versão)

- **Named Pipe**: a instância era recriada a cada cliente e falhava com `ERROR_ACCESS_DENIED`
  depois do primeiro, deixando o serviço surdo (processo vivo, pipe morto). Agora a instância
  é única e reutilizada entre sessões, com wake-up por cliente efêmero no `stop()`.
- **Motor simulado**: `--engine mock` sem `--dry-run` não aplica mais rota real (usa
  `FakeRouteOs` + `NoopPolicy`); antes poderia mexer na tabela de rotas do usuário.
- **`FioError::Network`**: falha de HTTP deixou de ser reportada como falha de IPC.
- UI: contraste do estado desconectado e aviso que ficava cortado sob o banner de atualização.
