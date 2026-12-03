# Segurança — desjanjador v0.1.0

Modelo de ameaças honesto: o desjanjador roda em um Windows pessoal, com um serviço privilegiado
que altera a configuração de rede. O que dá para proteger, protegemos; o que não dá, está
listado no fim.

## 0. Ação pendente do administrador: revogar o webhook antigo

O webhook estava **embutido** nas builds até a 1.1.1 (ofuscado, mas extraível). Removê-lo do
código **não invalida** o token que já circulou: quem baixou um instalador antigo ainda tem a
credencial. Ação obrigatória:

1. No Discord: **Excluir webhook** (ou regenerar o token) do canal usado.
2. Criar um novo webhook só se necessário e guardá-lo como secret do CI
   (`DESJANJADOR_REPORT_WEBHOOK` para os scripts) — nunca no código.
3. Considerar os instaladores antigos fora de circulação.
4. O CI já varre o repositório em busca de chaves/webhooks; artefatos publicados também devem
   ser conferidos antes de distribuir.

## 1. Ativos

| Ativo | Onde vive | Por que importa |
| --- | --- | --- |
| Chave privada WireGuard do cliente | cofre `secrets.dat` (DPAPI) | identidade da máquina no servidor |
| Chave privada do servidor | `server.key` no bare metal (0600) | compromete a rede inteira |
| Configuração aplicada (rotas/DNS) | `state.toml` + tabela de rotas | rede quebrada se ficar inconsistente |
| Canal IPC | Named Pipe | comando privilegiado (conectar/derrubar rotas) |
| Binário/instalador | `%ProgramFiles%\desjanjador` | execução privilegiada |
| Manifesto de atualização | `main:dist/manifest.json` | vetor de atualização maliciosa |

## 2. Adversários considerados

1. **Processo local sem privilégio** tentando comandar o serviço pelo pipe.
2. **Usuário remoto** tentando alcançar o pipe via rede (`\\máquina\pipe\...`).
3. **Atacante de rede** no caminho até o servidor (MITM, downgrade, replay).
4. **Servidor/relay comprometido** tentando ler tráfego de outros peers.
5. **Supply chain**: dependência Rust ou binário de terceiro trocado.
6. **Atualização maliciosa** (manifesto/instalador adulterados).

Fora de escopo: administrador local malicioso (ele já controla a máquina), ataque físico
com o disco desbloqueado, coerção legal sobre o dono do servidor.

## 3. Mitigações implementadas

| Risco | Mitigação | Onde |
| --- | --- | --- |
| Roubo de chave privada | DPAPI (escopo máquina) + arquivo com DACL apenas Admins/SYSTEM + `zeroize` ao liberar | `fio-security::dpapi`, `credentials` |
| Leitura do TOML | TOML contém só `secret_ref`; chave nunca é serializada | `fio-core::config` |
| IPC não autorizado | DACL explícita, sem SID de rede; `Hello` obrigatório; SID do cliente verificado contra o dono do install | `fio-service::ipc_server`, `fio-security::permissions` |
| DoS no IPC | linha limitada a 64 KiB; JSON inválido fecha a conexão, não o serviço | `fio-core::ipc::MAX_LINE_BYTES` |
| Proxy aberto na internet | servidor só aceita peers com chave autorizada; nftables `policy drop` no forward | `server/firewall` |
| DLL maliciosa (hijack) | `LoadLibraryExW` com caminho absoluto + `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`/`SYSTEM32` + SHA-256 esperado | `fio-network::wg_dll` |
| Configuração de rede inconsistente | snapshot persistido antes de aplicar + rollback idempotente + reconciliação no start | `fio-core::state`, `fio-network::rollback` |
| Vazamento em log/relatório | `sanitize::redact` (chaves base64, webhooks, `chave=valor` sensível) + `truncate`; teste automatizado garante que chave de exemplo não passa | `fio-core::sanitize` |
| Atualização adulterada | manifesto por TLS + SHA-256 obrigatório do instalador; `enforcement=hard` | `fio-update` |
| Dependência vulnerável | `cargo-audit` (RustSec) e `cargo-deny` (licenças/bans) no CI | `.github/workflows/security.yml` |
| Segredo commitado | job que falha o CI se achar chave Curve25519 ou webhook em texto claro | idem |
| Telemetria indevida | nenhuma telemetria de terceiros; webhook do próprio dono, opt-out em `[telemetry] enabled=false` | `fio-telemetry` |

## 4. Detalhes que costumam ser feitos errado

**DPAPI.** Blobs são gravados com `CryptProtectData` + `CRYPTPROTECT_UI_FORBIDDEN` e
entropia fixa `fio-v1` (dificulta decifrar um blob copiado para outro contexto). Escopo
máquina é necessário porque o serviço roda como SYSTEM e precisa abrir o segredo; escopo
usuário é usado para dados da UI. A chave nunca fica em memória além do necessário e é
zerada por `zeroize`.

**Named Pipe.** O padrão do Windows é permissivo; aqui a DACL é criada do zero
(`SYSTEM` + `Administradores` + usuário interativo), sem `Everyone`/`Authenticated Users`
de rede. Além da ACL, o serviço valida o **SID do cliente**, porque ACL errada é o tipo de
bug que não aparece em teste feliz.

**Caminho da DLL.** `LoadLibrary("wireguard.dll")` é a receita de hijack. O desjanjador usa caminho
absoluto, busca restrita e hash. Se o hash não bate, o motor real não carrega e o serviço
reporta erro — não há downgrade silencioso para um "modo compatível".

**Rollback.** Toda alteração de rede tem inverso testado: o snapshot é escrito em disco
antes (crash-safe), o revert é idempotente e o resultado é verificado. Se o revert falha,
o estado vai para `Error` com motivo auditado, em vez de fingir `Disconnected`.

**Segredos em relatório.** O relatório de telemetria passa por `sanitize` e há teste
unitário que injeta uma chave WireGuard real em log e exige que o payload final não a
contenha. O relatório inclui hostname/usuário do dono da máquina — é o webhook dele.

## 5. Telemetria: sem endpoint embutido

A versão 1.1.1 removeu o **webhook compilado** do binário. Antes existia uma URL ofuscada
em `fio-core`; quem extraísse os bytes de um instalador distribuído poderia postar no
webhook do projeto. Hoje:

- `default_report_endpoint()` devolve vazio e não há token no binário;
- `[telemetry] enabled = false` e `include_identity = false` por padrão;
- `desjanjador.exe --report` **grava primeiro em arquivo local**
  (`reports/desjanjador-report.json`) e só envia pela rede se houver `[telemetry] endpoint`
  configurado ou `--webhook <url>` explícito;
- hostname, usuário, caminho/SHA do executável e inventário de hardware só entram com
  `include_identity = true` / `include_system_info = true`.

## 6. O que NÃO está protegido (limitações declaradas)

- **Administrador local**: com `SeDebugPrivilege` é possível ler memória do serviço e
  extrair a chave durante a conexão. Só um enclave/TPM resolveria, e não é o escopo.
- **Assinatura Authenticode**: o instalador é verificado por SHA-256 contra o manifesto,
  mas ainda não é assinado com certificado de code signing. SmartScreen pode avisar.
  O pipeline prevê o passo de assinatura; o certificado é decisão/custo do dono.
- **Manifesto**: a integridade depende de TLS + conta do GitHub. Um comprometimento da
  conta do repositório permite publicar versão maliciosa. Mitigação recomendada: 2FA
  obrigatório, branch protection e, no futuro, assinar o manifesto (minisign/Ed25519).
- **wireguard.dll**: confiamos na origem oficial (wireguard.com) e no hash registrado; a
  verificação de assinatura embutida na DLL não é feita pelo desjanjador.
- **Rede do servidor**: o desjanjador não substitui hardening do host (SSH, atualizações, fail2ban).

## 6. Escopo de uso

O desjanjador é um utilitário de rede para **conexões autorizadas no servidor do próprio dono do
projeto**. Ele não modifica clientes de terceiros, não injeta código em outros processos,
não lê credenciais de terceiros e não contorna suspensões ou bloqueios de plataformas.
O dono do servidor é responsável pelos peers que autoriza e pelo tráfego que eles geram.
