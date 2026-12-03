# produção — desjanjador

Runbook para operar o desjanjador em uso real (você + amigos, um servidor bare metal).
Tudo aqui foi desenhado para funcionar **sem baixar nada além do instalador** e **sem
dependência de fornecedor**: WireGuard oficial, servidor próprio, atualização pelo seu GitHub.

> Dois itens exigem ação externa e estão explicitamente no fim deste documento:
> certificado Authenticode (assinatura do instalador) e roteamento **por aplicativo** (WFP).
> Nenhum dos dois impede o funcionamento do túnel: o instalador funciona sem assinatura
> (com aviso do SmartScreen) e o roteamento usa o modo por destino, que é o suportado hoje.

## 1. Pré-requisitos

| Item | Detalhe |
| --- | --- |
| Cliente | Windows 10 1809+ / Windows 11, x64, **administrador** para instalar |
| Servidor | Linux (Debian/Ubuntu testado no script), IP público, SSH, porta UDP do WireGuard |
| Rede | saída UDP liberada; não é preciso abrir porta de entrada no cliente |
| Reboot | não é necessário; o serviço sobe com start automático (atrasado ~2 min) |

## 2. Instalação

```powershell
# instalação normal (assistente)
.\Desjanjador-Setup-x64.exe

# instalação silenciosa (para você distribuir sem cliques)
.\Desjanjador-Setup-x64.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

O instalador:

1. para uma instalação anterior e copia os binários para `C:\Program Files\desjanjador`;
2. registra o serviço `DesjanjadorService` (`LocalSystem`, start automático **atrasado**,
   dependências `Tcpip`/`Nsi`);
3. configura **recuperação automática** no SCM: se o processo cair, reinicia em 5 s, 10 s e
   30 s, zerando o contador em 24 h (`sc qfailure DesjanjadorService` para conferir);
4. inclui a `wireguard.dll` oficial (o driver WireGuardNT é instalado na primeira conexão);
5. não pede para desativar Defender, Secure Boot ou qualquer proteção do Windows.

Conferência pós-instalação:

```powershell
Get-Service DesjanjadorService | Select-Object Status, StartType
sc.exe qfailure DesjanjadorService
Test-Path "$env:ProgramData\desjanjador\config.toml"
& "C:\Program Files\desjanjador\desjanjador-service.exe" --healthcheck
```

## 3. Perfil e conexão

O perfil é individual (uma chave por computador), gerado no servidor:

```bash
./desjanjador-server peer add --dir /etc/desjanjador --name "PC-do-Fulano" --out PC-do-Fulano.conf
```

No Windows: ícone da bandeja → **Importar perfil…** → escolha o `.conf` → **Conectar**.
A chave privada vai para o cofre DPAPI (`%ProgramData%\desjanjador\secrets.dat`), nunca para
o TOML. O app pode ser fechado: o serviço continua conectado.

Modos de roteamento (`%ProgramData%\desjanjador\config.toml`):

| `routing.mode` | Efeito |
| --- | --- |
| `direct` (**padrão**) | nada passa pelo túnel (nenhum fallback silencioso) |
| `selective` | sai pelo relay só o que casar com as regras `cidr` |
| `full-tunnel` | todo o tráfego IPv4 sai pelo relay (só via escolha explícita) |

```toml
[routing]
mode = "selective"
default_action = "direct"
[[routing.rules]]
id = "discord-voz"
cidr = "162.159.128.0/18"
action = "relay"
priority = 10
enabled = true
```

## 4. Monitoramento

```powershell
# exit 0 = saudável · 1 = precisa de ação (Error/atualização obrigatória) · 2 = inacessível
desjanjador-service.exe --healthcheck
desjanjador-service.exe --healthcheck --json     # StatusReport completo
```

Exemplo de tarefa agendada (a cada 5 min, alerta no Event Log se falhar):

```powershell
schtasks /Create /TN "desjanjador health" /SC MINUTE /MO 5 /RU SYSTEM `
  /TR "\"C:\Program Files\desjanjador\desjanjador-service.exe\" --healthcheck"
```

Fontes de diagnóstico:

| Onde | Conteúdo |
| --- | --- |
| `%ProgramData%\desjanjador\logs\audit.jsonl` | auditoria JSONL (transições, IPC, rollback, update) com rotação |
| `%ProgramData%\desjanjador\logs\fio-service.log` | log técnico do serviço (tracing) |
| `--healthcheck --json` | estado, RTT, rotas, contadores, última checagem de atualização |
| relatório local | `desjanjador.exe --report` grava `reports/desjanjador-report.json`; nada sai da máquina |`n| webhook (opcional) | só com `--webhook` ou `[telemetry] endpoint`; sem identidade por padrão |

Telemetria: **desligada por padrão** e sem hostname/usuário. Quando ligada, vai só para o webhook do próprio dono, sanitizada, com fila local; desliga em
`[telemetry] enabled = false` (ou só o automático com `send_on_error`/`send_on_update`).

## 5. Atualização

- O app consulta `dist/manifest.json` no `main` do repositório e compara com a versão instalada.
- **Atualização obrigatória desligada por padrão** (`enforcement = "soft"`): versão nova é
  Release, verificação de **SHA-256**, execução silenciosa do instalador).
- O serviço também recusa `Connect` com `update_required` (defesa em profundidade).
- Sem rede: usa o cache; se a última checagem exigia atualização, continua bloqueado.
- Publicar uma versão: `git tag vX.Y.Z && git push origin vX.Y.Z` — o pipeline constrói,
  assina (quando houver certificado), publica e atualiza o manifesto no `main`.

## 6. Backup, restauração e revogação

| O que | Onde | Backup |
| --- | --- | --- |
| Chave privada do cliente | `%ProgramData%\desjanjador\secrets.dat` (DPAPI **máquina**) | copiar junto de `config.toml`; restaurar só na mesma máquina/conta |
| Configuração | `%ProgramData%\desjanjador\config.toml` | copiar |
| Snapshot de rede | `%ProgramData%\desjanjador\state.toml` | opcional (reconciliação) |
| Chaves do servidor | `/etc/desjanjador/server.key` (0600) | backup offline criptografado |
| Peers | `/etc/desjanjador/peers.json` | backup; contém chaves privadas dos clientes (0600) |

Revogar um amigo:

```bash
./desjanjador-server peer revoke --dir /etc/desjanjador --name "PC-do-Fulano"
./desjanjador-server render --dir /etc/desjanjador
sudo cp /etc/desjanjador/wg0.conf /etc/wireguard/wg0.conf && sudo wg syncconf wg0 <(wg-quick strip wg0)
sudo nft -f /etc/desjanjador/nftables.conf
```

O peer sai do `wg0.conf` e do set do nftables; o handshake dele para de ser aceito na próxima
sincronização. Rotação de chave do servidor: gere novo par, re-renderize e redistribua os
perfis (cada cliente importa o novo `.conf`).

## 7. Diagnóstico rápido

| Sintoma | Verificação | Ação |
| --- | --- | --- |
| `--healthcheck` = 2 | `Get-Service DesjanjadorService` | `Start-Service`; ver `logs\fio-service.log` |
| “Serviço do desjanjador não está rodando” no app | pipe ocupado ou serviço parado | fechar outro cliente/console, reiniciar serviço |
| Conectar retorna `update_required` | `--healthcheck --json` → `update` | instalar a versão exigida |
| `engine_failure` código 5 | serviço sem elevação / driver ausente | reinstalar pelo instalador (roda como SYSTEM) |
| `policy_failure` | regra por `executable` em modo seletivo | usar `cidr` ou `full-tunnel` |
| Rotas não voltam após desconectar | `audit.jsonl` (eventos de rollback) | `--healthcheck`; se preciso, reiniciar o serviço (reconcilia no start) |
| RTT alto | `mtr`, `iperf3` para o servidor | é rota física; o relay só ajuda se a rota até o servidor for melhor |

## 8. Desinstalação

```powershell
"C:\Program Files\desjanjador\unins000.exe"     # ou Painel de Controle
```

Remove serviço, arquivos e as pastas `%ProgramData%\desjanjador` e `%LOCALAPPDATA%\desjanjador`
(com confirmação explícita antes de apagar perfis/chaves).

## 9. Checklist de produção

- [x] instalador autocontido (inclui `wireguard.dll`) e zip portátil
- [x] serviço `LocalSystem` com start atrasado e recuperação automática
- [x] chaves em DPAPI, IPC com ACL + SID, DLL com hash, rollback de rotas
- [x] atualização obrigatória com SHA-256 e bloqueio de uso
- [x] `--healthcheck` para monitoramento, auditoria JSONL rotativa
- [x] 389 testes, CI/security/release verdes, assets com hash no manifesto
- [ ] **assinatura Authenticode** do instalador (precisa do seu certificado; passo pronto no workflow)
- [ ] **roteamento por aplicativo (WFP)** — pesquisa; hoje o seletivo é por destino
- [ ] validação do túnel real na sua máquina (rode `scripts/verify-production.ps1` como administrador)

## 10. Validação final na sua máquina (obrigatória antes de distribuir)

```powershell
# PowerShell como administrador, na pasta do repositório
.\scripts\verify-production.ps1 -Profile "C:\caminho\PC-do-Fulano.conf"
```

O script instala/sobe o serviço real, importa o perfil, conecta, espera o handshake, mede
tráfego e RTT, desconecta, confere a restauração das rotas, reinicia o serviço e valida o
healthcheck. Sai com 0 só se tudo passar e grava `reports/verify-production.json`.
