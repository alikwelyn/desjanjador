# desjanjador.

**Private Network Relay** — utilitário de rede seletivo, nativo, autocontido e sem telemetria de terceiros, para conectar máquinas Windows a um **servidor bare metal Linux próprio** via WireGuard.

> Este repositório é a arquitetura técnica v1.0 e a Prova de Conceito do **desjanjador Core**.
> Ele **não** é um cliente WireGuard comum, **não** modifica clientes de terceiros, **não**
> implementa criptografia própria e **não** promete latência baixa: a latência depende da
> rota física até o seu servidor.

**Autocontido:** o instalador já traz os executáveis **e** a `wireguard.dll` oficial (WireGuardNT), que instala o driver na primeira conexão — não é preciso baixar WireGuard GUI, cliente WireGuard, Node.js, Proton VPN ou qualquer componente extra. O zip portátil tem o mesmo conteúdo.

O [portátil de arquivo único](docs/PORTABLE.md) inclui o serviço e a DLL e aceita ativação por código individual.


**Nomenclatura:** o aplicativo, o serviço, o instalador e as pastas de dados usam
`desjanjador`. Os crates internos do workspace mantêm o prefixo histórico `fio-*`
(`fio-core`, `fio-network`, …) — é só nome de pacote, nada muda no comportamento.


---

## Interface

Tela única, sem abas e sem animação contínua. Renders gerados pelo próprio binário
(`desjanjador.exe --render-preview`), não são mockups:

| Desconectado (janela real) | Conectado (janela real) | Bloqueio de atualização |
| --- | --- | --- |
| ![Desconectado](docs/screenshots/ui-real-disconnected.png) | ![Conectado](docs/screenshots/ui-real-connected.png) | ![Cliente 0.1.0 bloqueado](docs/screenshots/ui-gate-010-bloqueada.png) |

| Diagnóstico | Ícones da bandeja |
| --- | --- |
| ![Diagnóstico](docs/screenshots/ui-diagnostics.png) | ![Bandeja](docs/screenshots/tray-icons.png) |

Guia de teste completo (PDF): [docs/desjanjador-guia-de-teste.pdf](docs/desjanjador-guia-de-teste.pdf)
Runbook de produção (instalação, monitoramento, backup, revogação): [docs/PRODUCTION.md](docs/PRODUCTION.md)

## O que é

| Camada | O que faz |
| --- | --- |
| `desjanjador.exe` (Win32) | Interface de tela única, bandeja com 3 estados, bloqueio de uso até atualizar. Não processa pacotes de rede. |
| `desjanjador-service.exe` | Serviço Windows privilegiado: ciclo de vida, política de rotas, saúde, recuperação e IPC. |
| `fio-network` | Abstração `TunnelEngine` + motor WireGuard real (wireguard.dll oficial) + motor simulado, camada de política **independente** do transporte, snapshot/rollback de rotas. |
| `fio-security` | DPAPI, cofre de segredos, ACL de Named Pipe sem exposição de rede, integridade de binários. |
| `fio-update` | Manifesto de versão, download verificado por SHA-256 e **bloqueio de uso** até a atualização. |
| `fio-telemetry` | Relatório de diagnóstico sanitizado para o webhook **do próprio dono do projeto**. |
| `desjanjador-server` (CLI) | Provisionamento de peers, render de `wg0.conf`/nftables, diagnóstico do bare metal. |
| `server/` | systemd + nftables + script de instalação Debian/Ubuntu. |
| `installer/` | Instalador único autocontido (Inno Setup), com remoção limpa do serviço na desinstalação. |

## O que NÃO é

- Não é Electron/Tauri/Node.js. Não há runtime web, nem WebView, nem `npm`.
- Não é VPN comercial. Não há login, cadastro, painel web, telemetria de terceiros.
- Não é um driver de kernel. O transporte é a DLL oficial do WireGuard (WireGuardNT).
- Não é garantia de disponibilidade de uma funcionalidade de terceiro. O desjanjador é um utilitário
  de rede para **conexões autorizadas no servidor do próprio dono**; ele não contorna
  suspensões, bloqueios ou decisões de plataformas e não deve ser usado para isso.

## Por que não usar só o WireGuard

O WireGuard convencional roteia **por destino** (`AllowedIPs`). Selecionar tráfego **por
aplicativo** exige outra camada (WFP/`WinDivert`/driver). Por isso o desjanjador separa:

```
transport (WireGuard)   ≠   policy (quem passa pelo túnel)
```

Nesta versão a política entrega *split tunneling por destino* e expõe a interface
`PolicyEngine` preparada para WFP — que segue como **pesquisa**, não como promessa.

## Arquitetura

```
┌────────────────────────── Windows ──────────────────────────┐
│  desjanjador.exe  (Win32, GDI, tray)                                │
│     │  JSON por linha                                       │
│     ▼                                                       │
│  \\.\pipe\desjanjador-service-v1  (ACL: SYSTEM + Administradores +  │
│     │                      usuário; nada exposto à rede)    │
│     ▼                                                       │
│  desjanjador-service.exe (SCM)                                       │
│   Lifecycle · Policy · Health · Recovery · Update Gate      │
│     │                                                       │
│     ├── fio-network ─┬── WireGuardEngine (wireguard.dll)    │
│     │                ├── MockEngine (PoC/CI, não toca rede) │
│     │                └── PolicyEngine + RouteSnapshot       │
│     └── fio-security ── DPAPI, cofre, ACL, integridade      │
└─────────────────────────────────────────────────────────────┘
                     │ UDP 51820 (WireGuard)
                     ▼
┌───────────────── Linux bare metal ──────────────────────────┐
│ wg0 (kernel) · nftables (forward só do túnel) · systemd      │
│ desjanjador-server (peers individuais, revogação, render de config)  │
└─────────────────────────────────────────────────────────────┘
```

Detalhes em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), ameaças e mitigações em
[docs/SECURITY.md](docs/SECURITY.md), metas e medições em [docs/PERFORMANCE.md](docs/PERFORMANCE.md),
e o passo a passo em [docs/INSTALLATION.md](docs/INSTALLATION.md).

## Build

Requisitos: Rust estável, alvo `x86_64-pc-windows-msvc` e Visual Studio Build Tools
(no CI). Nesta máquina de desenvolvimento o MSVC está sem as import libs do Windows SDK,
então o build local usa o toolchain GNU + llvm-mingw via `scripts/cargo-gnu.cmd`.

```powershell
cargo test --workspace          # testes unitários e de integração (CI, MSVC)
scripts\cargo-gnu.cmd test --workspace   # build local desta máquina

cargo build --release --workspace
```

Empacotamento e manifestos:

```powershell
./scripts/package-dist.ps1 -Version 0.1.0     # dist/fio-0.1.0-x64.zip
./scripts/make-manifest.ps1 -Version 0.1.0 -Installer ... -Zip ...   # dist/manifest.json
./scripts/bench.ps1 -Runs 5                   # reports/bench.json (métricas reais)
```

## Uso

```powershell
# Serviço em modo console (sem instalar nada, motor simulado, não toca na rede)
$env:DESJANJADOR_DATA_DIR="$PWD\.fio-test"
target\release\desjanjador-service.exe --selftest --engine mock --dry-run

# Importar um perfil e conectar
target\release\desjanjador-service.exe --import-profile perfil.conf --profile-id meu-pc
target\release\desjanjador.exe
```

Instalação completa (cliente e servidor) em [docs/INSTALLATION.md](docs/INSTALLATION.md).

## Atualização obrigatória

O `dist/manifest.json` no branch `main` é a fonte da verdade. Se a versão publicada for
maior que a instalada, o app:

1. mostra o aviso e **desabilita Conectar**;
2. o serviço recusa `Connect` com `IpcError::update_required` (defesa em profundidade);
3. baixa `Desjanjador-Setup-x64.exe` do GitHub Release, confere o **SHA-256** do manifesto e executa;
4. só depois da atualização o bloqueio é liberado.

Sem rede, o app usa o cache local e continua bloqueado se a última checagem exigia atualização.

## Estado do projeto

> **1.1.0 é beta.** O roteamento **por aplicativo** (WFP) ainda não está implementado;
> hoje o seletivo é por destino (CIDR). O túnel real precisa ser validado na sua máquina
> com `scripts/verify-production.ps1` (administrador).

## Estado do projeto

Verificado nesta build (evidência, não estimativa):

- **387 testes** automatizados verdes (`cargo test --workspace`), `clippy -D warnings` limpo,
  `cargo fmt --check` limpo.
- **Selftest do serviço** (`desjanjador-service.exe --selftest --engine mock --dry-run`) executa o ciclo
  completo `Hello → Status → Connect → Connected → Diagnostics → Disconnect → Shutdown` pelo
  named pipe real, em ~7 s, com 15 eventos de auditoria e exit code 0.
- **Integração real app + serviço**: perfil importado pelo pipe, `Connect` aceito, janela do
  `desjanjador.exe` mostrando `Conectado` (ver [screenshots](docs/screenshots/ui-real-connected.png)).
- **Atualização obrigatória** exercitada com manifesto local: a janela bloqueia o Conectar e
  mostra `Atualizar agora` ([exemplo](docs/screenshots/ui-real-gate.png)).
- **O que ainda é simulado**: o transporte. O `MockEngine` não cria túnel de verdade — o
  motor real precisa da `wireguard.dll` oficial (`scripts/fetch-wireguard.ps1`) e de driver
  WireGuardNT instalado, que exigem administrador.
- **Roteamento por aplicativo (WFP)**: pesquisa aberta. O que funciona hoje é roteamento
  **por destino**: `routing.mode = "full-tunnel"` (padrão, rota `0.0.0.0/0`) ou
  `routing.mode = "selective"` com regras `cidr = "…/…"`. Regra por `executable` devolve
  `NotSupported` com mensagem explícita — sem fingir que funciona.
- **Sem servidor de teste público**: RTT até o seu bare metal só pode ser medido nele
  (`iperf3`, `mtr`); ver [docs/PERFORMANCE.md](docs/PERFORMANCE.md).


## Licença

MIT (código). Componentes de terceiros e suas licenças em
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
