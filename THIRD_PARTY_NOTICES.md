# Notices de terceiros — desjanjador

O desjanjador não embute bibliotecas de VPN comercial, runtime JavaScript, WebView ou
frameworks de UI. As dependências são crates do ecossistema Rust (listadas em
`Cargo.lock` e auditadas por `cargo-deny`/`cargo-audit`) e, opcionalmente, a
`wireguard.dll` oficial distribuída pelo projeto WireGuard.

## WireGuardNT (`wireguard.dll`) — **incluída no instalador**

- Projeto: <https://www.wireguard.com> · distribuição: <https://download.wireguard.com/wireguard-nt/>
- Arquivo: `wireguard-nt-1.1.zip` → `bin/amd64/wireguard.dll` (1.321.180 bytes)
- SHA-256 do zip oficial: `dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace`
- SHA-256 da DLL embutida: `b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3`
- Licença: **Prebuilt Binaries License** (WireGuard LLC), distribuída no pacote como
  `licenses/WireGuardNT-LICENSE.txt`. A redistribuição é permitida quando o binário é
  distribuído junto de software que usa a DLL **apenas** pela API pública de
  `wireguard.h` — é o caso do desjanjador (nenhum patch, nenhuma engenharia reversa,
  nenhuma modificação do driver).
- A DLL é carregada por caminho absoluto com verificação de SHA-256; o instalador a coloca
  ao lado dos executáveis, então **o usuário não precisa baixar mais nada** para usar o
  transporte real (o driver WireGuardNT é instalado pela própria DLL na primeira conexão,
  com o serviço rodando como administrador).
- O binário **não** é versionado no repositório: `scripts/fetch-wireguard.ps1` baixa a
  distribuição oficial com hash pinado e o pipeline de release falha se ela não estiver íntegra.

## Componente legado

- Componente usado anteriormente na documentação: `wireguard.dll` do *embeddable-dll-service*
  (mesmo projeto WireGuardNT, mesma API). O desjanjador usa apenas a API pública.
- Licença: o cliente WireGuard para Windows é distribuído sob **MIT** e partes do
  driver/kernel sob **GPLv2**; consulte o repositório oficial para o texto exato.
- **O binário não é versionado neste repositório.** Ele é obtido pelo administrador
  com `scripts/fetch-wireguard.ps1` (download do MSI oficial + extração sem elevação)
  e incluído no instalador apenas se estiver presente. A licença aplicável é a do
  projeto WireGuard; este repositório não relicencia a DLL.
- O desjanjador carrega a DLL por caminho absoluto, com verificação de SHA-256 antes de
  chamar qualquer função. Não modifica, não faz patch e não redistribui drivers.

## Crates Rust

Principais dependências e licenças (todas permissivas, verificadas por `cargo-deny`):

| Crate | Uso | Licença |
| --- | --- | --- |
| `serde`, `serde_json` | serialização de config/IPC/relatórios | MIT/Apache-2.0 |
| `toml` | configuração | MIT/Apache-2.0 |
| `thiserror` | erros tipados | MIT/Apache-2.0 |
| `tracing`, `tracing-subscriber` | logs estruturados | MIT |
| `zeroize` | limpeza de segredos em memória | MIT/Apache-2.0 |
| `sha2` | integridade (SHA-256) | MIT/Apache-2.0 |
| `semver` | comparação de versões | MIT/Apache-2.0 |
| `clap` | CLI administrativa | MIT/Apache-2.0 |
| `windows-sys` | bindings Win32 (SCM, Named Pipes, DPAPI, WinHTTP, IP Helper) | MIT/Apache-2.0 |

## Componentes de UI

A interface é desenhada com a GDI do próprio Windows (`user32`, `gdi32`, `shell32`).
Não há Qt, GTK, Skia, WPF, WinUI, WebView2 ou qualquer runtime gráfico adicional.

## Ferramentas de build (não distribuídas)

`Inno Setup` (instalador), `cargo-deny`, `cargo-audit` e, no build local desta
máquina, `llvm-mingw` (linker). Nenhuma delas é embutida nos binários.
