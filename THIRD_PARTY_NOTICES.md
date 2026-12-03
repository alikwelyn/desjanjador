# Notices de terceiros — desjanjador

O desjanjador não embute bibliotecas de VPN comercial, runtime JavaScript, WebView ou
frameworks de UI. As dependências são crates do ecossistema Rust (listadas em
`Cargo.lock` e auditadas por `cargo-deny`/`cargo-audit`) e, opcionalmente, a
`wireguard.dll` oficial distribuída pelo projeto WireGuard.

## WireGuard

- Projeto: <https://www.wireguard.com> / <https://git.zx2c4.com/wireguard-windows>
- Componente usado: `wireguard.dll` do *embeddable-dll-service* (WireGuardNT).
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
