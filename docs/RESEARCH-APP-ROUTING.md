# Pesquisa — roteamento por aplicação (WinDivert × WFP × WireSock)

**Status: pesquisa aberta. Nada aqui está implementado no motor em produção e o desjanjador
NÃO declara suporte a roteamento por aplicativo.** Este documento registra fatos verificados
na documentação oficial, a arquitetura candidata, as limitações conhecidas e os critérios de
aceite para uma prova de conceito isolada.

Contexto: o transporte (WireGuardNT) está resolvido; o que falta é decidir **qual tráfego de
qual processo** entra no túnel. Hoje o `PolicyEngine` cumpre apenas regras por **destino**
(CIDR). Regra por `executable` devolve `NotSupported`.

## 1. Fatos verificados (fonte oficial)

Fonte: `doc/windivert.html` do projeto WinDivert 2.2 (basil00/Divert) e README do repositório.

| Fato | Detalhe |
| --- | --- |
| Camadas | `NETWORK`, `NETWORK_FORWARD`, `FLOW`, `SOCKET`, `REFLECT` |
| `NETWORK` | captura, bloqueia e injeta pacotes; **PID não disponível** nesta camada |
| `NETWORK_FORWARD` | idem, para tráfego encaminhado; **PID não disponível** |
| `FLOW` | eventos de criação/remoção de fluxo (conexão TCP ou fluxo implícito do 1º pacote UDP); **PID disponível**; **não bloqueia nem injeta**; não vê fluxos anteriores à abertura do handle |
| `SOCKET` | eventos de socket (`bind`, `connect`, `listen`, término); **PID disponível**; bloqueia a maioria; não injeta |
| Driver | os binários pré-compilados `WinDivert32.sys`/`WinDivert64.sys` da distribuição oficial **já são assinados digitalmente** |
| Instalação | instalar o WinDivert **não exige instalação especial**; o driver é carregado sob demanda (exige administrador) |
| Licença | **LGPLv3 ou GPLv2** (escolha sua); redistribuição exige cumprir a licença escolhida |
| Windows | README declara Windows 7/8/10; **Windows 11 não é citado explicitamente** — precisa ser validado |
| Versão | 2.2 |

Consequência direta: **não existe uma camada única que ofereça PID + bloqueio/redirecionamento
de pacotes**. A PoC precisa combinar camadas: descobrir o PID pelo `FLOW`/`SOCKET` e
redirecionar pelo `NETWORK`.

## 2. Arquitetura candidata (para a PoC)

```
                 ┌────────────── desjanjador-service (admin) ──────────────┐
  Discord.exe ──► │ 1. SOCKET/FLOW  → mapa PID → (proto, local, remoto)     │
                  │                   (TTL curto, tabela limitada)            │
                  │ 2. NETWORK      → captura pacote; se o 5-tuple está no   │
                  │                   mapa e o PID está na política:         │
                  │                   reescreve destino e re-injeta no túnel │
                  │ 3. Retorno      → mapa reverso (túnel → socket local)    │
                  └─────────────────────────────────────────────────────────┘
```

Pontos obrigatórios de estudo na PoC:

1. **Corrida do `FLOW`**: fluxo iniciado antes do handle não é visto. Alternativa/complemento:
   `SOCKET` (`connect`) para capturar a intenção antes do primeiro pacote.
2. **Reescrita de pacote**: mudar IP/porta de destino exige recálculo de checksum (e atenção a
   offload de checksum da NIC); TCP precisa de NAT de retorno com estado; UDP precisa de
   tabela de fluxo com timeout.
3. **DNS**: consultas do app selecionado também precisam ir pelo túnel (ou resolver antes).
4. **QUIC/UDP**: fluxo implícito do primeiro pacote; sem `connect` não há evento de socket.
5. **IPv6**: camadas e reescrita precisam ser validadas separadamente.
6. **Apps protegidos** (anti-cheat/EDR) podem recusar tráfego com origem diferente — não
   injetamos nada no cliente; o risco é do isolamento em si.
7. **Overhead**: cada pacote passa por user mode. Medir CPU e latência antes de prometer.

## 3. Comparação das opções

| Opção | Precisa driver próprio? | Precisa assinar driver? | PID disponível? | Redireciona? | Licença | Veredito |
| --- | --- | --- | --- | --- | --- | --- |
| WinDivert (oficial) | Não (pré-assinado) | Não | Sim (FLOW/SOCKET) | Sim (NETWORK) | LGPLv3/GPLv2 | **1ª opção de pesquisa** |
| WFP callout próprio | Sim | Sim | Sim (ALE) | Sim | nossa | 2ª opção; custo alto |
| WireSock SDK | Não | Não | Sim | Sim | proprietária | referência (não adotar) |
| WireGuardNT | Não | Não | Não | Não | prebuilt license | manter como transporte |
| GotaTun + tun-rs | driver Wintun | Não | Não | Não | MPL-2.0 | congelado (não resolve política) |

## 4. O que a PoC precisa provar (critérios de aceite)

Ambiente: laboratório com **duas máquinas de teste** (cliente + servidor de teste) e
**aplicativos de teste sob nosso controle** (um que usa TCP, um que usa UDP), nunca o cliente
de terceiros.

| # | Critério | Como medir |
| --- | --- | --- |
| 1 | App selecionado sai pelo túnel | IP de origem visto no servidor de teste é o do relay |
| 2 | App NÃO selecionado continua direto | IP de origem no servidor de teste é o da rede local |
| 3 | Isolamento não depende do destino | mesmo IP acessado pelos dois apps tem caminhos diferentes |
| 4 | TCP e UDP | testes de eco TCP e UDP com contagem de pacotes |
| 5 | DNS | resolução dentro do túnel e sem vazamento |
| 6 | IPv6 | repetir 1–5 em IPv6 (ou declarar não suportado) |
| 7 | Custo | CPU (%) e overhead de RTT p95 vs. sem WinDivert |
| 8 | Estabilidade | queda do servidor, troca de Wi-Fi, suspensão, encerramento à força |
| 9 | Restauração | rotas/DNS/handles limpos após falha; sem handle órfão |
| 10 | Licença | aviso de terceiros + cumprimento de LGPLv3/GPLv2 (DLL não modificada) |

Só depois de 1–10 com números no relatório é que o `PolicyEngine` pode ganhar um backend
`AppRouting` de verdade. Até lá: `NotSupported`.

## 5. O que já existe no código (e o que não existe)

- `crates/fio-network/src/app_routing.rs` (novo) — **detecção** de WinDivert (arquivos +
  assinatura + versão) e **lógica pura** do mapa PID→5-tuple com limites e TTL, coberta por
  testes unitários. Não abre o driver, não captura pacotes.
- `PolicyEngine` continua com `destination` (funciona) e `wfp` (pesquisa, `NotSupported`).
- Não há backend de captura/redirecionamento. Nenhuma promessa de suporte.

## 6. Riscos e decisões que precisam de você

1. **Licença**: escolher LGPLv3 (permite uso em binário proprietário com obrigações) ou GPLv2
   (contamina o binário). A escolha precisa ser registrada no `THIRD_PARTY_NOTICES.md`.
2. **Driver**: o WinDivert oficial é assinado, mas a Microsoft pode barrar drivers de terceiros
   em cenários futuros (ex.: HVCI). Validar em Windows 10 e 11 com as proteções padrão ligadas.
3. **Antivírus/EDR**: captura de pacotes por driver é comportamento monitorado. Esperar alerta
   em alguns ambientes; documentar.
4. **Manutenção**: qualquer backend de captura aumenta a superfície de suporte. Só integrar se
   os critérios acima passarem com folga.

## 7. Referências

- WinDivert (docs de camadas, licença, driver assinado): <https://github.com/basil00/Divert>
- Documentação das camadas: `doc/windivert.html` do projeto
- WFP / ALE (identificação por aplicativo e necessidade de callout para redirecionar):
  <https://learn.microsoft.com/windows-hardware/drivers/network/windows-filtering-platform-callout-drivers>
- Driver signing no Windows: <https://learn.microsoft.com/windows-hardware/drivers/install/driver-signing>
