# desjanjador — guia de instalação e operação

> **O que é o desjanjador.** Um utilitário de rede seletivo para Windows 10/11 x64 que
> leva o tráfego de aplicativos escolhidos (o caso clássico: Discord) até um
> **servidor Linux do próprio dono**, por WireGuard. Sem VPN comercial, sem
> login em serviço de terceiro, sem telemetria.

> **Escopo legal e ético.** O desjanjador é um utilitário de rede para conexões
> **autorizadas** no servidor do próprio dono. Ele não garante a reativação de
> funcionalidades restritas de terceiros, não contorna termos de serviço e **não
> deve ser usado para burlar suspensões ou bloqueios de plataformas**. Você é
> responsável pelo uso: o tráfego passa pela sua máquina e pelo seu provedor.

Índice:

1. [Requisitos](#1-requisitos)
2. [Instalação no servidor (bare metal)](#2-instalação-no-servidor-bare-metal)
3. [Criar o perfil de um amigo](#3-criar-o-perfil-de-um-amigo)
4. [Importar no app (Windows)](#4-importar-no-app-windows)
5. [Teste de latência e throughput](#5-teste-de-latência-e-throughput)
6. [Atualização](#6-atualização)
7. [Desinstalação limpa](#7-desinstalação-limpa)
8. [Troubleshooting](#8-troubleshooting)
9. [Referência rápida](#9-referência-rápida)

---

## 1. Requisitos

### 1.1 Cliente (Windows)

| item | mínimo | observação |
|---|---|---|
| Sistema | Windows 10 1809 (build 17763) ou Windows 11, **x64** | ARM64 não suportado |
| Privilégios | administrador local (o serviço é instalado como serviço do Windows) | não precisa de conta Microsoft |
| Espaço | ~60 MB | app + serviço + DLL |
| Rede | saída UDP para o endpoint (normalmente 51820) | redes corporativas que bloqueiam UDP impedem o túnel |
| Outros | Microsoft Defender/SmartScreen **ligados** | o app é assinado pelo pipeline; nunca desative proteções |

O instalador `Desjanjador-Setup-x64.exe` é autocontido: app, serviço, `wireguard.dll`
oficial e licenças. Não instala driver de terceiro sem avisar.

### 1.2 Servidor (bare metal Linux)

| item | mínimo | observação |
|---|---|---|
| Distro | Debian 12+ ou Ubuntu 22.04/24.04 | qualquer derivada com `apt`, `systemd` e `nftables >= 0.9.8` |
| Arquitetura | x86_64 ou aarch64 | `desjanjador-server` é Rust puro |
| Rede | **IP público fixo** (ou port-forward UDP no roteador) | CGNAT de operadora móvel não funciona |
| Acesso | SSH com root/sudo | precisa de root para firewall, sysctl e serviço |
| Kernel | com módulo `wireguard` (5.6+) | Debian 12 e Ubuntu 22.04 já têm |
| Portas | 1 UDP livre para o WireGuard (padrão 51820) + SSH | o firewall de exemplo abre só isso |
| Espaço | ~40 MB + logs | não precisa de banco de dados |

> **Uma VPS barata serve.** O gargalo real do desjanjador é a **rota física** entre você
> e o servidor, não a CPU. 1 vCPU / 1 GB é suficiente para uso pessoal.

---

## 2. Instalação no servidor (bare metal)

Tudo o que segue roda **no servidor**, via SSH. Os scripts estão no repositório.

### 2.1 Levar o projeto para o servidor

```bash
# opção A — clonar direto no servidor
ssh root@203.0.113.10
git clone https://github.com/alikwelyn/desjanjador.git
cd desjanjador

# opção B — copiar só o necessário (script + units + binário já compilado)
scp -r server scripts root@203.0.113.10:/opt/fio-src/
scp target/release/desjanjador-server root@203.0.113.10:/tmp/desjanjador-server
```

### 2.2 Rodar o instalador

```bash
sudo ./scripts/install-server.sh --endpoint 203.0.113.10:51820
```

Troque `203.0.113.10` pelo IP público (ou domínio) do seu servidor e `51820`
pela porta UDP que vai usar (`203.0.113.10` é o bloco de documentação da RFC
5737 — nunca é um servidor real).

O script é **idempotente**: pode rodar de novo para atualizar/reparar. Ele:

1. confere root, distro e systemd;
2. instala `wireguard wireguard-tools nftables curl jq`;
3. grava `/etc/sysctl.d/99-fio.conf` com `net.ipv4.ip_forward = 1` e
   `net.ipv6.conf.all.forwarding = 1`, aplicando com `sysctl --system`;
4. instala o `desjanjador-server` em `/usr/local/bin` (use `--binary <arquivo>` para
   instalar um binário já compilado, ou tenha `cargo` no servidor para compilar);
5. cria `/etc/fio` (0700) com:
   - `server.toml` — configuração (sem segredos),
   - `server.key` — chave privada do servidor (**0600**),
   - `peers.json` — cadastro de amigos (0600);
6. valida com `desjanjador-server check` e **aborta** se houver problema;
7. renderiza `wg0.conf`, `nftables.conf`, `peers.nft` e copia o `wg0.conf`
   para `/etc/wireguard/wg0.conf` com permissão 0600;
8. aplica o firewall (`nft -f /etc/fio/nftables.conf`);
9. instala e habilita:
   - `fio-firewall.service` — aplica o ruleset no boot;
   - `fio-wg.service` — sobe/derruba a interface WireGuard;
   - `fio-health.timer` — diagnóstico a cada 5 min (vai para o journal);
   - `fio-monitor.timer` — métricas locais em `/var/lib/fio/metrics.json`;
10. imprime os próximos passos.

Flags úteis:

```bash
sudo ./scripts/install-server.sh \
     --endpoint wg.exemplo.com:51820 \
     --network 10.66.0.0/24 \
     --interface wg0 \
     --port 51820 \
     --ssh-port 22 \
     --wan auto \
     --binary /tmp/desjanjador-server
```

> ⚠️ **O firewall aplicado tem `policy drop` na entrada.** Só ficam abertas:
> SSH (`--ssh-port`, com rate limit de 10 conexões/min), WireGuard (`--port`/udp)
> e ICMP limitado. Se o servidor roda outros serviços (HTTP, rsync, mosh), abra
> as portas em `/etc/fio/nftables.conf` **antes** de reiniciar a máquina.
> Se você perder o SSH, use o console da VPS.

### 2.3 Conferir a instalação

```bash
sudo desjanjador-server check  --dir /etc/fio
sudo desjanjador-server health --dir /etc/fio

systemctl status fio-wg fio-firewall --no-pager
sudo wg show wg0 latest-handshakes
sudo nft list table inet fio
```

Esperado: `check` termina com `Resultado: OK`, `health` mostra a interface no ar,
porta UDP em escuta, `ip_forward` = 1 e NAT presente.

### 2.4 Editar o endpoint (se você não passou `--endpoint`)

```bash
sudo nano /etc/fio/server.toml      # ajuste [server].endpoint = "host:porta"
sudo desjanjador-server check  --dir /etc/fio
sudo desjanjador-server render --dir /etc/fio
sudo ./scripts/render-server-config.sh      # aplica no servidor
```

> Deixar o endpoint de documentação (`203.0.113.10`) faz o `check` avisar e os
> perfis entregues **não conectarem**. Não esqueça.

---

## 3. Criar o perfil de um amigo

```bash
# 1) cria o peer: nome único, IP automático (10.66.0.2, .3, ...), chaves novas
sudo desjanjador-server peer add --dir /etc/fio \
     --name "Fulano-PC" \
     --note "notebook do Fulano" \
     --out /tmp/Fulano-PC.conf
```

Saída (abreviada):

```
Peer criado
  nome         : Fulano-PC
  endereço     : 10.66.0.2/32
  chave pública: <chave pública do CLIENTE>
  criado em    : 2026-01-15T18:20:00Z
  peers ativos : 1
  perfil salvo : /tmp/Fulano-PC.conf
```

O arquivo `/tmp/Fulano-PC.conf` tem o formato exato do WireGuard:

```ini
[Interface]
PrivateKey = <chave privada do CLIENTE>
Address = 10.66.0.2/32
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = <chave pública do SERVIDOR>
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 203.0.113.10:51820
PersistentKeepalive = 25
```

```bash
# 2) aplica o peer novo no servidor SEM derrubar o túnel dos outros
sudo ./scripts/render-server-config.sh
```

O script roda `check`, `render`, instala o `wg0.conf` em `/etc/wireguard`,
reaplica o firewall, faz `wg syncconf` (nenhum peer perde a conexão) e confere o
`health` no final.

```bash
# 3) entrega o arquivo por canal privado e depois apaga
#    (Signal, cofre de senhas, pendrive, QR code do app)
shred -u /tmp/Fulano-PC.conf
```

### 3.1 Opções úteis

```bash
# IP fixo para um peer (ex.: para regra no roteador ou para identificação)
sudo desjanjador-server peer add --dir /etc/fio --name "Sala-PC" --address 10.66.0.42

# AllowedIPs parcial (split tunnel de verdade: só a rede do amigo pelo túnel)
sudo desjanjador-server peer add --dir /etc/fio --name "Casa" --allowed-ips 10.66.0.0/24

# gerar o arquivo num diretório (usa <nome>.conf)
sudo desjanjador-server peer add --dir /etc/fio --name "Mae-Celular" --out /root/perfis/

# listar / reimprimir / revogar
sudo desjanjador-server peer list   --dir /etc/fio
sudo desjanjador-server peer list   --dir /etc/fio --all --json
sudo desjanjador-server peer export --dir /etc/fio --name "Fulano-PC" --out /tmp/reenvio.conf
sudo desjanjador-server peer revoke --dir /etc/fio --name "Fulano-PC"
sudo ./scripts/render-server-config.sh
```

### 3.2 O que o servidor guarda

- `server.toml` — público, 0644, **sem segredos**;
- `server.key` — chave privada do **servidor**, 0600 (nunca sai do servidor;
  o `desjanjador-server` nunca a imprime);
- `peers.json` — cadastro com a chave privada **do cliente**, para permitir
  `peer export`, 0600. É um arquivo de segredo: backup só se você souber o que
  está fazendo.

---

## 4. Importar no app (Windows)

1. Copie o `.conf` para a máquina Windows (canal privado!).
2. Abra o **desjanjador** → **Importar perfil** → selecione `Fulano-PC.conf`.
   O app valida o arquivo, guarda a chave privada no cofre DPAPI e descarta o
   arquivo temporário.
3. Confira o perfil importado: endpoint, `10.66.0.2/32`, MTU 1420.
4. Escolha a **política de roteamento** em `config.toml` e conecte. Hoje existem três
   modos suportados: `direct` (padrão — nada passa pelo túnel), `full-tunnel` (tudo
   passa) e `selective` com regras **por destino** (`cidr`). Regra por nome de
   executável (`Discord.exe`) **não é suportada** nesta versão: a camada de política
   por aplicativo (WFP) está em pesquisa e a tentativa devolve erro explícito
   (`NotSupported`) — não há fallback silencioso.
5. O primeiro handshake pode levar 1–2 s; o ícone muda para "conectado".

O perfil é *full tunnel* (`AllowedIPs = 0.0.0.0/0, ::/0`) de propósito: o desjanjador
decide **por aplicativo** o que entra no túnel. Quem quiser split tunnel de rede
(em vez de por app) pode gerar o perfil com `--allowed-ips` (seção 3.1).

---

## 5. Teste de latência e throughput

Faça da máquina do **amigo** (cliente):

```bash
# 1) o túnel responde? (IP interno do servidor: 10.66.0.1)
ping -c 20 10.66.0.1

# 2) a rota física, sem o túnel (compare com o ping acima)
mtr -rwzc 50 203.0.113.10

# 3) throughput no túnel (servidor: apt-get install -y iperf3 && iperf3 -s)
iperf3 -c 10.66.0.1 -t 20 -P 4

# 4) throughput no caminho puro (para separar túnel de rede)
iperf3 -c 203.0.113.10 -t 20 -P 4

# 5) MTU/PMTUD — se site grande trava e ping pequeno passa, é MTU
ping -c 3 -M do -s 1372 10.66.0.1
```

### 5.1 RTT de 200–300 ms é a rota, não o app

O desjanjador **não cria** um caminho melhor: ele usa a rota física entre o seu PC e o
servidor do dono. Se o servidor está em outro país, **200–300 ms de RTT é o
esperado** — é a distância e o número de saltos até lá. Nenhum software reduz a
distância física; o que o desjanjador faz é *escolher* qual tráfego passa por ali.

Como interpretar:

| Medição | Interpretação |
|---|---|
| `ping 10.66.0.1` ≈ `ping <IP público>` | o túnel **não** adiciona latência; é a rota |
| `ping 10.66.0.1` muito maior | problema local: MTU, NAT, CPU saturada, firewall |
| jitter/perda alto no `mtr` | salto intermediário ou provedor — não é o desjanjador |
| ping bom e banda baixa | limite de uplink da VPS ou da sua conexão |
| primeira conexão lenta e depois ok | resolução de DNS/handshake inicial |

O que realmente melhora a experiência: servidor mais próximo geograficamente,
`MTU = 1420` (ou 1380 em caminhos com encapsulamento duplo) e keepalive 25 s (já
vem no perfil).

---

## 6. Atualização

### 6.1 Servidor (desjanjador-server + units + firewall)

```bash
# no servidor, dentro do repositório atualizado
git pull
sudo ./scripts/install-server.sh              # reusa /etc/fio, preserva as chaves
sudo desjanjador-server check  --dir /etc/fio
sudo desjanjador-server health --dir /etc/fio
```

O instalador **preserva** `server.toml`, `server.key` e `peers.json` se já
existirem (só regera com `--force`, o que invalida os perfis entregues).

Atualizar o binário sem tocar no resto:

```bash
sudo install -m 0755 target/release/desjanjador-server /usr/local/bin/desjanjador-server
sudo desjanjador-server check --dir /etc/fio         # o check avisa se a config é de versão mais nova
```

### 6.2 Cliente (Windows)

O próprio instalador detecta a instalação anterior, **para o serviço**, substitui
`desjanjador.exe`/`desjanjador-service.exe`, reinstala o serviço e preserva perfis e chaves em
`%ProgramData%\desjanjador` / `%LOCALAPPDATA%\desjanjador`. Não é preciso reimportar perfis.

### 6.3 Rotação de chaves

- **Chave do servidor comprometida**: `sudo desjanjador-server init --dir /etc/fio
  --force --endpoint <host:porta>` (gera nova chave; recadastre os amigos e
  reentregue os perfis) — detalhes em `server/provisioning/README.md` §4.
- **Chave de um amigo comprometida**: `peer revoke` daquele nome + `peer add`
  com outro nome. Mais simples e não afeta os outros.

---

## 7. Desinstalação limpa

### 7.1 Cliente (Windows)

Painel de Controle → Aplicativos → **desjanjador** → Desinstalar. O desinstalador:

1. fecha `desjanjador.exe` e `desjanjador-service.exe`;
2. para e remove o serviço (`desjanjador-service.exe --uninstall-service`);
3. remove a regra de firewall criada pelo app;
4. **pergunta** (com `Não` como padrão) se deve apagar os dados —
   `%ProgramData%\desjanjador` e `%LOCALAPPDATA%\desjanjador` (perfis, chaves, preferências).

Se responder `Não`, os dados ficam e uma reinstalação futura volta com tudo.

### 7.2 Servidor

```bash
sudo ./scripts/install-server.sh --uninstall          # preserva /etc/fio
sudo ./scripts/install-server.sh --uninstall --purge  # apaga /etc/fio e /var/lib/fio
```

Ordem efetiva: `systemctl disable --now` das units → `wg-quick down` →
`nft delete table inet fio` → remoção das units e do binário → (com `--purge`)
remoção de `/etc/fio` (chaves!), `/var/lib/fio` e `/etc/sysctl.d/99-fio.conf`.

> Antes de um `--purge`, lembre que a revogação de um amigo só tem efeito
> enquanto o servidor está de pé. Se está desativando o serviço, **avise os
> amigos** e revogue os peers que não usarão mais.

---

## 8. Troubleshooting

### 8.1 O serviço não sobe (Windows)

```
Cause provável: instalação sem elevação, wireguard.dll ausente, serviço preso.
```

```powershell
Get-Service DesjanjadorService | Format-List *
sc.exe qc DesjanjadorService
Get-WinEvent -LogName System -MaxEvents 50 | Where-Object { $_.ProviderName -like '*Service*' }
# reinstalar como admin
.\Desjanjador-Setup-x64.exe /CLOSEAPPLICATIONS /RESTARTAPPLICATIONS
```

Confirme que `wireguard.dll` está em `C:\Program Files\desjanjador\` (o instalador avisa
se ela faltou). O app **não** pede para desativar Defender/Secure Boot; se o
SmartScreen bloquear o instalador, ele não está assinado (build local) — assine
no pipeline ou execute apenas builds do repositório.

### 8.2 `fio-wg.service` não sobe (servidor)

```bash
journalctl -u fio-wg.service -n 50 --no-pager
sudo wg-quick up wg0                     # na mão, mostra o erro cru
ls -l /etc/wireguard/wg0.conf           # precisa 0600 e existir
sudo desjanjador-server check --dir /etc/fio
```

Causas comuns: `wg0.conf` ausente (falta `render`), falta `wireguard-tools`,
porta UDP já em uso (`ss -lunp | grep 51820`), interface de mesmo nome já no ar.

### 8.3 Peer conecta mas não faz handshake

```bash
# no servidor
sudo wg show wg0 latest-handshakes      # timestamp 0 = nunca
sudo nft list table inet fio            # porta 51820/udp liberada?
sudo desjanjador-server peer list --dir /etc/fio --json | jq '.peers[] | {name, public_key}'
```

Checklist:

1. o perfil importado é o **daquele** peer (chave pública do cliente aparece no
   `wg show wg0` como `peer`)?
2. o endpoint do perfil é o IP/porta **públicos** corretos?
3. a porta UDP está liberada no firewall **do servidor e do provedor/roteador**?
4. o amigo está atrás de NAT muito restritivo? `PersistentKeepalive = 25` já
   mantém o mapeamento aberto;
5. o relógio do cliente está correto? (WireGuard não usa timestamp, mas o app
   pode recusar perfil "expirado" por política própria).

### 8.4 Handshake ok, mas não navega

```bash
sysctl net.ipv4.ip_forward                    # precisa ser 1
sudo nft list chain inet fio postrouting      # precisa ter masquerade
sudo nft list set inet fio peer_ips           # o IP do peer está lá?
```

Se o `render` rodou antes de adicionar o peer e você esqueceu de reaplicar, o IP
não está no set `peer_ips` e a regra `peer revogado ou desconhecido` derruba tudo.
Rode `sudo ./scripts/render-server-config.sh`.

### 8.5 Conecta, navega, mas o aplicativo continua sem funcionar

O desjanjador entrega o túnel; o **roteamento é por aplicativo** no cliente e o serviço
de terceiro (ex.: voz do Discord) pode usar UDP em portas específicas. Verifique
no app se o executável certo está selecionado, e teste com o WireGuard oficial
usando o mesmo `.conf` para separar "túnel" de "regra do app".

### 8.6 RTT alto

Não é bug: é a rota (seção 5.1). Meça com `mtr` para ver onde está o salto ruim.
Servidor em outro continente = 200–300 ms. Se o ping ao `10.66.0.1` for muito
maior que o ping ao IP público, investigue MTU, `policy drop` e CPU.

### 8.7 Rota não aplicada no cliente

Sintomas: app diz "conectado", mas `tracert` não passa pelo túnel. Causas: o app
precisa reiniciar a sessão depois de importar/alterar o perfil; outro software
(ex.: Hyper-V/WSL, outro cliente VPN) disputou a rota; a interface virtual não
subiu (verifique `Get-NetAdapter` e o log do serviço em
`%ProgramData%\desjanjador\logs`).

### 8.8 Revogação "não pega"

Revogar só muda o `peers.json`. Para valer no servidor:

```bash
sudo ./scripts/render-server-config.sh     # check + render + nft + wg syncconf
sudo nft list set inet fio peer_ips        # o IP saiu do set?
sudo wg show wg0 peers                     # o peer saiu do wg?
```

Se o peer ainda aparece em `wg show`, o `syncconf` não rodou (o script avisa).
Se ainda aparece no `nft`, você aplicou o ruleset antigo.

### 8.9 `check` falha

| Mensagem | Correção |
|---|---|
| `a chave pública do server.toml não corresponde ao server.key` | o arquivo foi editado à mão; rode `init --force` ou restaure o `server.key` |
| `IP ... duplicado entre peers ativos` | edite o `peers.json` ou revogue o duplicado |
| `peer ... está fora da faixa alocável` | o IP não pertence à rede do túnel |
| `server.key está com permissão 6xx` | `sudo chmod 600 /etc/fio/server.key` |
| `schema N não suportado` | config de versão mais nova; atualize o `desjanjador-server` |
| `endpoint ... é um endereço de documentação` | troque pelo IP/domínio real |

### 8.10 Disco cheio no servidor

```bash
sudo journalctl --vacuum-size=200M
df -h /var
sudo desjanjador-server health --dir /etc/fio      # acusa disco > 90%
```

---

## 9. Referência rápida

### 9.1 Comandos do `desjanjador-server`

| comando | para que serve |
|---|---|
| `init --dir /etc/fio --endpoint host:porta` | cria configuração e chave do servidor |
| `peer add --name "Fulano-PC" --out /tmp/x.conf` | novo amigo + perfil pronto |
| `peer list [--json] [--all]` | quem está cadastrado (nunca mostra segredo) |
| `peer revoke --name "Fulano-PC"` | revoga mantendo histórico |
| `peer export --name "Fulano-PC" --out /tmp/x.conf` | reimprime o perfil |
| `render [--out-dir DIR]` | gera `wg0.conf`, `nftables.conf`, `peers.nft`, checksum |
| `check --dir /etc/fio` | valida tudo (exit != 0 se houver problema) |
| `health [--json] [--no-exec]` | diagnóstico do túnel/serviço/rede/disco |
| `version` / `completions --shell bash` | versão / scripts de shell |

Exit codes: `0` ok, `2` uso incorreto, `65` conflito (nome/IP duplicado),
`66` configuração inválida, `67` peer não encontrado, `68` peer revogado,
`73` já inicializado, `1` falha genérica.

### 9.2 Arquivos no servidor

| caminho | conteúdo | permissão |
|---|---|---|
| `/etc/fio/server.toml` | configuração | 0644 |
| `/etc/fio/server.key` | chave privada do servidor | 0600 |
| `/etc/fio/peers.json` | cadastro (tem chaves dos clientes) | 0600 |
| `/etc/fio/wg0.conf` | gerado pelo `render` (tem a chave do servidor) | 0600 |
| `/etc/fio/wg0.conf.sha256` | checksum do `wg0.conf` (confere com `sha256sum -c`) | 0644 |
| `/etc/fio/nftables.conf` | firewall gerado | 0644 |
| `/etc/fio/peers.nft` | IPs ativos (para uso com `include`) | 0644 |
| `/etc/wireguard/wg0.conf` | cópia usada pelo `wg-quick` | 0600 |
| `/var/lib/fio/metrics.json` | métricas do monitor | 0640 |
| `/etc/sysctl.d/99-fio.conf` | `ip_forward` e `forwarding` | 0644 |

### 9.3 Units systemd

| unit | função |
|---|---|
| `fio-firewall.service` | aplica `/etc/fio/nftables.conf` no boot |
| `fio-wg.service` | `wg-quick up/down wg0` (Type=oneshot, RemainAfterExit) |
| `fio-health.service` + `.timer` | `desjanjador-server health --json` a cada 5 min |
| `fio-monitor.service` + `.timer` | métricas locais a cada 1 min |

### 9.4 Documentos relacionados

- `server/provisioning/README.md` — operação do servidor (adicionar/revogar,
  rotação de chaves, logs, latência).
- `server/firewall/nftables.conf` — ruleset de referência comentado.
- `installer/third-party/README.md` — como obter o `wireguard.dll` oficial.
- `installer/resources/README.md` — o que vai na pasta de recursos do instalador.
