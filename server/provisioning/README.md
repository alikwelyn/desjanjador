# desjanjador — provisionamento e operação do servidor

Este diretório tem tudo que roda no **bare metal Linux** (Debian 12 / Ubuntu 22.04
ou 24.04) do dono do desjanjador: instalação, firewall, units systemd e coletor de
métricas. Nada aqui é serviço de terceiro: é o seu servidor, com o seu WireGuard.

```
server/
├── firewall/
│   ├── nftables.conf            ruleset de referência, completo e comentado
│   └── nftables.conf.tpl        template parametrizado usado por `desjanjador-server render`
├── provisioning/
│   ├── install-server.sh        instalador idempotente (e --uninstall)
│   ├── fio-monitor.sh           coletor de métricas local (sem agente externo)
│   └── README.md                este arquivo
└── systemd/
    ├── fio-firewall.service     aplica /etc/fio/nftables.conf no boot
    ├── fio-wg.service           sobe/derruba a interface WireGuard
    ├── fio-health.service       diagnóstico (`desjanjador-server health --json`)
    ├── fio-health.timer         a cada 5 min
    ├── fio-monitor.service      grava /var/lib/fio/metrics.json
    ├── fio-monitor.timer        a cada 1 min
    └── wg-quick@wg0.service.d/override.conf   (alternativa, opcional)
```

O binário `desjanjador-server` vive em `crates/fio-server-cli` e é instalado em
`/usr/local/bin/desjanjador-server` pelo `install-server.sh`.

---

## 1. Instalação (primeira vez)

Pré-requisitos: VPS/bare metal com IP público (ou port-forward de UDP), Debian
12+ ou Ubuntu 22.04+, acesso root por SSH, systemd.

```bash
# no repositório, na sua máquina, ou já no servidor via git/scp
sudo ./scripts/install-server.sh --endpoint 203.0.113.10:51820
```

O que ele faz, em ordem (tudo idempotente — pode rodar de novo sem medo):

1. confere root, distro e systemd;
2. instala `wireguard wireguard-tools nftables curl jq`;
3. grava `/etc/sysctl.d/99-fio.conf` com `net.ipv4.ip_forward = 1`
   (e `net.ipv6.conf.all.forwarding = 1`) e aplica com `sysctl --system`;
4. instala o binário (`--binary <arquivo>`, ou `desjanjador-server` já no `PATH`, ou
   compila com `cargo build --release -p fio-server-cli`);
5. cria `/etc/fio` (0700) com `server.toml`, `server.key` (0600) e `peers.json`;
   se já existir configuração, **preserva** (use `--force` para regerar);
6. valida com `desjanjador-server check` e aborta se houver problema;
7. renderiza `wg0.conf`, `nftables.conf`, `peers.nft` e instala
   `/etc/wireguard/wg0.conf` com permissão 0600;
8. aplica o firewall (`nft -f`);
9. instala e habilita as units (`fio-firewall`, `fio-wg`, timers) e as sobe;
10. imprime os próximos passos.

Flags úteis:

```bash
sudo ./scripts/install-server.sh --network 10.66.0.0/24 --interface wg0 --port 51820 \
     --ssh-port 22 --wan auto --dir /etc/fio --binary ./dist/desjanjador-server
sudo ./scripts/install-server.sh --no-monitor        # sem coletor de métricas
sudo ./scripts/install-server.sh --uninstall         # remove, preserva /etc/fio
sudo ./scripts/install-server.sh --uninstall --purge # remove tudo (apaga chaves!)
```

> **Firewall com `policy drop`:** o ruleset do desjanjador derruba toda entrada não
> liberada. As únicas portas abertas são SSH (com rate limit 10/min), WireGuard
> UDP e ICMP limitado. Se o servidor expõe outros serviços, edite
> `/etc/fio/nftables.conf` (ou o `[firewall]` do `server.toml`) **antes** de
> reiniciar.

---

## 2. Adicionar um amigo

```bash
# 1) cria o peer, aloca o próximo IP e imprime o perfil
sudo desjanjador-server peer add --dir /etc/fio --name "Fulano-PC" \
     --note "notebook do Fulano" --out /tmp/Fulano-PC.conf

# 2) aplica ao servidor (peer novo + firewall + wg sem derrubar o túnel)
sudo ./scripts/render-server-config.sh
```

O perfil `/tmp/Fulano-PC.conf` contém a **chave privada do amigo** — entregue por
canal privado (Signal, WireGuard/QR, cofre de senhas, pendrive) e apague depois:

```bash
shred -u /tmp/Fulano-PC.conf
```

IPs: o servidor fica no primeiro host da rede (`10.66.0.1`) e os amigos recebem
`10.66.0.2`, `10.66.0.3`, … Para fixar um IP:

```bash
sudo desjanjador-server peer add --dir /etc/fio --name "Sala-PC" --address 10.66.0.42
```

Conferir quem está cadastrado:

```bash
sudo desjanjador-server peer list --dir /etc/fio            # tabela
sudo desjanjador-server peer list --dir /etc/fio --all      # com os revogados
sudo desjanjador-server peer list --dir /etc/fio --json | jq .
```

A coluna `HANDSHAKE` só aparece preenchida em Linux com o `wg` instalado (lê
`wg show wg0 latest-handshakes`); no Windows a coluna fica `—`.

---

## 3. Revogar um amigo

```bash
sudo desjanjador-server peer revoke --dir /etc/fio --name "Fulano-PC"
sudo ./scripts/render-server-config.sh
```

- o registro **permanece** em `peers.json` com `revoked_unix` (auditoria);
- o `render` deixa de emitir o `[Peer]` no `wg0.conf` e o IP sai do set
  `peer_ips` do nftables — o tráfego dele passa a cair na regra
  `peer revogado ou desconhecido`;
- `peer export` de um peer revogado falha de propósito (exit code 68);
- revogação não "apaga" a chave: se a chave vazou, revogar já basta — o servidor
  não aceita mais handshake dela. Para voltar, crie um peer novo com outro nome.

Verificação rápida de que o peer saiu do ar:

```bash
sudo wg show wg0 latest-handshakes | grep "$(sudo desjanjador-server peer list --dir /etc/fio --json | jq -r '.peers[0].public_key')"
sudo nft list set inet fio peer_ips
```

---

## 4. Rotacionar chaves

**Situação A — a chave do servidor pode ter sido exposta** (backup vazado, disco
clonado, cópia indevida de `/etc/fio`):

```bash
sudo systemctl stop fio-wg
sudo desjanjador-server init --dir /etc/fio --force --endpoint <host:porta>   # nova chave
# todos os peers antigos continuam cadastrados, mas os perfis deles não valem mais
sudo desjanjador-server peer list --dir /etc/fio --all
# recrie cada amigo (novo par de chaves) e reentregue os perfis:
sudo desjanjador-server peer add --dir /etc/fio --name "Fulano-PC-2" --out /tmp/Fulano-PC-2.conf
sudo ./scripts/render-server-config.sh
```

> `init --force` **zera o `peers.json`** (o `--force` recria o cadastro). Se você
> quer preservar a lista, faça `cp /etc/fio/peers.json /root/peers.json.bak`
> e depois recadastre os amigos com o mesmo IP (`--address`), conferindo com
> `desjanjador-server check`.

**Situação B — só a chave de um amigo vazou:** revogue aquele peer e crie outro
(seção 3 + 2). Mais simples e não afeta os demais.

**Boa prática:** guarde `server.key` só no servidor; o `desjanjador-server` nunca imprime
essa chave. Backup de `/etc/fio` é backup de segredo — trate como tal (ou não
faça backup e recrie os peers).

---

## 5. Conferir logs e estado

```bash
systemctl status fio-wg fio-firewall --no-pager
journalctl -u fio-wg.service -n 50 --no-pager
journalctl -u fio-firewall.service -n 30 --no-pager
journalctl -u fio-health.service -n 40 --no-pager     # diagnóstico a cada 5 min
journalctl -u fio-health.service --since "1 hour ago" | grep '"ok"'

sudo desjanjador-server check  --dir /etc/fio     # config consistente? (exit != 0 = problema)
sudo desjanjador-server health --dir /etc/fio     # texto legível
sudo desjanjador-server health --dir /etc/fio --json | jq '.ok, .wireguard, .network'

sudo wg show wg0                 # CUIDADO: mostra a chave privada; evite em log
sudo wg show wg0 latest-handshakes
sudo wg show wg0 transfer
sudo nft list table inet fio
sudo nft list counters table inet fio      # tráfego por peer
cat /var/lib/fio/metrics.json | jq '.system, .wg'
```

Leitura de um `health` saudável: `ok: true`, `wg_interface` com a interface no ar,
`systemd_unit` = `active`, `udp_port` em escuta, `ip_forward` = 1, `masquerade`
presente e `disk` abaixo de 90%.

---

## 6. Testar latência e throughput

Sempre da máquina do amigo (cliente) para o servidor:

```bash
# 1) alcance básico do túnel (não do IP público): 10.66.0.1
ping -c 20 10.66.0.1

# 2) caminho físico, sem o túnel (compare os dois!)
mtr -rwzc 50 203.0.113.10

# 3) throughput dentro do túnel (servidor: apt-get install -y iperf3)
#    no servidor:      iperf3 -s
#    no cliente:       iperf3 -c 10.66.0.1 -t 20 -P 4
#    e o caminho puro:  iperf3 -c 203.0.113.10 -t 20 -P 4

# 4) MTU/PMTUD (se HTTP grande trava e ping pequeno passa)
ping -c 3 -M do -s 1372 10.66.0.1     # 1372 + 28 de IP/ICMP = 1400 (MTU 1420 - overhead)
```

### Sobre o RTT — leia antes de culpar o app

O desjanjador **não** cria um caminho: ele usa a rota física entre o seu PC e o servidor
do dono. Se o servidor está em outro país, **200–300 ms de RTT é o esperado** —
isso é a distância e o número de saltos, não o app. É por isso que o desjanjador é útil
para *selecionar* tráfego (ex.: só o Discord), e não para "deixar tudo rápido".

Como contextualizar um RTT alto:

| Medida | O que significa |
|---|---|
| `ping 10.66.0.1` ≈ `ping <IP público>` | o túnel não está adicionando latência; é a rota |
| `ping 10.66.0.1` >> `ping <IP público>` | algo local: MTU, NAT, CPU saturada, `policy drop` |
| jitter alto / perda no `mtr` | problema no provedor/salto intermediário |
| throughput baixo mas ping bom | limite de banda/CPU da VPS ou do uplink |

Ajustes que ajudam de verdade: escolher um servidor geograficamente próximo,
`MTU = 1420` (padrão) ou menos se o caminho tiver encapsulamento duplo, e
`PersistentKeepalive = 25` (já vem no perfil).

---

## 7. Desinstalação limpa

```bash
sudo ./scripts/install-server.sh --uninstall          # remove units/binário/firewall
sudo ./scripts/install-server.sh --uninstall --purge  # + /etc/fio, /var/lib/fio, sysctl
```

Ordem efetiva: `systemctl disable --now` das units → `wg-quick down` →
`nft delete table inet fio` → remoção das units e do binário → (com `--purge`)
remoção de `/etc/fio` (chaves!) e `/var/lib/fio`.

Sem `--purge`, as chaves ficam em `/etc/fio` e você pode reinstalar depois
mantendo os peers existentes.

---

## 8. Troubleshooting rápido

| Sintoma | Onde olhar |
|---|---|
| `fio-wg.service` não sobe | `journalctl -u fio-wg -n 50`; `wg-quick up wg0` na mão |
| Peer não faz handshake | `wg show wg0 latest-handshakes`; porta UDP liberada? NAT? perfil importado é do par certo? |
| Conecta mas não navega | `sysctl net.ipv4.ip_forward` = 1? `nft list chain inet fio postrouting` tem masquerade? |
| Conecta, NAVEGA, mas o app não | o perfil é full tunnel; o roteamento seletivo é do lado do app |
| Rota não aplicada no cliente | app precisa reiniciar a sessão após importar perfil |
| Revogação não "pega" | faltou `render` + reload (`./scripts/render-server-config.sh`) |
| `check` falha | leia a mensagem; os casos comuns são IP duplicado e chave pública trocada |
| Disco cheio | `desjanjador-server health` acusa; limpe `journalctl --vacuum-size=200M` |
| SSH caiu depois do firewall | acesse pelo console da VPS e libere a porta em `/etc/fio/nftables.conf` |

Mais detalhes de instalação do lado Windows: `docs/INSTALLATION.md`.
