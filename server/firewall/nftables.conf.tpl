#!/usr/sbin/nft -f
# =============================================================================
# desjanjador — TEMPLATE do firewall (nftables) do bare metal
# =============================================================================
# Este arquivo NÃO é carregado pelo nft diretamente: os marcadores abaixo são
# substituídos por `desjanjador-server render`, que grava `nftables.conf` e `peers.nft`
# ao lado do `server.toml`. O binário embute este template, então o `render`
# funciona em qualquer diretório, sem precisar do repositório por perto.
#
# Marcadores (nome em maiúsculas entre dois underscores):
#   IFACE          interface do túnel                  (ex.: wg0)
#   NET            rede do túnel em CIDR               (ex.: 10.66.0.0/24)
#   WG_PORT        porta UDP do WireGuard              (ex.: 51820)
#   SSH_PORT       porta de administração SSH          (ex.: 22)
#   WAN            interface de saída para a internet  (ex.: eth0)
#   PEERS          IPs dos peers ativos, separados por ", "  (lista gerada)
#   PEER_COUNTERS  uma regra de contador nomeado por peer ativo
#
# Fluxo de uso (Debian/Ubuntu):
#   desjanjador-server render --dir /etc/fio           # gera nftables.conf + peers.nft
#   nft -f /etc/fio/nftables.conf              # aplica em tempo real
#   systemctl restart fio-firewall.service     # ou deixe a unit aplicar
#
# Validado com nftables >= 0.9.8 (Debian 11/12, Ubuntu 22.04/24.04).
#
# AVISOS IMPORTANTES — leia antes de aplicar
# -----------------------------------------------------------------------------
# 1. Só mexemos na tabela `inet fio`. Não usamos `flush ruleset`, então regras
#    de Docker, Tailscale, fail2ban etc. continuam intactas.
# 2. `policy drop` na chain `input` DERRUBA tudo que não casar com uma regra
#    de `accept` daqui. Se o servidor roda outros serviços (HTTP, rsync,
#    mosh, Prometheus...), libere as portas nesta tabela ANTES de aplicar.
# 3. É necessário `net.ipv4.ip_forward=1` (ver /etc/sysctl.d/99-fio.conf),
#    senão o tráfego dos peers não sai para a internet.
# 4. Se o servidor está atrás de NAT/roteador doméstico, veja a nota sobre o
#    conjunto `bogons` e o DHCP na chain `input`.
# =============================================================================

# Idiomas de recarga do nftables: declara a tabela (cria se não existir),
# apaga e recria. Isso deixa `nft -f` idempotente sem `flush ruleset`.
table inet fio
delete table inet fio

table inet fio {
	# =========================================================================
	# Conjuntos
	# =========================================================================
	# IPs com permissão de usar o túnel. Fonte: peers.json (apenas ativos).
	set peer_ips {
		type ipv4_addr
		comment "peers ativos do desjanjador (gerado por desjanjador-server render)"
		elements = { __PEERS__ }
	}

	# Faixas que nunca devem chegar da internet (RFC 1918, link-local,
	# CGNAT, multicast, documentação...). Usado no bloqueio de entrada da WAN.
	# ATENÇÃO: se a sua WAN é privada (servidor atrás de roteador doméstico),
	# remova as faixas privadas daqui ou deixe a regra que usa este conjunto
	# comentada.
	set bogons {
		type ipv4_addr
		flags interval
		comment "faixas que nao devem vir da internet"
		elements = {
			0.0.0.0/8,
			10.0.0.0/8,
			100.64.0.0/10,
			127.0.0.0/8,
			169.254.0.0/16,
			172.16.0.0/12,
			192.0.0.0/24,
			192.0.2.0/24,
			192.168.0.0/16,
			198.18.0.0/15,
			198.51.100.0/24,
			203.0.113.0/24,
			224.0.0.0/4,
			240.0.0.0/4
		}
	}

	# Redes internas do servidor que os peers NÃO devem alcançar.
	# Ajuste para a sua LAN. A rede do túnel fica de fora de propósito.
	set server_lans {
		type ipv4_addr
		flags interval
		comment "LAN do servidor: bloqueada para os peers"
		elements = {
			192.168.0.0/16,
			172.16.0.0/12
		}
	}

	# =========================================================================
	# INPUT — o que pode entrar no servidor
	# =========================================================================
	chain input {
		type filter hook input priority filter; policy drop;

		# Loopback sempre passa (o systemd-resolved e o próprio wg-quick usam).
		iifname "lo" counter accept

		# Retorno das conexões que o servidor abriu (ssh, dns, updates...).
		ct state established,related counter accept
		# Pacotes em estado inválido (fora de qualquer conexão) são descartados.
		ct state invalid counter drop

		# Bloqueio de origem falsificada na WAN (bogons).
		# Deixe comentado se o servidor está atrás de NAT com WAN privada:
		# a regra derrubaria também a sua própria LAN.
		# iifname "__WAN__" ip saddr @bogons counter drop comment "bogons na WAN"

		# SSH: até 10 novas conexões por minuto (burst de 10).
		# O `limit` do nftables é global; para limitar por IP use `meter` (ver
		# comentário no fim do arquivo). O segundo drop só conta o excedente.
		tcp dport __SSH_PORT__ ct state new limit rate 10/minute burst 10 packets counter accept comment "SSH (rate limit 10/min)"
		tcp dport __SSH_PORT__ ct state new counter drop comment "SSH acima do limite"

		# WireGuard: a única porta UDP que precisa ficar aberta de verdade.
		udp dport __WG_PORT__ counter accept comment "WireGuard"

		# Cliente DHCP (só se o IP do servidor vem por DHCP). Inofensivo se não.
		iifname "__WAN__" udp sport 67 udp dport 68 counter accept comment "DHCP cliente IPv4"
		iifname "__WAN__" udp sport 547 udp dport 546 counter accept comment "DHCPv6 cliente"

		# ICMP limitado: necessário para MTU/rota funcionarem (PMTUD).
		ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } counter accept comment "ICMPv4 de controle"
		ip protocol icmp icmp type echo-request limit rate 5/second burst 10 packets counter accept comment "ping limitado"
		ip6 nexthdr icmpv6 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } counter accept comment "ICMPv6 essencial"

		# DNS servido aos peers pelo próprio servidor (endereço do túnel, porta 53).
		# Se você não sobe um resolver aqui, comente as duas regras.
		iifname "__IFACE__" udp dport 53 counter accept comment "DNS dos peers (UDP)"
		iifname "__IFACE__" tcp dport 53 counter accept comment "DNS dos peers (TCP)"

		# Todo o resto é drop (policy acima). Não adicione `accept` sem pensar.
	}

	# =========================================================================
	# FORWARD — tráfego dos peers atravessando o servidor
	# =========================================================================
	chain forward {
		type filter hook forward priority filter; policy drop;

		# Retorno das conexões estabelecidas (peer <-> internet) e RELATED.
		ct state established,related counter accept
		ct state invalid counter drop

		# Anti-spoofing: pacote vindo do túnel só pode ter origem na rede do
		# túnel. Qualquer outra origem é forjada e morre aqui.
		iifname "__IFACE__" ip saddr != __NET__ counter drop comment "anti-spoofing: origem fora do tunel"

		# Peers revogados: o IP não está mais em peer_ips, então morre aqui.
		iifname "__IFACE__" ip saddr != @peer_ips counter drop comment "peer revogado ou desconhecido"

		# Peer <-> peer pelo servidor: bloqueado por padrão. Comente para
		# permitir que os amigos se falem diretamente pelo túnel.
		iifname "__IFACE__" oifname "__IFACE__" counter drop comment "peer <-> peer"

		# O túnel NÃO alcança a LAN do servidor (só a internet). Ajuste o
		# conjunto server_lans se você quiser liberar algo específico.
		iifname "__IFACE__" ip daddr @server_lans counter drop comment "tunel -> LAN do servidor"

		# Contadores nomeados, um por peer ativo (diagnóstico de tráfego por
		# amigo: `nft list counters table inet fio`).
__PEER_COUNTERS__

		# Saída dos peers para a internet, exclusivamente pela interface WAN.
		iifname "__IFACE__" oifname "__WAN__" counter accept comment "tunel -> internet"

		# Qualquer outro forward é drop (policy acima).
	}

	# =========================================================================
	# POSTROUTING — NAT para os pacotes dos peers saírem com o IP do servidor
	# =========================================================================
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;

		# masquerade: usa o IP da WAN automaticamente. Preferível quando o IP
		# público pode mudar (DHCP do provedor, IPv6 com prefixo dinâmico).
		iifname "__IFACE__" oifname "__WAN__" masquerade comment "SNAT dos peers para a WAN"

		# Alternativa com IP fixo (comente a linha acima e descomente esta,
		# trocando pelo IP público real do servidor):
		# iifname "__IFACE__" oifname "__WAN__" snat to 198.51.100.7 comment "SNAT fixo"
	}

	# =========================================================================
	# Coleta de métricas (opcional): contadores por peer acima permitem
	# `nft list counters table inet fio` e o `desjanjador-server health` já lê o wg.
	# =========================================================================
}

# =============================================================================
# NOTAS DE OPERAÇÃO
# =============================================================================
# * Aplicar:            nft -f /etc/fio/nftables.conf
# * Conferir:           nft list table inet fio
# * Descartar tudo:     nft delete table inet fio
# * Persistir no boot:  systemctl enable --now fio-firewall.service
#                       (unit em server/systemd/fio-firewall.service, que
#                        roda `nft -f /etc/fio/nftables.conf`)
#
# * Rate limit de SSH por IP (em vez de global): troque a regra de SSH por
#     meter ssh_per_ip { ip saddr limit rate 10/minute burst 10 } \
#       tcp dport __SSH_PORT__ ct state new meter ssh_per_ip counter accept
#   (nftables >= 0.9.7 usa `meter`; versões mais novas preferem `set ... flags dynamic`).
#
# * Se você usa Docker no mesmo host: o Docker adiciona chains próprias em
#   `table ip nat`/`inet filter`. Nossa tabela não as apaga, mas o
#   `policy drop` do FORWARD pode bloquear containers que precisem de forward.
#
# * Depois de qualquer mudança em peers, rode `desjanjador-server render` e
#   `nft -f /etc/fio/nftables.conf` de novo; os contadores são recriados.
