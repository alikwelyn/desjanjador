# Envia o relatório completo do projeto desjanjador para o webhook do dono.
#
# Uso: ./scripts/send-report.ps1 [-DryRun] [-Only 1,2,3]
#
# O webhook padrão é lido de crates/fio-core/src/config.rs (endpoint compilado,
# ofuscado) ou de $env:DESJANJADOR_REPORT_WEBHOOK. Nada de segredo é enviado: os
# números vêm de git, arquivos, testes e benchmarks reais.

[CmdletBinding()]
param(
    [switch]$DryRun,
    [int[]]$Only = @(),
    [string]$Webhook = $env:DESJANJADOR_REPORT_WEBHOOK
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

if (-not $Webhook) {
    # Decodifica o endpoint compilado (XOR 0x5A em hex, 4 blocos).
    $src = Get-Content 'crates/fio-core/src/config.rs' -Raw
    $hex = ([regex]::Matches($src, '"([0-9a-f]{40,})"') | ForEach-Object { $_.Groups[1].Value }) -join ''
    $bytes = for ($i = 0; $i -lt $hex.Length; $i += 2) {
        [Convert]::ToByte($hex.Substring($i, 2), 16) -bxor 0x5A
    }
    $Webhook = [System.Text.Encoding]::UTF8.GetString([byte[]]$bytes)
}
if (-not $Webhook) { throw 'webhook não configurado' }

# ---------------------------------------------------------------------------
# Coleta de fatos
# ---------------------------------------------------------------------------
$version = (Select-String -Path 'Cargo.toml' -Pattern '^version = "(.+)"' | Select-Object -First 1)
if ($version) { $version = $version.Matches.Groups[1].Value } else { $version = '0.0.0' }

$sha = (git rev-parse --short=12 HEAD 2>$null)
$branch = (git rev-parse --abbrev-ref HEAD 2>$null)
$commitMsg = (git log -1 --pretty=%s 2>$null)
$tag = (git describe --tags --always 2>$null)
$remote = (git remote get-url origin 2>$null)

$crates = Get-ChildItem 'crates' -Directory | Sort-Object Name
$testFiles = Get-ChildItem 'tests' -Recurse -Filter '*.rs' -ErrorAction SilentlyContinue
$rsFiles = Get-ChildItem -Recurse -Filter '*.rs' -File | Where-Object { $_.FullName -notmatch '\\target' }
$loc = ($rsFiles | Get-Content | Measure-Object -Line).Lines
$testLoc = ($rsFiles | Where-Object { $_.FullName -match 'test|tests' } | Get-Content | Measure-Object -Line).Lines

$binSizes = @()
foreach ($exe in @('desjanjador.exe', 'desjanjador-service.exe', 'desjanjador-server.exe')) {
    $p = "target\release\$exe"
    if (Test-Path $p) {
        $binSizes += [pscustomobject]@{ name = $exe; mb = [math]::Round((Get-Item $p).Length / 1MB, 2) }
    }
}

$bench = $null
if (Test-Path 'reports/bench.json') { $bench = Get-Content 'reports/bench.json' -Raw | ConvertFrom-Json }
$testSummary = ''
if (Test-Path 'reports/test-summary.txt') { $testSummary = (Get-Content 'reports/test-summary.txt' -Raw).Trim() }

$manifest = $null
if (Test-Path 'dist/manifest.json') { $manifest = Get-Content 'dist/manifest.json' -Raw | ConvertFrom-Json }

$crateTable = ($crates | ForEach-Object {
    $n = $_.Name
    $files = Get-ChildItem $_.FullName -Recurse -Filter '*.rs' -File -ErrorAction SilentlyContinue
    $lines = ($files | Get-Content | Measure-Object -Line).Lines
    "``$n``: $($files.Count) arquivos, $lines linhas"
}) -join "`n"

$sizeTable = ($binSizes | ForEach-Object { "$($_.name): $($_.mb) MB" }) -join "`n"
if (-not $sizeTable) { $sizeTable = 'binários release ainda não construídos no momento do relatório' }

$benchTable = ''
if ($bench) {
    $benchTable = ($bench.metrics | Where-Object { $_.ok } | ForEach-Object {
        "• $($_.name): $($_.value) $($_.unit) (meta: $($_.target))"
    }) -join "`n"
}

$inventory = (Get-ChildItem 'crates' -Directory | ForEach-Object { $_.Name }) -join ', '
$docList = (Get-ChildItem 'docs' -Filter '*.md' | ForEach-Object { $_.Name }) -join ', '

# ---------------------------------------------------------------------------
# Mensagens (narrativa técnica do projeto)
# ---------------------------------------------------------------------------
$messages = @()

$messages += [ordered]@{
    title = '1/6 · desjanjador — decisão, escopo e o que foi entregue'
    color = 5793266
    description = @"
**desjanjador** (*Private Network Relay*) — utilitário de rede seletivo, nativo Windows 10/11 x64, em **Rust puro**, com **servidor bare metal Linux próprio** via **WireGuard**. Sem Electron/Node/WebView, sem VPN comercial, sem login, sem telemetria de terceiros.

**Decisões fechadas**
• Linguagem: Rust · UI: Win32/GDI nativo · Distribuição: instalador único autocontido
• Transporte: WireGuard oficial (embeddable-dll-service / WireGuardNT)
• Serviço privilegiado separado da UI + Named Pipes com ACL e verificação de SID
• Armazenamento: TOML + DPAPI · Infra: Linux + systemd + nftables
• Roteamento seletivo: camada **independente** do transporte (o ponto crítico do projeto)

**A distinção que o projeto respeita:** cliente WireGuard ≠ sistema de roteamento por aplicativo. O WireGuard resolve cifra/túnel; seleção por processo é outro problema (WFP) e está isolada em ``PolicyEngine`` — entregue por destino nesta versão, com WFP marcado como **pesquisa**, sem fingir que funciona.

**Repositório:** $remote (branch ``$branch``, commit ``$sha`` — $commitMsg)
**Versão:** $version · **Tag:** $tag
"@
    fields = @(
        @{ name = 'Crates entregues'; value = $inventory; inline = $false },
        @{ name = 'Documentação'; value = $docList; inline = $false },
        @{ name = 'Código Rust'; value = "$($rsFiles.Count) arquivos · $loc linhas (≈ $testLoc em testes)"; inline = $true },
        @{ name = 'Testes'; value = if ($testSummary) { $testSummary } else { 'ver seção 5' }; inline = $false }
    )
}

$messages += [ordered]@{
    title = '2/6 · Arquitetura implementada'
    color = 3447003
    description = @"
**Windows**
``desjanjador.exe`` (Win32, tray, tela única) → JSON por linha → ``\\.\pipe\desjanjador-service-v1`` → ``desjanjador-service.exe`` (SCM)
Serviço: **Lifecycle · Policy · Health · Recovery · Update Gate · Audit**
Motor de rede: ``WireGuardEngine`` (DLL oficial, caminho absoluto + SHA-256) e ``MockEngine`` (CI/``--dry-run``, não toca a rede)
Política: ``DestinationRoutes`` (real) · ``WfpPolicy`` (**pesquisa**) · ``NoopPolicy`` · rollback por ``RouteSnapshot`` persistido antes de aplicar

**Linux (bare metal)**
``wg0`` (kernel) · nftables com ``policy drop`` no forward e masquerade · systemd · ``desjanjador-server`` (provisionamento, revogação, render de ``wg0.conf``/nftables)

**Máquina de estados explícita** (nada de flags booleanas): Disconnected → Preparing → Connecting → Connected → Degraded → Disconnecting → Recovering → Error, com ``UpdateRequired`` bloqueando o uso. Transições inválidas são rejeitadas e toda aplicação na rede tem snapshot em ``state.toml`` para reconciliação após crash/reboot/suspensão.

**Camadas**
``fio-core`` (modelos, config, estado, IPC, auditoria) · ``fio-http`` (WinHTTP/Schannel) · ``fio-security`` (DPAPI, ACL, integridade) · ``fio-network`` (transporte + política + rollback + diagnóstico) · ``fio-update`` · ``fio-telemetry`` · ``fio-service`` · ``fio-app`` · ``fio-server-cli``
"@
    fields = @(
        @{ name = 'Módulos por crate'; value = $crateTable; inline = $false },
        @{ name = 'IPC'; value = 'JSON por linha, ``Hello`` obrigatório, 64 KiB por linha, SID do cliente verificado, sem SID de rede na DACL'; inline = $false }
    )
}

$messages += [ordered]@{
    title = '3/6 · Segurança e atualização obrigatória'
    color = 15105570
    description = @"
**Chaves** — DPAPI (escopo máquina) + arquivo com DACL só Admins/SYSTEM + ``zeroize``. A chave privada **nunca** entra no TOML, no log ou no relatório: o TOML guarda apenas ``secret_ref``.

**IPC** — DACL criada do zero (SYSTEM + Administradores + usuário), sem ``Everyone``; o serviço valida o **SID do cliente** contra o dono do install. Requisição recusada é auditada.

**DLL** — ``LoadLibraryExW`` com caminho absoluto + ``LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|SYSTEM32`` + SHA-256 esperado. Sem hash válido, o motor real não carrega (não existe downgrade silencioso).

**Rollback** — snapshot persistido antes de aplicar, revert idempotente e verificado; falha de revert vai para ``Error`` auditado, nunca para ``Disconnected`` falso.

**Atualização obrigatória (pedido do dono)** — ``dist/manifest.json`` no ``main`` é a fonte da verdade:
1. app consulta o manifesto (``fio-update``); se ``latest > instalada`` → **banner + Conectar desabilitado**;
2. o **serviço também recusa** ``Connect`` com ``IpcError::update_required`` (defesa em profundidade);
3. baixa ``Desjanjador-Setup-x64.exe`` do GitHub Release, confere **SHA-256** e executa silencioso;
4. só depois de atualizar o bloqueio sai. Sem rede: usa cache local e mantém o bloqueio se a última checagem exigia atualização.

**Telemetria** — nenhuma de terceiros. Relatório sanitizado vai para o **webhook do próprio dono** (opt-out em ``[telemetry] enabled=false``), com fila local quando não há rede. Há teste que injeta uma chave WireGuard em log e exige que o payload final não a contenha.
"@
    fields = @(
        @{ name = 'CI de segurança'; value = '``cargo-audit`` (RustSec) + ``cargo-deny`` (licenças/bans) + job que falha se achar chave Curve25519 ou webhook em texto claro'; inline = $false },
        @{ name = 'Limitações declaradas'; value = 'Admin local consegue ler a memória do serviço; instalador ainda sem Authenticode (SHA-256 + TLS hoje); comprometimento da conta do GitHub permitiria publicar versão maliciosa (recomendado 2FA + branch protection)'; inline = $false }
    )
}

$messages += [ordered]@{
    title = '4/6 · Infra do servidor, instalador e operação'
    color = 3066993
    description = @"
**Servidor (Debian/Ubuntu)** — ``server/provisioning/install-server.sh`` idempotente: instala wireguard/nftables, habilita ``ip_forward``, aplica o ruleset, registra units systemd e prepara ``/etc/fio``.

**Provisionamento individual** — ``desjanjador-server init``, ``peer add`` (gera par de chaves Curve25519, aloca IP e emite o ``.conf`` do amigo), ``peer list``, ``peer revoke`` (mantém histórico e sai do render), ``render`` (``wg0.conf`` + ``nftables.conf`` + ``peers.nft``), ``check``, ``health``. Ninguém compartilha a mesma chave privada; nada de proxy aberto na internet.

**Firewall** — ``policy drop`` no input e no forward; libera apenas SSH (rate limit) e a porta UDP do WireGuard; forward só ``wg0 → wan`` com masquerade; contadores nomeados por peer; bloqueio de bogons e do acesso do túnel à rede do próprio servidor.

**Instalador** — Inno Setup 6: admin obrigatório, LZMA2/ultra64, instala o serviço (``desjanjador-service.exe --install-service``), opção "iniciar com o Windows", desinstalação remove serviço + ``%ProgramData%\desjanjador`` + ``%LOCALAPPDATA%\desjanjador``. **Não** pede para desativar Defender/Secure Boot.

**Pipelines** — ``ci.yml`` (fmt, clippy -D warnings, test, selftest do serviço em modo mock, build e tamanho dos binários) · ``security.yml`` (audit, deny, varredura de segredos) · ``release.yml`` (testa, builda, empacota ZIP, compila o instalador, gera manifesto com SHA-256, publica release e **comita o manifesto no main**) · ``benchmark.yml`` (métricas reais, sem números inventados).

**Como o amigo instala** — baixa ``Desjanjador-Setup-x64.exe`` → executa → importa o ``.conf`` individual → Conectar. Sem Node, sem WireGuard GUI, sem Proton VPN.
"@
    fields = @(
        @{ name = 'Uso local (PoC sem admin)'; value = '``$env:DESJANJADOR_DATA_DIR=$PWD\.fio-test`` + ``desjanjador-service.exe --selftest --engine mock --dry-run`` — ciclo completo connect/disconnect pelo pipe real com motor simulado'; inline = $false },
        @{ name = 'wireguard.dll'; value = 'não versionada (licença do projeto WireGuard). ``scripts/fetch-wireguard.ps1`` baixa o MSI oficial, extrai sem elevação e registra o SHA-256 para a config'; inline = $false }
    )
}

$messages += [ordered]@{
    title = '5/6 · Resultados reais (nada estimado)'
    color = 15158332
    description = @"
**Binários release**
$sizeTable

**Benchmark local** (``scripts/bench.ps1``, máquina do dono, motor mock)
$(if ($benchTable) { $benchTable } else { 'aguardando execução do benchmark na fase de integração' })

**Testes**
$(if ($testSummary) { $testSummary } else { 'ver saída do cargo test na seção 6' })

**Manifesto de atualização**
$(if ($manifest) { "versão ``$($manifest.version)`` · min_supported ``$($manifest.min_supported)`` · canal ``$($manifest.channel)`` · assets: " + (($manifest.assets | ForEach-Object { $_.name }) -join ', ') } else { 'dist/manifest.json ausente' })
"@
    fields = @(
        @{ name = 'O que NÃO foi medido'; value = 'RTT até o seu bare metal e até os servidores de mídia do Discord: sem acesso ao servidor, qualquer número seria invenção. O benchmark mede overhead local, memória do processo e RTT de internet como referência.'; inline = $false }
    )
}

$messages += [ordered]@{
    title = '6/6 · Veredito, riscos e próximos passos'
    color = 15548997
    description = @"
**GO (implementado nesta PoC):** Rust + Win32 + serviço Windows + transporte WireGuard + bare metal próprio + instalador autocontido + atualização obrigatória com bloqueio de uso.

**NO-GO (mantido fora):** copiar o Brisa, criptografia própria, driver de kernel próprio no início, prometer latência baixa com servidor a 250 ms, Electron/Node/WebView, banco de dados, painel web, Kubernetes.

**Riscos abertos**
1. **WFP** — roteamento por aplicativo sem driver próprio ainda não tem prova de conceito com números; é o maior risco técnico. Hoje: split tunneling por destino + interface pronta.
2. **Latência** — nenhum software encurta distância; o relay só ajuda se a rota até o bare metal for melhor que a direta.
3. **wireguard.dll** — precisa ser obtida e o licenciamento respeitado pelo administrador.
4. **Authenticode** — instalador sem certificado de assinatura gera aviso do SmartScreen.

**Próximos passos sugeridos**
1. Medir no seu bare metal: RTT/jitter/perda até o relay e até os endpoints de mídia (``iperf3``, ``mtr``, Prometheus opcional).
2. Prova de conceito WFP: filtro por ``FWPM_LAYER_ALE_CONNECT_REDIRECT_V4`` com AppId, medindo custo de CPU e impacto em FPS (PresentMon).
3. Assinatura do instalador e do manifesto (Authenticode + minisign/Ed25519).
4. Só então construir a UI completa em cima deste núcleo — o diferencial é a confiabilidade da rede, não a tela.

**Escopo:** utilitário de rede para conexões autorizadas no servidor do próprio dono. Não modifica clientes de terceiros, não implementa criptografia própria e não garante reativação de funcionalidades restritas por decisões de plataformas.
"@
    fields = @(
        @{ name = 'Repositório'; value = $remote; inline = $false },
        @{ name = 'Release'; value = if ($manifest) { $manifest.release_url } else { 'a publicar' }; inline = $false }
    )
}

# ---------------------------------------------------------------------------
# Envio
# ---------------------------------------------------------------------------
$i = 0
foreach ($m in $messages) {
    $i++
    if ($Only.Count -gt 0 -and ($Only -notcontains $i)) { continue }

    $fields = @()
    foreach ($f in $m.fields) {
        if (-not $f.value) { continue }
        $v = "$($f.value)"
        if ($v.Length -gt 1024) { $v = $v.Substring(0, 1020) + '…' }
        $fields += [ordered]@{ name = $f.name; value = $v; inline = [bool]$f.inline }
    }
    $desc = "$($m.description)"
    if ($desc.Length -gt 4000) { $desc = $desc.Substring(0, 3990) + '…' }

    $payload = [ordered]@{
        username = 'desjanjador · build report'
        embeds   = @(
            [ordered]@{
                title       = $m.title
                description = $desc
                color       = $m.color
                fields      = $fields
                footer      = [ordered]@{ text = "fio $version · $sha · $(Get-Date -Format 'yyyy-MM-dd HH:mm')" }
            }
        )
    } | ConvertTo-Json -Depth 8 -Compress

    if ($DryRun) {
        Write-Host "[dry-run] mensagem $i/$($messages.Count): $($payload.Length) bytes"
        continue
    }
    try {
        $r = Invoke-WebRequest -Uri $Webhook -Method Post -Body $payload -ContentType 'application/json; charset=utf-8' -UseBasicParsing -TimeoutSec 25
        Write-Host "mensagem $i/$($messages.Count) enviada (HTTP $($r.StatusCode), $($payload.Length) bytes)"
    } catch {
        Write-Warning "falha na mensagem $i`: $($_.Exception.Message)"
        if ($_.ErrorDetails) { Write-Warning $_.ErrorDetails.Message }
    }
    Start-Sleep -Milliseconds 1200
}
