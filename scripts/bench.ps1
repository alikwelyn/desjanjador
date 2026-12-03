# Medições de referência do desjanjador (executadas localmente ou no CI).
#
# Não inventa números: cada métrica vem de uma execução real ou é marcada como
# "indisponível". Requer binários release já construídos.
#
# Uso: ./scripts/bench.ps1 -Runs 5 -Out reports/bench.json

[CmdletBinding()]
param(
    [int]$Runs = 5,
    [string]$Out = 'reports/bench.json',
    [string]$PingHost = '1.1.1.1',
    [string]$RelayHost = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

$metrics = New-Object System.Collections.ArrayList
$notes = New-Object System.Collections.ArrayList

function Add-Metric([string]$Name, $Value, [string]$Unit, [string]$Target, [string]$Detail = '') {
    $ok = $false
    if ($null -ne $Value -and "$Value" -ne '') { $ok = $true }
    [void]$metrics.Add([ordered]@{
        name   = $Name
        value  = $Value
        unit   = $Unit
        target = $Target
        ok     = $ok
        detail = $Detail
    })
}

function Get-Percentile([double[]]$Values, [double]$P) {
    if ($Values.Count -eq 0) { return $null }
    $sorted = $Values | Sort-Object
    $idx = [math]::Ceiling(($P / 100.0) * $sorted.Count) - 1
    if ($idx -lt 0) { $idx = 0 }
    if ($idx -ge $sorted.Count) { $idx = $sorted.Count - 1 }
    return $sorted[$idx]
}

# --- Tamanho dos binários -------------------------------------------------
$exes = @{
    'desjanjador.exe'         = 'target\release\desjanjador.exe'
    'desjanjador-service.exe'  = 'target\release\desjanjador-service.exe'
    'desjanjador-server.exe'  = 'target\release\desjanjador-server.exe'
}
foreach ($k in $exes.Keys) {
    $p = $exes[$k]
    if (Test-Path $p) {
        $mb = [math]::Round((Get-Item $p).Length / 1MB, 2)
        Add-Metric "tamanho_$k" $mb 'MB' 'desjanjador.exe <= 5 MB' $p
    } else {
        Add-Metric "tamanho_$k" $null 'MB' 'desjanjador.exe <= 5 MB' 'binário não construído'
    }
}

# --- Selftest do serviço (motor mock, sem admin) ---------------------------
$svc = 'target\release\desjanjador-service.exe'
if ((Test-Path $svc) -and $env:DESJANJADOR_DATA_DIR) {
    $elapsed = @()
    $peakWs = @()
    for ($i = 0; $i -lt $Runs; $i++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $proc = Start-Process -FilePath $svc -ArgumentList @('--selftest', '--engine', 'mock', '--dry-run') `
            -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $env:TEMP "fio-selftest-$i.json")
        $peak = 0
        while (-not $proc.HasExited) {
            try {
                $proc.Refresh()
                if ($proc.WorkingSet64 -gt $peak) { $peak = $proc.WorkingSet64 }
            } catch { }
            Start-Sleep -Milliseconds 10
        }
        $proc.WaitForExit()
        $sw.Stop()
        $elapsed += $sw.Elapsed.TotalMilliseconds
        $peakWs += ($peak / 1MB)
        if ($proc.ExitCode -ne 0) {
            [void]$notes.Add("selftest retornou $($proc.ExitCode) na execução $i")
        }
    }
    $p95 = Get-Percentile $elapsed 95
    Add-Metric 'selftest_p95_ms' ([math]::Round($p95, 1)) 'ms' 'quanto menor melhor' "ciclo completo connect/disconnect em motor mock, $Runs execuções"
    Add-Metric 'servico_pico_working_set_mb' ([math]::Round(($peakWs | Measure-Object -Maximum).Maximum, 2)) 'MB' '<= 25 MB' 'pico do processo do serviço durante o selftest'
} else {
    Add-Metric 'selftest_p95_ms' $null 'ms' '—' 'defina DESJANJADOR_DATA_DIR e construa release para medir'
}

# --- Latência local de rede (ICMP) ---------------------------------------
function Measure-Ping([string]$Target) {
    try {
        $p = Test-Connection -ComputerName $Target -Count 15 -ErrorAction Stop
        # PS 7.4+ devolve objeto com `Latency`; PS5 devolve `ResponseTime`; o
        # PingReply cru tem `RoundtripTime`. Cobrimos os três sem inventar valor.
        $times = $p | ForEach-Object {
            if ($_.PSObject.Properties["Latency"]) { [double]$_.Latency }
            elseif ($_.PSObject.Properties["ResponseTime"]) { [double]$_.ResponseTime }
            elseif ($_.PSObject.Properties["Reply"]) { [double]$_.Reply.RoundtripTime }
            else { [double]$_.RoundtripTime }
        }
        return @{
            avg  = [math]::Round(($times | Measure-Object -Average).Average, 1)
            p95  = [math]::Round((Get-Percentile $times 95), 1)
            loss = [math]::Round(100.0 * (15 - $times.Count) / 15.0, 1)
        }
    } catch { return $null }
}

$ping = Measure-Ping $PingHost
if ($ping) {
    Add-Metric 'rtt_medio_internet_ms' $ping.avg 'ms' 'somente referência' "ICMP para $PingHost"
    Add-Metric 'rtt_p95_internet_ms' $ping.p95 'ms' 'somente referência' "ICMP para $PingHost"
    Add-Metric 'perda_pacotes_internet_pct' $ping.loss '%' '<= 1%' "ICMP para $PingHost"
} else {
    Add-Metric 'rtt_medio_internet_ms' $null 'ms' '—' 'ICMP indisponível'
}

if ($RelayHost) {
    $relay = Measure-Ping $RelayHost
    if ($relay) {
        Add-Metric 'rtt_medio_relay_ms' $relay.avg 'ms' 'depende da rota física' "ICMP para o bare metal ($RelayHost)"
        Add-Metric 'rtt_p95_relay_ms' $relay.p95 'ms' 'depende da rota física' "ICMP para o bare metal ($RelayHost)"
    }
}

# --- Memória e CPU em repouso (processo do serviço conectado via mock) ----
$report = [ordered]@{
    schema        = 1
    generated_at  = (Get-Date).ToUniversalTime().ToString('o')
    machine       = [ordered]@{
        os     = (Get-CimInstance Win32_OperatingSystem).Caption
        build  = (Get-CimInstance Win32_OperatingSystem).BuildNumber
        cpu    = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
        ram_mb = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1MB)
    }
    runs          = $Runs
    metrics       = $metrics
    notes         = $notes
}

$outDir = Split-Path $Out -Parent
if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
$report | ConvertTo-Json -Depth 8 | Set-Content -Path $Out -Encoding UTF8

Write-Host "=== desjanjador · benchmark ==="
foreach ($m in $metrics) {
    "{0,-32} {1,10} {2,-4} meta: {3}" -f $m.name, $m.value, $m.unit, $m.target
}
Write-Host "relatório: $Out"
