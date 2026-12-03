# Gera o ICO do símbolo quadrado da parte inferior do logo.png.

[CmdletBinding()]
param(
    [string]$Out = 'installer/resources/fio.ico',
    [int[]]$Sizes = @(16, 24, 32, 48, 64, 128, 256)
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$root = Split-Path $PSScriptRoot -Parent
Set-Location -LiteralPath $root
$outDir = Split-Path $Out -Parent
if (-not $outDir) { $outDir = '.' }
New-Item -ItemType Directory -Path $outDir -Force | Out-Null

$logo = [System.Drawing.Image]::FromFile((Join-Path $root 'logo.png'))
$source = [System.Drawing.Rectangle]::new(338, 561, 574, 587)

function New-Frame([int]$Size) {
    $bmp = [System.Drawing.Bitmap]::new($Size, $Size)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $path = [System.Drawing.Drawing2D.GraphicsPath]::new()
    $ms = [IO.MemoryStream]::new()
    try {
        $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $diameter = [float]($Size * 0.42)
        $edge = $Size - $diameter
        $path.AddArc(0, 0, $diameter, $diameter, 180, 90)
        $path.AddArc($edge, 0, $diameter, $diameter, 270, 90)
        $path.AddArc($edge, $edge, $diameter, $diameter, 0, 90)
        $path.AddArc(0, $edge, $diameter, $diameter, 90, 90)
        $path.CloseFigure()
        $g.SetClip($path)
        $dest = [System.Drawing.Rectangle]::new(0,0,$Size,$Size)
        $g.DrawImage($logo,$dest,$source,[System.Drawing.GraphicsUnit]::Pixel)
        $bmp.Save($ms,[System.Drawing.Imaging.ImageFormat]::Png)
        return , $ms.ToArray()
    } finally {
        $ms.Dispose()
        $path.Dispose()
        $g.Dispose()
        $bmp.Dispose()
    }
}

$frames = @()
try { foreach ($size in $Sizes) { $frames += , (New-Frame $size) } } finally { $logo.Dispose() }

$ico = New-Object System.IO.MemoryStream
$w = New-Object System.IO.BinaryWriter $ico
$w.Write([UInt16]0)          # reservado
$w.Write([UInt16]1)          # tipo 1 = ícone
$w.Write([UInt16]$frames.Count)

$offset = 6 + (16 * $frames.Count)
for ($i = 0; $i -lt $frames.Count; $i++) {
    $size = $Sizes[$i]
    $dim = if ($size -ge 256) { 0 } else { $size }
    $w.Write([byte]$dim)   # largura
    $w.Write([byte]$dim)   # altura
    $w.Write([byte]0)      # cores da paleta
    $w.Write([byte]0)      # reservado
    $w.Write([UInt16]1)    # planos
    $w.Write([UInt16]32)   # bits por pixel
    $w.Write([UInt32]$frames[$i].Length)
    $w.Write([UInt32]$offset)
    $offset += $frames[$i].Length
}
foreach ($f in $frames) { $w.Write($f) }
$w.Flush()
$targetPath = Join-Path (Resolve-Path $outDir).Path (Split-Path $Out -Leaf)
[System.IO.File]::WriteAllBytes($targetPath, $ico.ToArray())
$w.Dispose(); $ico.Dispose()

Write-Host "ícone gerado: $Out ($((Get-Item $Out).Length) bytes, $($frames.Count) tamanhos)"
