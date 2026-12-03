# Gera os ícones do desjanjador (.ico multi-resolução) sem dependências externas.
#
# Uso: ./scripts/make-icon.ps1 [-Out installer/resources/fio.ico]
#
# O ícone é desenhado em memória com System.Drawing e empacotado no formato ICO
# com frames PNG (suportado desde o Windows Vista).

[CmdletBinding()]
param(
    [string]$Out = 'installer/resources/fio.ico',
    [string[]]$Sizes = @(16, 24, 32, 48, 64, 128, 256)
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$outDir = Split-Path $Out -Parent
if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }

function New-Frame([int]$Size) {
    $bmp = New-Object System.Drawing.Bitmap $Size, $Size
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $pad = [math]::Max(1, [int]($Size * 0.06))
    $rect = New-Object System.Drawing.Rectangle $pad, $pad, ($Size - 2 * $pad), ($Size - 2 * $pad)
    $radius = [int]($Size * 0.22)
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $radius * 2
    $path.AddArc($rect.X, $rect.Y, $d, $d, 180, 90)
    $path.AddArc($rect.Right - $d, $rect.Y, $d, $d, 270, 90)
    $path.AddArc($rect.Right - $d, $rect.Bottom - $d, $d, $d, 0, 90)
    $path.AddArc($rect.X, $rect.Bottom - $d, $d, $d, 90, 90)
    $path.CloseFigure()

    $brushes = @{
        top    = [System.Drawing.Color]::FromArgb(255, 24, 26, 32)
        bottom = [System.Drawing.Color]::FromArgb(255, 12, 13, 17)
    }
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, $brushes.top, $brushes.bottom, 90
    $g.FillPath($brush, $path)

    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, 88, 101, 242)), ([math]::Max(1.0, $Size * 0.045))
    $g.DrawPath($pen, $path)

    # Ponto do "fio." em verde (conectado).
    $dot = [math]::Max(1.5, $Size * 0.075)
    $dotBrush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 59, 165, 93))
    $g.FillEllipse($dotBrush, ($rect.Right - $dot * 2.2), ($rect.Y + $dot * 0.9), $dot, $dot)

    if ($Size -ge 24) {
        $fontSize = [float]($Size * 0.40)
        $font = New-Object System.Drawing.Font 'Segoe UI', $fontSize, ([System.Drawing.FontStyle]::Bold), ([System.Drawing.GraphicsUnit]::Pixel)
        $textBrush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 240, 242, 245))
        $fmt = New-Object System.Drawing.StringFormat
        $fmt.Alignment = [System.Drawing.StringAlignment]::Center
        $fmt.LineAlignment = [System.Drawing.StringAlignment]::Center
        $rectF = New-Object System.Drawing.RectangleF ([float]$rect.X), ([float]$rect.Y), ([float]$rect.Width), ([float]$rect.Height)
        $g.DrawString('fio', $font, $textBrush, $rectF, $fmt)
        $font.Dispose(); $textBrush.Dispose(); $fmt.Dispose()
    }

    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bytes = $ms.ToArray()
    $ms.Dispose(); $brush.Dispose(); $pen.Dispose(); $dotBrush.Dispose(); $path.Dispose(); $g.Dispose(); $bmp.Dispose()
    return , $bytes
}

$frames = @()
foreach ($s in $Sizes) { $frames += , (New-Frame $s) }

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
