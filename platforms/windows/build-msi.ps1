<#
.SYNOPSIS
Builds EcclesiaMail's dual-purpose (per-user / per-machine) Windows installer (MSI 5.0) from a release build.

.DESCRIPTION
Writes a self-contained Windows Installer 5.0 database using the Windows Installer COM API and makecab.exe, both
built into Windows, so no external installer toolkit is required on developer machines or CI runners.

Implements Windows Installer 5.0 Single Package Authoring (ALLUSERS=2, per-machine default with automatic
per-user fallback for non-administrators, Word Count Summary=2, Registry Root=-1) with a native interactive wizard UI:
  - WelcomeDialog: branded intro with the EcclesiaMail Carrier Dove emblem.
  - ScopeDialog: choose "Install for all users on this computer (Recommended, Administrator)" (default,
    %ProgramFiles%\EcclesiaMail + Common Start Menu for instant Windows Search indexing, triggers UAC elevation)
    or "Install just for me (Current User)" (%LOCALAPPDATA%\Programs\EcclesiaMail, no UAC).
  - FolderDialog + BrowseDialog: edit or browse to any target directory (DirectoryCombo, DirectoryList, PathEdit,
    Up, NewFolder, SetTargetPath) and opt in/out of registering mailto: and .eml/.mbox/.ics associations.
  - VerifyReadyDialog: summarizes scope, target directory, and protocol/file associations; shows a UAC
    ElevationShield on the Install button when per-machine is selected.
  - ProgressDialog: live ActionText / ActionData / SetProgress bar with Cancel.
  - ExitDialog: completion screen with optional "Launch EcclesiaMail" and "Open Windows Default Apps" checkboxes
    (fresh install only, runs unelevated).
  - MaintenanceDialog: Repair or Remove when EcclesiaMail is already installed.

Also supports silent and scripted deployments:
  - Per-machine default: msiexec /i EcclesiaMail-....msi /qn
  - Per-user:            msiexec /i EcclesiaMail-....msi MSIINSTALLPERUSER=1 /qn
  - Custom directory:    msiexec /i EcclesiaMail-....msi INSTALLDIR="C:\Custom\EcclesiaMail" /qn
  - Skip associations:   msiexec /i EcclesiaMail-....msi REGISTERFILETYPES="" /qn
  - Combined:            msiexec /i EcclesiaMail-....msi ALLUSERS=1 MSIINSTALLPERUSER="" INSTALLDIR="C:\Apps\EcclesiaMail" /qn

Enforces release naming (EcclesiaMail-vYY-MM-DD.N-vSEMVER-win-x64.msi), <= 20 MB installer size budget,
ARPPRODUCTICON, Start Menu shortcut with explicit AppUserModelID, UpgradeCode upgrade/downgrade guards,
running-instance shutdown before file replacement, automatic detection of dynamic VC++ CRT imports, optional
inclusion of ecclesiamail-cli.exe within the 20 MB budget, and preservation of user vault and settings on uninstall.

.PARAMETER Release
N in the file name: the count of releases ever published, starting at 1 (use 0 for test builds).

.EXAMPLE
pwsh platforms/windows/build-msi.ps1 -Release 1
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [int] $Release,
    [string] $Exe = 'target/release/ecclesiamail.exe',
    [string] $OutDir = 'dist',
    [string] $Date = (Get-Date -Format 'yy-MM-dd'),
    # Optional VC++ runtime folder (Microsoft.VC14*.CRT, x64); auto-located only if binaries dynamically import it.
    [string] $CrtDir
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Fixed unique GUIDs for EcclesiaMail's lifetime: Windows matches upgrades and components by these values.
$UpgradeCode            = '{BA7DB163-0C99-4DD4-AFB3-79B02509B889}'
$AppComponentId         = '{7806726C-A2A0-4CDE-B0C3-1A036A11C134}'
$CliComponentId         = '{B1672526-AF1D-4F22-B523-30F8C4DACD02}'
$ShortcutComponentId    = '{C710761B-31E6-4146-817C-BBC4EDA671C1}'
$FileAssocComponentId   = '{A0E4EC64-73C7-443C-A4F9-68D83A47CBED}'
$MailtoAssocComponentId = '{319B2A5C-3D51-4BE0-8986-C05DB5124D01}'

$MaxInstallerBytes = 20 * 1MB
$CabSizeAllowance  = 512 * 1KB

# Pure .NET binary generators (zero System.Drawing dependency; compatible with Windows PowerShell 5.1 and pwsh 7+).
function Write-UInt16LE([byte[]] $buf, [int] $offset, [int] $value) {
    $buf[$offset] = [byte]($value -band 0xFF)
    $buf[$offset + 1] = [byte](($value -shr 8) -band 0xFF)
}
function Write-Int32LE([byte[]] $buf, [int] $offset, [int] $value) {
    $buf[$offset] = [byte]($value -band 0xFF)
    $buf[$offset + 1] = [byte](($value -shr 8) -band 0xFF)
    $buf[$offset + 2] = [byte](($value -shr 16) -band 0xFF)
    $buf[$offset + 3] = [byte](($value -shr 24) -band 0xFF)
}

# Pure-.NET PE32 / PE32+ Import Table parser: returns lowercased DLL names imported by a Windows executable.
function Get-PeImportedDlls([string] $pePath) {
    $result = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $bytes = [IO.File]::ReadAllBytes($pePath)
    if ($bytes.Length -lt 0x40 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        return $result
    }
    $peOff = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOff -lt 0 -or ($peOff + 24) -gt $bytes.Length) {
        return $result
    }
    if ($bytes[$peOff] -ne 0x50 -or $bytes[$peOff + 1] -ne 0x45 -or $bytes[$peOff + 2] -ne 0 -or $bytes[$peOff + 3] -ne 0) {
        return $result
    }
    $numSections = [BitConverter]::ToUInt16($bytes, $peOff + 6)
    $optSize = [BitConverter]::ToUInt16($bytes, $peOff + 20)
    $optOff = $peOff + 24
    if (($optOff + $optSize) -gt $bytes.Length) {
        return $result
    }
    $magic = [BitConverter]::ToUInt16($bytes, $optOff)
    $dataDirOff = if ($magic -eq 0x20B) { $optOff + 112 } elseif ($magic -eq 0x10B) { $optOff + 96 } else { return $result }
    if (($dataDirOff + 16) -gt ($optOff + $optSize)) {
        return $result
    }
    # DataDirectory[1] is the Import Directory Table.
    $importRva = [BitConverter]::ToUInt32($bytes, $dataDirOff + 8)
    $importSize = [BitConverter]::ToUInt32($bytes, $dataDirOff + 12)
    if ($importRva -eq 0 -or $importSize -eq 0) {
        return $result
    }

    $secTableOff = $optOff + $optSize
    $sections = New-Object System.Collections.Generic.List[hashtable]
    for ($i = 0; $i -lt $numSections; $i++) {
        $sOff = $secTableOff + ($i * 40)
        if (($sOff + 40) -gt $bytes.Length) { break }
        $vSize = [BitConverter]::ToUInt32($bytes, $sOff + 8)
        $vAddr = [BitConverter]::ToUInt32($bytes, $sOff + 12)
        $rawSize = [BitConverter]::ToUInt32($bytes, $sOff + 16)
        $rawPtr = [BitConverter]::ToUInt32($bytes, $sOff + 20)
        $span = [math]::Max([uint64]$vSize, [uint64]$rawSize)
        $sections.Add(@{ VAddr = [uint64]$vAddr; Span = $span; RawPtr = [uint64]$rawPtr; RawSize = [uint64]$rawSize })
    }

    function Convert-RvaToOffset([uint64] $rva) {
        foreach ($s in $sections) {
            if ($rva -ge $s.VAddr -and $rva -lt ($s.VAddr + $s.Span)) {
                $delta = $rva - $s.VAddr
                if ($delta -lt $s.RawSize) {
                    $fileOff = [int]($s.RawPtr + $delta)
                    if ($fileOff -ge 0 -and $fileOff -lt $bytes.Length) { return $fileOff }
                }
            }
        }
        return -1
    }

    $descOff = Convert-RvaToOffset ([uint64]$importRva)
    if ($descOff -lt 0) { return $result }

    while (($descOff + 20) -le $bytes.Length) {
        $origFirstThunk = [BitConverter]::ToUInt32($bytes, $descOff)
        $nameRva = [BitConverter]::ToUInt32($bytes, $descOff + 12)
        $firstThunk = [BitConverter]::ToUInt32($bytes, $descOff + 16)
        if ($origFirstThunk -eq 0 -and $nameRva -eq 0 -and $firstThunk -eq 0) { break }
        if ($nameRva -ne 0) {
            $nameOff = Convert-RvaToOffset ([uint64]$nameRva)
            if ($nameOff -ge 0) {
                $end = $nameOff
                while ($end -lt $bytes.Length -and $bytes[$end] -ne 0 -and ($end - $nameOff) -lt 260) {
                    $end++
                }
                if ($end -gt $nameOff) {
                    $dllName = [Text.Encoding]::ASCII.GetString($bytes, $nameOff, ($end - $nameOff)).ToLowerInvariant()
                    [void] $result.Add($dllName)
                }
            }
        }
        $descOff += 20
    }
    return , $result
}

# Writes an RLE8-compressed 8-bit paletted bottom-up BMP (universally supported by MSI's native GDI Bitmap control).
function Write-Rle8BmpFromRgb24([string] $path, [int] $width, [int] $height, [byte[]] $rgb) {
    $pixelCount = $width * $height
    $counts = New-Object 'System.Collections.Generic.Dictionary[int, int]'
    $sumR = New-Object 'System.Collections.Generic.Dictionary[int, long]'
    $sumG = New-Object 'System.Collections.Generic.Dictionary[int, long]'
    $sumB = New-Object 'System.Collections.Generic.Dictionary[int, long]'
    for ($i = 0; $i -lt $pixelCount; $i++) {
        $off = $i * 3
        $r = [int]$rgb[$off]; $g = [int]$rgb[$off + 1]; $b = [int]$rgb[$off + 2]
        $key = (($r -shr 2) -shl 12) -bor (($g -shr 2) -shl 6) -bor ($b -shr 2)
        $c = 0
        if ($counts.TryGetValue($key, [ref]$c)) {
            $counts[$key] = $c + 1
            $sumR[$key] += $r; $sumG[$key] += $g; $sumB[$key] += $b
        } else {
            $counts[$key] = 1
            $sumR[$key] = [long]$r; $sumG[$key] = [long]$g; $sumB[$key] = [long]$b
        }
    }

    $topKeys = $counts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 256
    $palR = New-Object int[] 256
    $palG = New-Object int[] 256
    $palB = New-Object int[] 256
    $palCount = 0
    $keyToIdx = New-Object 'System.Collections.Generic.Dictionary[int, byte]'
    foreach ($entry in $topKeys) {
        $k = $entry.Key; $c = [double]$entry.Value
        $palR[$palCount] = [int][math]::Round($sumR[$k] / $c)
        $palG[$palCount] = [int][math]::Round($sumG[$k] / $c)
        $palB[$palCount] = [int][math]::Round($sumB[$k] / $c)
        $keyToIdx[$k] = [byte]$palCount
        $palCount++
    }

    $indices = New-Object byte[] $pixelCount
    for ($i = 0; $i -lt $pixelCount; $i++) {
        $off = $i * 3
        $r = [int]$rgb[$off]; $g = [int]$rgb[$off + 1]; $b = [int]$rgb[$off + 2]
        $key = (($r -shr 2) -shl 12) -bor (($g -shr 2) -shl 6) -bor ($b -shr 2)
        [byte]$idx = 0
        if (-not $keyToIdx.TryGetValue($key, [ref]$idx)) {
            $bestDist = [int]::MaxValue
            $bestIdx = 0
            for ($p = 0; $p -lt $palCount; $p++) {
                $dr = $r - $palR[$p]; $dg = $g - $palG[$p]; $db = $b - $palB[$p]
                $dist = $dr * $dr + $dg * $dg + $db * $db
                if ($dist -lt $bestDist) {
                    $bestDist = $dist; $bestIdx = $p
                    if ($dist -eq 0) { break }
                }
            }
            $idx = [byte]$bestIdx
            $keyToIdx[$key] = $idx
        }
        $indices[$i] = $idx
    }

    $rle = [IO.MemoryStream]::new()
    for ($y = $height - 1; $y -ge 0; $y--) {
        $rowStart = $y * $width
        $x = 0
        while ($x -lt $width) {
            $val = $indices[$rowStart + $x]
            $run = 1
            while (($x + $run) -lt $width -and $run -lt 255 -and $indices[$rowStart + $x + $run] -eq $val) {
                $run++
            }
            if ($run -ge 2) {
                $rle.WriteByte([byte]$run)
                $rle.WriteByte($val)
                $x += $run
            } else {
                $litStart = $x
                $litLen = 1
                while (($litStart + $litLen) -lt $width -and $litLen -lt 255) {
                    $cx = $litStart + $litLen
                    if (($cx + 2) -lt $width -and $indices[$rowStart + $cx] -eq $indices[$rowStart + $cx + 1] -and $indices[$rowStart + $cx] -eq $indices[$rowStart + $cx + 2]) {
                        break
                    }
                    $litLen++
                }
                if ($litLen -ge 3) {
                    $rle.WriteByte(0)
                    $rle.WriteByte([byte]$litLen)
                    $rle.Write($indices, $rowStart + $litStart, $litLen)
                    if (($litLen -band 1) -eq 1) { $rle.WriteByte(0) }
                } else {
                    for ($k = 0; $k -lt $litLen; $k++) {
                        $rle.WriteByte(1)
                        $rle.WriteByte($indices[$rowStart + $litStart + $k])
                    }
                }
                $x = $litStart + $litLen
            }
        }
        $rle.WriteByte(0); $rle.WriteByte(0)
    }
    $rle.WriteByte(0); $rle.WriteByte(1)
    $rleBytes = $rle.ToArray()
    $rle.Dispose()

    $headerSize = 14 + 40 + ($palCount * 4)
    $fileSize = $headerSize + $rleBytes.Length
    $buf = New-Object byte[] $fileSize

    # BITMAPFILEHEADER (14 bytes)
    $buf[0] = 0x42; $buf[1] = 0x4D
    Write-Int32LE $buf 2 $fileSize
    Write-Int32LE $buf 10 $headerSize

    # BITMAPINFOHEADER (40 bytes)
    Write-Int32LE $buf 14 40
    Write-Int32LE $buf 18 $width
    Write-Int32LE $buf 22 $height
    Write-UInt16LE $buf 26 1
    Write-UInt16LE $buf 28 8
    Write-Int32LE $buf 30 1
    Write-Int32LE $buf 34 $rleBytes.Length
    Write-Int32LE $buf 38 3780
    Write-Int32LE $buf 42 3780
    Write-Int32LE $buf 46 $palCount
    Write-Int32LE $buf 50 $palCount

    for ($p = 0; $p -lt $palCount; $p++) {
        $off = 54 + ($p * 4)
        $buf[$off] = [byte]$palB[$p]
        $buf[$off + 1] = [byte]$palG[$p]
        $buf[$off + 2] = [byte]$palR[$p]
        $buf[$off + 3] = 0
    }
    [Array]::Copy($rleBytes, 0, $buf, $headerSize, $rleBytes.Length)
    [IO.File]::WriteAllBytes($path, $buf)
}

# Pure-.NET PNG decoder (DeflateStream + PNG scanline unfiltering) returning @{ Width; Height; Rgba }.
function Read-PngRgba([byte[]] $pngBytes) {
    if ($null -eq $pngBytes -or $pngBytes.Length -lt 33 -or $pngBytes[0] -ne 0x89 -or $pngBytes[1] -ne 0x50) {
        return $null
    }
    $w = 0; $h = 0; $colorType = 6; $bitDepth = 8
    $idat = [IO.MemoryStream]::new()
    $pos = 8
    while ($pos + 12 -le $pngBytes.Length) {
        $len = ([int]$pngBytes[$pos] -shl 24) -bor ([int]$pngBytes[$pos + 1] -shl 16) -bor ([int]$pngBytes[$pos + 2] -shl 8) -bor [int]$pngBytes[$pos + 3]
        $type = [Text.Encoding]::ASCII.GetString($pngBytes, $pos + 4, 4)
        $dataOff = $pos + 8
        if ($type -eq 'IHDR') {
            $w = ([int]$pngBytes[$dataOff] -shl 24) -bor ([int]$pngBytes[$dataOff + 1] -shl 16) -bor ([int]$pngBytes[$dataOff + 2] -shl 8) -bor [int]$pngBytes[$dataOff + 3]
            $h = ([int]$pngBytes[$dataOff + 4] -shl 24) -bor ([int]$pngBytes[$dataOff + 5] -shl 16) -bor ([int]$pngBytes[$dataOff + 6] -shl 8) -bor [int]$pngBytes[$dataOff + 7]
            $bitDepth = [int]$pngBytes[$dataOff + 8]
            $colorType = [int]$pngBytes[$dataOff + 9]
        } elseif ($type -eq 'IDAT') {
            $idat.Write($pngBytes, $dataOff, $len)
        } elseif ($type -eq 'IEND') {
            break
        }
        $pos += 12 + $len
    }
    if ($w -le 0 -or $h -le 0 -or $bitDepth -ne 8 -or ($colorType -ne 6 -and $colorType -ne 2)) {
        $idat.Dispose()
        return $null
    }

    $zBytes = $idat.ToArray()
    $zStream = [IO.MemoryStream]::new($zBytes, 2, ($zBytes.Length - 2))
    $deflate = [IO.Compression.DeflateStream]::new($zStream, [IO.Compression.CompressionMode]::Decompress)
    $rawStream = [IO.MemoryStream]::new()
    $deflate.CopyTo($rawStream)
    $deflate.Dispose(); $zStream.Dispose(); $idat.Dispose()
    $raw = $rawStream.ToArray()
    $rawStream.Dispose()

    $bpp = if ($colorType -eq 6) { 4 } else { 3 }
    $stride = $w * $bpp
    $pixels = New-Object byte[] ($h * $stride)
    for ($y = 0; $y -lt $h; $y++) {
        $f = [int]$raw[$y * ($stride + 1)]
        $srcRow = $y * ($stride + 1) + 1
        $dstRow = $y * $stride
        for ($x = 0; $x -lt $stride; $x++) {
            $val = [int]$raw[$srcRow + $x]
            $a = if ($x -ge $bpp) { [int]$pixels[$dstRow + $x - $bpp] } else { 0 }
            $b = if ($y -gt 0) { [int]$pixels[$dstRow - $stride + $x] } else { 0 }
            $c = if ($x -ge $bpp -and $y -gt 0) { [int]$pixels[$dstRow - $stride + $x - $bpp] } else { 0 }
            $recon = switch ($f) {
                0 { $val }
                1 { ($val + $a) -band 0xFF }
                2 { ($val + $b) -band 0xFF }
                3 { ($val + (($a + $b) -shr 1)) -band 0xFF }
                4 {
                    $p = $a + $b - $c
                    $pa = [math]::Abs($p - $a); $pb = [math]::Abs($p - $b); $pc = [math]::Abs($p - $c)
                    $pr = if ($pa -le $pb -and $pa -le $pc) { $a } elseif ($pb -le $pc) { $b } else { $c }
                    ($val + $pr) -band 0xFF
                }
                default { $val }
            }
            $pixels[$dstRow + $x] = [byte]$recon
        }
    }

    if ($bpp -eq 4) {
        return @{ Width = $w; Height = $h; Rgba = $pixels }
    }
    $rgba = New-Object byte[] ($w * $h * 4)
    for ($i = 0; $i -lt ($w * $h); $i++) {
        $rgba[$i * 4] = $pixels[$i * 3]
        $rgba[$i * 4 + 1] = $pixels[$i * 3 + 1]
        $rgba[$i * 4 + 2] = $pixels[$i * 3 + 2]
        $rgba[$i * 4 + 3] = 255
    }
    return @{ Width = $w; Height = $h; Rgba = $rgba }
}

# Box-downsamples + alpha-over composites an RGBA PNG icon onto a top-down RGB24 canvas with optional drop shadow.
function Draw-ScaledIconOverRgb24(
    [byte[]] $dstRgb, [int] $dstW, [int] $dstH,
    [hashtable] $icon, [int] $dstX, [int] $dstY, [int] $targetSize, [bool] $withShadow
) {
    $srcW = [int]$icon.Width; $srcH = [int]$icon.Height; $src = [byte[]]$icon.Rgba
    $scale = $srcW / [double]$targetSize
    $sampled = New-Object byte[] ($targetSize * $targetSize * 4)
    for ($dy = 0; $dy -lt $targetSize; $dy++) {
        $sy0 = $dy * $scale; $sy1 = ($dy + 1) * $scale
        $iy0 = [int][math]::Floor($sy0); $iy1 = [int][math]::Min($srcH - 1, [int][math]::Floor($sy1))
        for ($dx = 0; $dx -lt $targetSize; $dx++) {
            $sx0 = $dx * $scale; $sx1 = ($dx + 1) * $scale
            $ix0 = [int][math]::Floor($sx0); $ix1 = [int][math]::Min($srcW - 1, [int][math]::Floor($sx1))
            $sumR = 0.0; $sumG = 0.0; $sumB = 0.0; $sumA = 0.0; $wTot = 0.0
            for ($sy = $iy0; $sy -le $iy1; $sy++) {
                $wy = [math]::Min($sy + 1.0, $sy1) - [math]::Max([double]$sy, $sy0)
                if ($wy -le 0.0) { continue }
                for ($sx = $ix0; $sx -le $ix1; $sx++) {
                    $wx = [math]::Min($sx + 1.0, $sx1) - [math]::Max([double]$sx, $sx0)
                    if ($wx -le 0.0) { continue }
                    $wt = $wx * $wy
                    $p = ($sy * $srcW + $sx) * 4
                    $a = $src[$p + 3] / 255.0
                    $sumR += $src[$p] * $a * $wt
                    $sumG += $src[$p + 1] * $a * $wt
                    $sumB += $src[$p + 2] * $a * $wt
                    $sumA += $a * $wt
                    $wTot += $wt
                }
            }
            $out = ($dy * $targetSize + $dx) * 4
            if ($wTot -gt 0.0 -and $sumA -gt 0.0) {
                $avgA = $sumA / $wTot
                $sampled[$out]     = [byte][math]::Min(255, [int][math]::Round($sumR / $sumA))
                $sampled[$out + 1] = [byte][math]::Min(255, [int][math]::Round($sumG / $sumA))
                $sampled[$out + 2] = [byte][math]::Min(255, [int][math]::Round($sumB / $sumA))
                $sampled[$out + 3] = [byte][math]::Min(255, [int][math]::Round($avgA * 255.0))
            }
        }
    }

    if ($withShadow) {
        $shOffX = 2; $shOffY = 4
        for ($dy = 0; $dy -lt $targetSize; $dy++) {
            $ty = $dstY + $dy + $shOffY
            if ($ty -lt 0 -or $ty -ge $dstH) { continue }
            for ($dx = 0; $dx -lt $targetSize; $dx++) {
                $tx = $dstX + $dx + $shOffX
                if ($tx -lt 0 -or $tx -ge $dstW) { continue }
                $a = ($sampled[($dy * $targetSize + $dx) * 4 + 3] / 255.0) * 0.44
                if ($a -le 0.005) { continue }
                $d = ($ty * $dstW + $tx) * 3
                $inv = 1.0 - $a
                $dstRgb[$d]     = [byte][int][math]::Round($dstRgb[$d] * $inv + 4 * $a)
                $dstRgb[$d + 1] = [byte][int][math]::Round($dstRgb[$d + 1] * $inv + 6 * $a)
                $dstRgb[$d + 2] = [byte][int][math]::Round($dstRgb[$d + 2] * $inv + 12 * $a)
            }
        }
    }

    for ($dy = 0; $dy -lt $targetSize; $dy++) {
        $ty = $dstY + $dy
        if ($ty -lt 0 -or $ty -ge $dstH) { continue }
        for ($dx = 0; $dx -lt $targetSize; $dx++) {
            $tx = $dstX + $dx
            if ($tx -lt 0 -or $tx -ge $dstW) { continue }
            $s = ($dy * $targetSize + $dx) * 4
            $a = $sampled[$s + 3] / 255.0
            if ($a -le 0.002) { continue }
            $d = ($ty * $dstW + $tx) * 3
            $inv = 1.0 - $a
            $dstRgb[$d]     = [byte][math]::Min(255, [int][math]::Round($sampled[$s] * $a + $dstRgb[$d] * $inv))
            $dstRgb[$d + 1] = [byte][math]::Min(255, [int][math]::Round($sampled[$s + 1] * $a + $dstRgb[$d + 1] * $inv))
            $dstRgb[$d + 2] = [byte][math]::Min(255, [int][math]::Round($sampled[$s + 2] * $a + $dstRgb[$d + 2] * $inv))
        }
    }
}

# Branded Welcome/Exit left sidebar (164x312): Obsidian gradient, engraved stationery rules, burnished gold divider, and 124x124 emblem.
function New-BannerSideBmp([string] $path, [hashtable] $icon256) {
    $w = 164; $h = 312
    $rgb = New-Object byte[] ($w * $h * 3)
    for ($y = 0; $y -lt $h; $y++) {
        $t = $y / [double]($h - 1)
        $bgR = [int][math]::Round(36 + (14 - 36) * $t)
        $bgG = [int][math]::Round(44 + (18 - 44) * $t)
        $bgB = [int][math]::Round(64 + (30 - 64) * $t)
        $isRule = ($y -ge 36 -and $y -le 276 -and (($y - 36) % 24) -eq 0)
        for ($x = 0; $x -lt $w; $x++) {
            $d = ($y * $w + $x) * 3
            if ($x -eq ($w - 1)) {
                $rgb[$d] = 216; $rgb[$d + 1] = 220; $rgb[$d + 2] = 230
            } elseif ($x -ge ($w - 4) -and $x -le ($w - 2)) {
                if ($x -eq ($w - 3)) {
                    # Burnished gold specular core (#F2B84B)
                    $rgb[$d] = 242; $rgb[$d + 1] = 184; $rgb[$d + 2] = 75
                } else {
                    # Deep burnished bronze rim (#C57919)
                    $rgb[$d] = 197; $rgb[$d + 1] = 121; $rgb[$d + 2] = 25
                }
            } elseif ($isRule -and $x -ge 16 -and $x -le ($w - 20)) {
                $rgb[$d] = 44; $rgb[$d + 1] = 54; $rgb[$d + 2] = 78
            } else {
                $rgb[$d] = [byte]$bgR; $rgb[$d + 1] = [byte]$bgG; $rgb[$d + 2] = [byte]$bgB
            }
        }
    }
    if ($null -ne $icon256) {
        Draw-ScaledIconOverRgb24 $rgb $w $h $icon256 19 72 124 $true
    }
    Write-Rle8BmpFromRgb24 $path $w $h $rgb
}

# Branded Interior top banner (493x58): warm ivory-linen header + obsidian left bar + burnished gold hairline + 44x44 emblem.
function New-TopBannerBmp([string] $path, [hashtable] $icon256) {
    $w = 493; $h = 58
    $rgb = New-Object byte[] ($w * $h * 3)
    for ($y = 0; $y -lt $h; $y++) {
        for ($x = 0; $x -lt $w; $x++) {
            $d = ($y * $w + $x) * 3
            if ($x -lt 6) {
                $rgb[$d] = 25; $rgb[$d + 1] = 30; $rgb[$d + 2] = 45
            } elseif ($y -eq ($h - 2)) {
                $rgb[$d] = 229; $rgb[$d + 1] = 165; $rgb[$d + 2] = 62
            } elseif ($y -eq ($h - 1)) {
                $rgb[$d] = 197; $rgb[$d + 1] = 121; $rgb[$d + 2] = 25
            } elseif ($x -ge ($w - 6)) {
                $rgb[$d] = 236; $rgb[$d + 1] = 230; $rgb[$d + 2] = 216
            } else {
                $rgb[$d] = 251; $rgb[$d + 1] = 248; $rgb[$d + 2] = 241
            }
        }
    }
    if ($null -ne $icon256) {
        Draw-ScaledIconOverRgb24 $rgb $w $h $icon256 436 7 44 $false
    }
    Write-Rle8BmpFromRgb24 $path $w $h $rgb
}

# Writes a 16x16 32-bit BGRA ICO from a 16-row ASCII art grid + color map (char -> @(R,G,B,A)).
function Write-Icon16([string] $path, [string[]] $grid, [hashtable] $colors) {
    $w = 16; $h = 16
    $dibSize = 40 + ($w * $h * 4) + ($h * 4)
    $buf = New-Object byte[] (6 + 16 + $dibSize)

    Write-UInt16LE $buf 0 0
    Write-UInt16LE $buf 2 1
    Write-UInt16LE $buf 4 1

    $buf[6] = 16; $buf[7] = 16; $buf[8] = 0; $buf[9] = 0
    Write-UInt16LE $buf 10 1
    Write-UInt16LE $buf 12 32
    Write-Int32LE $buf 14 $dibSize
    Write-Int32LE $buf 18 22

    $dibOff = 22
    Write-Int32LE $buf $dibOff 40
    Write-Int32LE $buf ($dibOff + 4) $w
    Write-Int32LE $buf ($dibOff + 8) ($h * 2)
    Write-UInt16LE $buf ($dibOff + 12) 1
    Write-UInt16LE $buf ($dibOff + 14) 32
    Write-Int32LE $buf ($dibOff + 20) ($w * $h * 4)

    $xorOff = $dibOff + 40
    $andOff = $xorOff + ($w * $h * 4)
    for ($y = 0; $y -lt $h; $y++) {
        $rowStr = $grid[$h - 1 - $y]
        $maskBits = 0
        for ($x = 0; $x -lt $w; $x++) {
            $ch = [string]$rowStr[$x]
            $rgba = $colors[$ch]
            $pOff = $xorOff + (($y * $w + $x) * 4)
            $buf[$pOff] = [byte]$rgba[2]
            $buf[$pOff + 1] = [byte]$rgba[1]
            $buf[$pOff + 2] = [byte]$rgba[0]
            $buf[$pOff + 3] = [byte]$rgba[3]
            if ($rgba[3] -eq 0) {
                $maskBits = $maskBits -bor (1 -shl (15 - $x))
            }
        }
        $mOff = $andOff + ($y * 4)
        $buf[$mOff] = [byte](($maskBits -shr 8) -band 0xFF)
        $buf[$mOff + 1] = [byte]($maskBits -band 0xFF)
    }

    [IO.File]::WriteAllBytes($path, $buf)
}

function New-BrowseIcons([string] $upPath, [string] $newFolderPath) {
    $palette = @{
        '.' = @(0, 0, 0, 0)
        'o' = @(115, 61, 7, 255)      # burnished bronze outline
        'f' = @(229, 165, 62, 255)    # burnished gold folder fill
        'h' = @(255, 243, 196, 255)   # warm gold highlight
        'a' = @(25, 30, 45, 255)      # obsidian arrow
        'g' = @(24, 128, 76, 255)     # emerald plus for New Folder
    }
    $upGrid = @(
        '................'
        '................'
        '..ooooo.........'
        '.ohhhhho........'
        '.ohhhhhhhhhhho..'
        '.offfffaaffffo..'
        '.offffaaaafffo..'
        '.offfaaaaaaffo..'
        '.offfaaaaafffo..'
        '.offfffaaffffo..'
        '.offfffaaffffo..'
        '.offfffaaaaffo..'
        '.offfffffffaffo.'
        '..ooooooooooo...'
        '................'
        '................'
    )
    $newGrid = @(
        '................'
        '..........gg....'
        '..ooooo...gg....'
        '.ohhhhho.gggg...'
        '.ohhhhhhhgggg...'
        '.offffffffgg.o..'
        '.offffffffggfo..'
        '.offfffffffffo..'
        '.offfffffffffo..'
        '.offfffffffffo..'
        '.offfffffffffo..'
        '.offfffffffffo..'
        '.offfffffffffo..'
        '..ooooooooooo...'
        '................'
        '................'
    )
    Write-Icon16 $upPath $upGrid $palette
    Write-Icon16 $newFolderPath $newGrid $palette
}

# Extracts the 32x32 PNG-encoded entry from ecclesiamail.ico and writes an uncompressed 32x32 32-bit BGRA DIB ICO
# for Windows Installer's UI Icon control (which rejects PNG-compressed ICO frames with Error 2863).
function Convert-PngIcoToDib32Ico([string] $srcIcoPath, [string] $dstIcoPath) {
    $src = [IO.File]::ReadAllBytes($srcIcoPath)
    $count = [BitConverter]::ToUInt16($src, 4)
    $pngBytes = $null
    for ($i = 0; $i -lt $count; $i++) {
        $off = 6 + ($i * 16)
        $ew = if ($src[$off] -eq 0) { 256 } else { [int]$src[$off] }
        $eh = if ($src[$off + 1] -eq 0) { 256 } else { [int]$src[$off + 1] }
        if ($ew -eq 32 -and $eh -eq 32) {
            $sz = [BitConverter]::ToInt32($src, $off + 8)
            $imgOff = [BitConverter]::ToInt32($src, $off + 12)
            $pngBytes = New-Object byte[] $sz
            [Array]::Copy($src, $imgOff, $pngBytes, 0, $sz)
            break
        }
    }
    $decoded = Read-PngRgba $pngBytes
    if ($null -eq $decoded -or $decoded.Width -ne 32 -or $decoded.Height -ne 32) {
        Copy-Item -Force $srcIcoPath $dstIcoPath
        return
    }

    $w = 32; $h = 32; $rgba = [byte[]]$decoded.Rgba; $stride = $w * 4
    $dibSize = 40 + ($w * $h * 4) + ($h * 4)
    $buf = New-Object byte[] (6 + 16 + $dibSize)
    Write-UInt16LE $buf 0 0; Write-UInt16LE $buf 2 1; Write-UInt16LE $buf 4 1
    $buf[6] = 32; $buf[7] = 32; $buf[8] = 0; $buf[9] = 0
    Write-UInt16LE $buf 10 1; Write-UInt16LE $buf 12 32
    Write-Int32LE $buf 14 $dibSize; Write-Int32LE $buf 18 22
    $dibOff = 22
    Write-Int32LE $buf $dibOff 40; Write-Int32LE $buf ($dibOff + 4) $w; Write-Int32LE $buf ($dibOff + 8) ($h * 2)
    Write-UInt16LE $buf ($dibOff + 12) 1; Write-UInt16LE $buf ($dibOff + 14) 32
    Write-Int32LE $buf ($dibOff + 20) ($w * $h * 4)

    $xorOff = $dibOff + 40
    $andOff = $xorOff + ($w * $h * 4)
    for ($y = 0; $y -lt $h; $y++) {
        $srcRow = ($h - 1 - $y) * $stride
        [uint32]$maskBits = 0
        for ($x = 0; $x -lt $w; $x++) {
            $s = $srcRow + ($x * 4)
            $d = $xorOff + (($y * $w + $x) * 4)
            $buf[$d] = $rgba[$s + 2]; $buf[$d + 1] = $rgba[$s + 1]; $buf[$d + 2] = $rgba[$s]; $buf[$d + 3] = $rgba[$s + 3]
            if ($rgba[$s + 3] -lt 128) { $maskBits = $maskBits -bor ([uint32]1 -shl (31 - $x)) }
        }
        $mOff = $andOff + ($y * 4)
        $buf[$mOff]     = [byte](($maskBits -shr 24) -band 0xFF)
        $buf[$mOff + 1] = [byte](($maskBits -shr 16) -band 0xFF)
        $buf[$mOff + 2] = [byte](($maskBits -shr 8) -band 0xFF)
        $buf[$mOff + 3] = [byte]($maskBits -band 0xFF)
    }
    [IO.File]::WriteAllBytes($dstIcoPath, $buf)
}

function Find-CrtDirectory([string] $explicitDir) {
    if ($explicitDir) {
        if (-not (Test-Path $explicitDir)) { throw "Specified -CrtDir does not exist: $explicitDir" }
        return (Resolve-Path $explicitDir).Path
    }
    $found = @(Get-ChildItem -Directory -ErrorAction SilentlyContinue -Path @(
        "${env:ProgramFiles}\Microsoft Visual Studio\*\*\VC\Redist\MSVC\*\x64\Microsoft.VC14*.CRT",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\*\*\VC\Redist\MSVC\*\x64\Microsoft.VC14*.CRT"
    ) | Sort-Object FullName | Select-Object -Last 1 -ExpandProperty FullName)
    if ($found.Count -eq 0 -or -not $found[0]) {
        throw 'Dynamically linked VC++ CRT detected, but no Microsoft.VC14*.CRT (x64) folder was found: pass -CrtDir'
    }
    return $found[0]
}

function Build-PayloadFiles([string] $appExePath, [string] $cliExePath, [string] $crtDirHint) {
    $list = New-Object System.Collections.Generic.List[hashtable]
    $list.Add(@{ Key = 'ecclesiamail.exe'; Name = 'ECCLES~1.EXE|ecclesiamail.exe'; Path = $appExePath; Component = 'App' })
    if ($cliExePath -and (Test-Path $cliExePath)) {
        $list.Add(@{ Key = 'ecclesiamail-cli.exe'; Name = 'ECCLES~2.EXE|ecclesiamail-cli.exe'; Path = $cliExePath; Component = 'Cli' })
    }

    # Inspect PE import tables of included binaries; bundle VC++ CRT DLLs only when dynamically linked.
    $imports = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($bin in @($appExePath, $cliExePath)) {
        if ($bin -and (Test-Path $bin)) {
            foreach ($dll in (Get-PeImportedDlls $bin)) { [void] $imports.Add($dll) }
        }
    }

    $crtSpecs = @(
        @{ Key = 'msvcp140.dll';     Name = 'msvcp140.dll' }
        @{ Key = 'vcruntime140.dll'; Name = 'VCRUNT~1.DLL|vcruntime140.dll' }
        @{ Key = 'vcruntime140_1.dll'; Name = 'VCRUNT~2.DLL|vcruntime140_1.dll' }
    )
    $needCrt = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($imports.Contains('msvcp140.dll')) {
        [void] $needCrt.Add('msvcp140.dll')
        [void] $needCrt.Add('vcruntime140.dll')
        [void] $needCrt.Add('vcruntime140_1.dll')
    }
    if ($imports.Contains('vcruntime140.dll')) {
        [void] $needCrt.Add('vcruntime140.dll')
    }
    if ($imports.Contains('vcruntime140_1.dll')) {
        [void] $needCrt.Add('vcruntime140_1.dll')
    }

    if ($needCrt.Count -gt 0) {
        $resolvedCrt = Find-CrtDirectory $crtDirHint
        foreach ($spec in $crtSpecs) {
            if ($needCrt.Contains($spec.Key)) {
                $dllPath = Join-Path $resolvedCrt $spec.Key
                if (-not (Test-Path $dllPath)) {
                    throw "Required VC++ runtime DLL missing from '$resolvedCrt': $($spec.Key)"
                }
                $list.Add(@{ Key = $spec.Key; Name = $spec.Name; Path = $dllPath; Component = 'App' })
            }
        }
    }
    return , $list
}

function Invoke-MakeCab([System.Collections.Generic.List[hashtable]] $payloadFiles, [string] $workDir) {
    $ddf = @(
        '.OPTION EXPLICIT',
        '.Set CabinetNameTemplate=product.cab',
        ".Set DiskDirectoryTemplate=$workDir",
        '.Set CompressionType=LZX',
        '.Set CompressionMemory=21',
        '.Set Cabinet=on',
        '.Set Compress=on',
        '.Set MaxDiskSize=0',
        '.Set RptFileName=nul',
        '.Set InfFileName=nul'
    ) + ($payloadFiles | ForEach-Object { "`"$($_.Path)`" `"$($_.Key)`"" })
    $ddfPath = Join-Path $workDir 'product.ddf'
    Set-Content -Path $ddfPath -Value $ddf -Encoding ascii
    & makecab.exe /F $ddfPath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "makecab.exe failed with exit code $LASTEXITCODE" }
    return (Join-Path $workDir 'product.cab')
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Push-Location $root
try {
    $Exe = (Resolve-Path $Exe).Path
    $verMatch = Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^\s*version\s*=\s*"(\d+\.\d+\.\d+)"' | Select-Object -First 1
    if ($null -eq $verMatch) { throw 'Could not read workspace semver version from root Cargo.toml' }
    $version = $verMatch.Matches[0].Groups[1].Value

    $cliCandidate = Join-Path (Split-Path -Parent $Exe) 'ecclesiamail-cli.exe'
    $hasCliCandidate = Test-Path $cliCandidate

    New-Item -ItemType Directory -Force $OutDir | Out-Null
    $OutDir = (Resolve-Path $OutDir).Path
    $name = "EcclesiaMail-v$Date.$Release-v$version-win-x64"
    $msi = Join-Path $OutDir "$name.msi"
}
finally { Pop-Location }

$work = Join-Path ([IO.Path]::GetTempPath()) "ecclesiamail-msi-$PID"
New-Item -ItemType Directory -Force $work | Out-Null
try {
    # Build cabinet, optionally bundling ecclesiamail-cli.exe if it fits within the 20 MB installer budget.
    $includeCli = $false
    if ($hasCliCandidate) {
        $files = Build-PayloadFiles $Exe $cliCandidate $CrtDir
        $cab = Invoke-MakeCab $files $work
        $cabSize = (Get-Item $cab).Length
        if (($cabSize + $CabSizeAllowance) -le $MaxInstallerBytes) {
            $includeCli = $true
        } else {
            Write-Host ("Skipping optional ecclesiamail-cli.exe to stay within the 20.00 MB MSI budget (candidate cab {0:N2} MB)." -f ($cabSize / 1MB))
            Remove-Item -Force -ErrorAction SilentlyContinue $cab
            $files = Build-PayloadFiles $Exe $null $CrtDir
            $cab = Invoke-MakeCab $files $work
        }
    } else {
        $files = Build-PayloadFiles $Exe $null $CrtDir
        $cab = Invoke-MakeCab $files $work
    }

    # Generate branded UI bitmap and browse-toolbar icon assets into the temp directory.
    $bannerSidePath   = Join-Path $work 'BannerSide.bmp'
    $topBannerPath    = Join-Path $work 'TopBanner.bmp'
    $upIcoPath        = Join-Path $work 'UpIco.ico'
    $newFolderIcoPath = Join-Path $work 'NewFolderIco.ico'
    $appIconPath      = Join-Path $root 'platforms/windows/ecclesiamail.ico'
    $src256Path       = Join-Path $root 'platforms/windows/ecclesiamail-256.png'
    if (-not (Test-Path $appIconPath)) { throw "Missing application icon: $appIconPath" }
    $icon256 = if (Test-Path $src256Path) { Read-PngRgba ([IO.File]::ReadAllBytes($src256Path)) } else { $null }
    $appIcon32Path = Join-Path $work 'AppIcon32.ico'
    New-BannerSideBmp $bannerSidePath $icon256
    New-TopBannerBmp $topBannerPath $icon256
    New-BrowseIcons $upIcoPath $newFolderIcoPath
    Convert-PngIcoToDib32Ico $appIconPath $appIcon32Path

    function ConvertTo-Plain([object[]] $arguments) {
        , [object[]] @(for ($i = 0; $i -lt $arguments.Count; $i++) {
                $value = $arguments[$i]
                if ($value -is [psobject]) { $value.psobject.BaseObject } else { $value }
            })
    }
    function Invoke-Com($object, [string] $member, [object[]] $arguments = @()) {
        $object.GetType().InvokeMember($member, 'InvokeMethod', $null, $object, (ConvertTo-Plain $arguments))
    }
    function Get-ComProperty($object, [string] $member, [object[]] $arguments = @()) {
        $object.GetType().InvokeMember($member, 'GetProperty', $null, $object, (ConvertTo-Plain $arguments))
    }
    function Set-ComProperty($object, [string] $member, [object[]] $arguments) {
        [void] $object.GetType().InvokeMember($member, 'SetProperty', $null, $object, (ConvertTo-Plain $arguments))
    }

    $installer = New-Object -ComObject WindowsInstaller.Installer
    Remove-Item -Force -ErrorAction SilentlyContinue $msi
    $db = Invoke-Com $installer 'OpenDatabase' @($msi, 3) # msiOpenDatabaseModeCreate

    # Switch the MSI database string pool to UTF-8 (code page 65001) so crisp Unicode glyphs
    # like wide-angle chevrons render cleanly across Windows 10/11 while SummaryInformation stays ASCII/1252.
    $codepageIdt = Join-Path $work '_ForceCodepage.idt'
    [IO.File]::WriteAllText($codepageIdt, "`r`n`r`n65001`t_ForceCodepage`r`n", [Text.Encoding]::ASCII)
    [void] (Invoke-Com $db 'Import' @($work, '_ForceCodepage.idt'))

    function Invoke-Sql([string] $sql, $record = $null) {
        $view = Invoke-Com $db 'OpenView' @($sql)
        if ($null -eq $record) { [void] (Invoke-Com $view 'Execute') } else { [void] (Invoke-Com $view 'Execute' @($record)) }
        [void] (Invoke-Com $view 'Close')
    }

    $tables = [ordered] @{
        Property               = '`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`'
        Directory              = '`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`'
        Component              = '`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`'
        Feature                = '`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`'
        FeatureComponents      = '`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`'
        File                   = '`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL LOCALIZABLE, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`'
        Media                  = '`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64) LOCALIZABLE, `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`'
        Registry               = '`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL LOCALIZABLE, `Name` CHAR(255) LOCALIZABLE, `Value` LONGCHAR LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`'
        RemoveFile             = '`FileKey` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) LOCALIZABLE, `DirProperty` CHAR(72) NOT NULL, `InstallMode` SHORT NOT NULL PRIMARY KEY `FileKey`'
        Shortcut               = '`Shortcut` CHAR(72) NOT NULL, `Directory_` CHAR(72) NOT NULL, `Name` CHAR(128) NOT NULL LOCALIZABLE, `Component_` CHAR(72) NOT NULL, `Target` CHAR(72) NOT NULL, `Arguments` CHAR(255), `Description` CHAR(255) LOCALIZABLE, `Hotkey` SHORT, `Icon_` CHAR(72), `IconIndex` SHORT, `ShowCmd` SHORT, `WkDir` CHAR(72) PRIMARY KEY `Shortcut`'
        MsiShortcutProperty    = '`MsiShortcutProperty` CHAR(72) NOT NULL, `Shortcut_` CHAR(72) NOT NULL, `PropertyKey` CHAR(255) NOT NULL, `PropVariantValue` CHAR(255) NOT NULL PRIMARY KEY `MsiShortcutProperty`'
        Upgrade                = '`UpgradeCode` CHAR(38) NOT NULL, `VersionMin` CHAR(20), `VersionMax` CHAR(20), `Language` CHAR(255), `Attributes` LONG NOT NULL, `Remove` CHAR(255), `ActionProperty` CHAR(72) NOT NULL PRIMARY KEY `UpgradeCode`, `VersionMin`, `VersionMax`, `Language`, `Attributes`'
        AppSearch              = '`Property` CHAR(72) NOT NULL, `Signature_` CHAR(72) NOT NULL PRIMARY KEY `Property`, `Signature_`'
        RegLocator             = '`Signature_` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL, `Name` CHAR(255), `Type` SHORT PRIMARY KEY `Signature_`'
        Signature              = '`Signature` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `MinVersion` CHAR(20), `MaxVersion` CHAR(20), `MinSize` LONG, `MaxSize` LONG, `MinDate` LONG, `MaxDate` LONG, `Languages` CHAR(255) PRIMARY KEY `Signature`'
        CompLocator            = '`Signature_` CHAR(72) NOT NULL, `ComponentId` CHAR(38) NOT NULL, `Type` SHORT PRIMARY KEY `Signature_`'
        DrLocator              = '`Signature_` CHAR(72) NOT NULL, `Parent` CHAR(72), `Path` CHAR(255), `Depth` SHORT PRIMARY KEY `Signature_`'
        IniLocator             = '`Signature_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `Section` CHAR(96) NOT NULL, `Key` CHAR(128) NOT NULL, `Field` SHORT, `Type` SHORT PRIMARY KEY `Signature_`'
        LaunchCondition        = '`Condition` CHAR(255) NOT NULL, `Description` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Condition`'
        CustomAction           = '`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`'
        InstallExecuteSequence = '`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`'
        InstallUISequence      = '`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`'
        AdminExecuteSequence   = '`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`'
        AdminUISequence        = '`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`'
        Icon                   = '`Name` CHAR(72) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`'
        Binary                 = '`Name` CHAR(72) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`'
        TextStyle              = '`TextStyle` CHAR(72) NOT NULL, `FaceName` CHAR(32) NOT NULL, `Size` SHORT NOT NULL, `Color` LONG, `StyleBits` SHORT PRIMARY KEY `TextStyle`'
        Dialog                 = '`Dialog` CHAR(72) NOT NULL, `HCentering` SHORT NOT NULL, `VCentering` SHORT NOT NULL, `Width` SHORT NOT NULL, `Height` SHORT NOT NULL, `Attributes` LONG, `Title` CHAR(128) LOCALIZABLE, `Control_First` CHAR(50) NOT NULL, `Control_Default` CHAR(50), `Control_Cancel` CHAR(50) PRIMARY KEY `Dialog`'
        Control                = '`Dialog_` CHAR(72) NOT NULL, `Control` CHAR(50) NOT NULL, `Type` CHAR(20) NOT NULL, `X` SHORT NOT NULL, `Y` SHORT NOT NULL, `Width` SHORT NOT NULL, `Height` SHORT NOT NULL, `Attributes` LONG, `Property` CHAR(50), `Text` LONGCHAR LOCALIZABLE, `Control_Next` CHAR(50), `Help` CHAR(50) LOCALIZABLE PRIMARY KEY `Dialog_`, `Control`'
        ControlEvent           = '`Dialog_` CHAR(72) NOT NULL, `Control_` CHAR(50) NOT NULL, `Event` CHAR(50) NOT NULL, `Argument` CHAR(255) NOT NULL, `Condition` CHAR(255) NOT NULL, `Ordering` SHORT PRIMARY KEY `Dialog_`, `Control_`, `Event`, `Argument`, `Condition`'
        ControlCondition       = '`Dialog_` CHAR(72) NOT NULL, `Control_` CHAR(50) NOT NULL, `Action` CHAR(50) NOT NULL, `Condition` CHAR(255) NOT NULL PRIMARY KEY `Dialog_`, `Control_`, `Action`, `Condition`'
        RadioButton            = '`Property` CHAR(72) NOT NULL, `Order` SHORT NOT NULL, `Value` CHAR(64) NOT NULL, `X` SHORT NOT NULL, `Y` SHORT NOT NULL, `Width` SHORT NOT NULL, `Height` SHORT NOT NULL, `Text` CHAR(255) LOCALIZABLE, `Help` CHAR(50) LOCALIZABLE PRIMARY KEY `Property`, `Order`'
        CheckBox               = '`Property` CHAR(72) NOT NULL, `Value` CHAR(64) PRIMARY KEY `Property`'
        EventMapping           = '`Dialog_` CHAR(72) NOT NULL, `Control_` CHAR(50) NOT NULL, `Event` CHAR(50) NOT NULL, `Attribute` CHAR(50) NOT NULL PRIMARY KEY `Dialog_`, `Control_`, `Event`'
        UIText                 = '`Key` CHAR(72) NOT NULL, `Text` CHAR(255) LOCALIZABLE PRIMARY KEY `Key`'
        ActionText             = '`Action` CHAR(72) NOT NULL, `Description` CHAR(255) LOCALIZABLE, `Template` CHAR(255) LOCALIZABLE PRIMARY KEY `Action`'
        Error                  = '`Error` SHORT NOT NULL, `Message` LONGCHAR LOCALIZABLE PRIMARY KEY `Error`'
    }
    foreach ($table in $tables.Keys) { Invoke-Sql "CREATE TABLE ``$table`` ($($tables[$table]))" }

    function Add-Row([string] $table, [object[]] $values) {
        $columns = @([regex]::Matches(($tables[$table] -split 'PRIMARY KEY')[0], '`([^`]+)`') | ForEach-Object { $_.Groups[1].Value })
        if ($columns.Count -ne $values.Count) { throw "$table takes $($columns.Count) values, got $($values.Count)" }
        $record = Invoke-Com $installer 'CreateRecord' @($values.Count)
        for ($i = 0; $i -lt $values.Count; $i++) {
            $value = $values[$i]
            if ($null -eq $value) { continue }
            if ($value -is [int]) { Set-ComProperty $record 'IntegerData' @(($i + 1), $value) }
            else { Set-ComProperty $record 'StringData' @(($i + 1), [string] $value) }
        }
        $list = ($columns | ForEach-Object { "``$_``" }) -join ', '
        $marks = (@('?') * $values.Count) -join ', '
        Invoke-Sql "INSERT INTO ``$table`` ($list) VALUES ($marks)" $record
    }

    function Add-Stream([string] $table, [string] $streamName, [string] $filePath) {
        $view = Invoke-Com $db 'OpenView' @("SELECT ``Name``, ``Data`` FROM ``$table``")
        $record = Invoke-Com $installer 'CreateRecord' @(2)
        Set-ComProperty $record 'StringData' @(1, $streamName)
        [void] (Invoke-Com $record 'SetStream' @(2, $filePath))
        [void] (Invoke-Com $view 'Modify' @(1, $record)) # msiViewModifyInsert
        [void] (Invoke-Com $view 'Close')
    }

    # --- Properties (MSI 5.0 Single Package Authoring defaults) ---
    $productCode = "{$([guid]::NewGuid().ToString().ToUpper())}"
    $properties = [ordered] @{
        ProductCode            = $productCode
        ProductName            = 'EcclesiaMail'
        ProductVersion         = $version
        ProductLanguage        = '1033'
        Manufacturer           = 'EccleSoft Labs'
        UpgradeCode            = $UpgradeCode
        # Single Package Authoring: defaults to existing installed scope if detected, else Current User (zero UAC).
        ALLUSERS               = '2'
        MSIINSTALLPERUSER      = '1'
        INSTALLSCOPE           = 'PerUser'
        SCOPESUMMARY           = 'Current user only (no administrator privileges required)'
        REGISTERFILETYPES      = '1'
        FILEASSOCSUMMARY       = 'Register for mailto: links and email/calendar files (.eml, .mbox, .ics)'
        AUTOCHECKUPDATES       = '1'
        UPDATESUMMARY          = 'Check for software updates automatically on startup'
        OPENDEFAULTAPPS        = '1'
        DEFAULTAPPSURI         = 'ms-settings:defaultapps?registeredAppUser=EcclesiaMail'
        LAUNCHAPP              = '1'
        _BrowseProperty        = 'INSTALLDIR'
        ARPNOMODIFY            = '1'
        ARPPRODUCTICON         = 'AppIcon.ico'
        DefaultUIFont          = 'DlgFont8'
        ErrorDialog            = 'ErrorDialog'
        SecureCustomProperties = 'OLDERFOUND;NEWERFOUND;INSTALLDIR;ALLUSERS;MSIINSTALLPERUSER;INSTALLSCOPE;LAUNCHAPP;REGISTERFILETYPES;AUTOCHECKUPDATES;OPENDEFAULTAPPS;DEFAULTAPPSURI;MAILTOUSERCHOICE;MAILTOUSERCHOICELATEST;MACHINEINSTALLDIR;USERINSTALLDIR;USERCUSTOMDIR;MAINTMODE;EXISTINGUSERDIR;EXISTINGMACHINEDIR;EXISTINGUSERVER;EXISTINGMACHINEVER'
    }
    foreach ($key in $properties.Keys) { Add-Row Property @($key, $properties[$key]) }

    # --- Directories ---
    Add-Row Directory @('TARGETDIR', $null, 'SourceDir')
    Add-Row Directory @('LocalAppDataFolder', 'TARGETDIR', '.')
    Add-Row Directory @('UserPrograms', 'LocalAppDataFolder', 'Programs')
    Add-Row Directory @('INSTALLDIR', 'UserPrograms', 'ECCLES~1|EcclesiaMail')
    Add-Row Directory @('ProgramFiles64Folder', 'TARGETDIR', '.')
    Add-Row Directory @('ProgramMenuFolder', 'TARGETDIR', '.')
    Add-Row Directory @('System64Folder', 'TARGETDIR', '.')
    Add-Row Directory @('WindowsFolder', 'TARGETDIR', '.')

    # --- Components, Features, Files, Media ---
    # 4: registry KeyPath (switches HKCU/HKLM via Root = -1); 256: 64-bit component.
    Add-Row Component @('App', $AppComponentId, 'INSTALLDIR', 260, $null, 'AppInstalled')
    if ($includeCli) {
        Add-Row Component @('Cli', $CliComponentId, 'INSTALLDIR', 260, $null, 'CliInstalled')
    }
    Add-Row Component @('StartMenu', $ShortcutComponentId, 'ProgramMenuFolder', 260, $null, 'ShortcutInstalled')
    Add-Row Component @('FileAssoc', $FileAssocComponentId, 'INSTALLDIR', 260, 'REGISTERFILETYPES = "1"', 'FileAssocRegistered')
    Add-Row Component @('MailtoAssoc', $MailtoAssocComponentId, 'INSTALLDIR', 260, 'REGISTERFILETYPES = "1"', 'MailtoAssocRegistered')

    Add-Row Feature @('Main', $null, 'EcclesiaMail', 'Sovereign local-first email, calendar, and contacts workspace', 1, 1, 'INSTALLDIR', 0)
    Add-Row FeatureComponents @('Main', 'App')
    if ($includeCli) {
        Add-Row FeatureComponents @('Main', 'Cli')
    }
    Add-Row FeatureComponents @('Main', 'StartMenu')
    Add-Row FeatureComponents @('Main', 'FileAssoc')
    Add-Row FeatureComponents @('Main', 'MailtoAssoc')

    $sequence = 0
    foreach ($file in $files) {
        $sequence++
        $info = Get-Item $file.Path
        $v = $info.VersionInfo
        $fileVersion = if ($v.FileMajorPart + $v.FileMinorPart + $v.FileBuildPart + $v.FilePrivatePart -gt 0) {
            "$($v.FileMajorPart).$($v.FileMinorPart).$($v.FileBuildPart).$($v.FilePrivatePart)"
        } else { $null }
        # 512: vital file.
        Add-Row File @($file.Key, $file.Component, $file.Name, [int] $info.Length, $fileVersion, $null, 512, $sequence)
    }
    Add-Row Media @(1, $sequence, $null, '#product.cab', $null, $null)

    # --- Registry (Root = -1: HKCU for per-user, HKLM for per-machine), RemoveFile, Shortcut ---
    $regKey = 'Software\EcclesiaMail\Installer'
    $appIconRef = '"[INSTALLDIR]ecclesiamail.exe",-1'
    $openCmd = '"[INSTALLDIR]ecclesiamail.exe" "%1"'
    $appDesc = 'Sovereign local-first email, calendar, and contacts workspace'

    Add-Row Registry @('AppInstalled', -1, $regKey, 'InstallDir', '[INSTALLDIR]', 'App')
    Add-Row Registry @('InstallVersion', -1, $regKey, 'Version', '[ProductVersion]', 'App')
    Add-Row Registry @('AutoCheckUpdatesPref', -1, $regKey, 'AutoCheckUpdates', '[AUTOCHECKUPDATES]', 'App')
    if ($includeCli) {
        Add-Row Registry @('CliInstalled', -1, $regKey, 'CliInstalled', '#1', 'Cli')
    }
    Add-Row Registry @('AppUserModelId', -1, 'Software\Classes\Applications\ecclesiamail.exe', 'AppUserModelID', 'com.ecclesiamail.app', 'App')
    Add-Row Registry @('AppFriendlyName', -1, 'Software\Classes\Applications\ecclesiamail.exe', 'FriendlyAppName', 'EcclesiaMail', 'App')
    Add-Row Registry @('AppDefaultIcon', -1, 'Software\Classes\Applications\ecclesiamail.exe\DefaultIcon', $null, $appIconRef, 'App')
    Add-Row Registry @('AppShellOpenIcon', -1, 'Software\Classes\Applications\ecclesiamail.exe\shell\open', 'Icon', $appIconRef, 'App')
    Add-Row Registry @('AppShellOpenCmd', -1, 'Software\Classes\Applications\ecclesiamail.exe\shell\open\command', $null, $openCmd, 'App')
    Add-Row Registry @('AppPathsExe', -1, 'Software\Microsoft\Windows\CurrentVersion\App Paths\ecclesiamail.exe', $null, '[INSTALLDIR]ecclesiamail.exe', 'App')
    Add-Row Registry @('AppPathsDir', -1, 'Software\Microsoft\Windows\CurrentVersion\App Paths\ecclesiamail.exe', 'Path', '[INSTALLDIR]', 'App')
    Add-Row Registry @('ShortcutInstalled', -1, $regKey, 'StartMenuShortcut', '#1', 'StartMenu')
    Add-Row Registry @('InstallerKey', -1, $regKey, '-', $null, 'App')

    # --- mailto: Protocol Handler & Windows Default Mail Client Registration (MailtoAssoc) ---
    Add-Row Registry @('MailtoAssocRegistered', -1, $regKey, 'MailtoAssociation', '#1', 'MailtoAssoc')
    Add-Row Registry @('MailtoProgDesc', -1, 'Software\Classes\EcclesiaMail.Mailto', $null, 'URL:MailTo Protocol', 'MailtoAssoc')
    Add-Row Registry @('MailtoProgProto', -1, 'Software\Classes\EcclesiaMail.Mailto', 'URL Protocol', '', 'MailtoAssoc')
    Add-Row Registry @('MailtoProgAumid', -1, 'Software\Classes\EcclesiaMail.Mailto', 'AppUserModelID', 'com.ecclesiamail.app', 'MailtoAssoc')
    Add-Row Registry @('MailtoProgAppName', -1, 'Software\Classes\EcclesiaMail.Mailto\Application', 'ApplicationName', 'EcclesiaMail', 'MailtoAssoc')
    Add-Row Registry @('MailtoProgAppCo', -1, 'Software\Classes\EcclesiaMail.Mailto\Application', 'ApplicationCompany', 'EccleSoft Labs', 'MailtoAssoc')
    Add-Row Registry @('MailtoProgAppDesc', -1, 'Software\Classes\EcclesiaMail.Mailto\Application', 'ApplicationDescription', $appDesc, 'MailtoAssoc')
    Add-Row Registry @('MailtoProgAppIcon', -1, 'Software\Classes\EcclesiaMail.Mailto\Application', 'ApplicationIcon', $appIconRef, 'MailtoAssoc')
    Add-Row Registry @('MailtoProgIcon', -1, 'Software\Classes\EcclesiaMail.Mailto\DefaultIcon', $null, $appIconRef, 'MailtoAssoc')
    Add-Row Registry @('MailtoProgOpenIcon', -1, 'Software\Classes\EcclesiaMail.Mailto\shell\open', 'Icon', $appIconRef, 'MailtoAssoc')
    Add-Row Registry @('MailtoProgOpenCmd', -1, 'Software\Classes\EcclesiaMail.Mailto\shell\open\command', $null, $openCmd, 'MailtoAssoc')

    # Standard Windows Email Client registration under Software\Clients\Mail\EcclesiaMail + RegisteredApplications.
    $mailClientRoot = 'Software\Clients\Mail\EcclesiaMail'
    $mailClientCaps = "$mailClientRoot\Capabilities"
    Add-Row Registry @('MailClientName', -1, $mailClientRoot, $null, 'EcclesiaMail', 'MailtoAssoc')
    Add-Row Registry @('MailClientIcon', -1, "$mailClientRoot\DefaultIcon", $null, $appIconRef, 'MailtoAssoc')
    Add-Row Registry @('MailClientOpenCmd', -1, "$mailClientRoot\shell\open\command", $null, '"[INSTALLDIR]ecclesiamail.exe"', 'MailtoAssoc')
    Add-Row Registry @('MailClientProtoDesc', -1, "$mailClientRoot\Protocols\mailto", $null, 'URL:MailTo Protocol', 'MailtoAssoc')
    Add-Row Registry @('MailClientProtoUrl', -1, "$mailClientRoot\Protocols\mailto", 'URL Protocol', '', 'MailtoAssoc')
    Add-Row Registry @('MailClientProtoIcon', -1, "$mailClientRoot\Protocols\mailto\DefaultIcon", $null, $appIconRef, 'MailtoAssoc')
    Add-Row Registry @('MailClientProtoCmd', -1, "$mailClientRoot\Protocols\mailto\shell\open\command", $null, $openCmd, 'MailtoAssoc')
    Add-Row Registry @('MailCapAppName', -1, $mailClientCaps, 'ApplicationName', 'EcclesiaMail', 'MailtoAssoc')
    Add-Row Registry @('MailCapAppDesc', -1, $mailClientCaps, 'ApplicationDescription', $appDesc, 'MailtoAssoc')
    Add-Row Registry @('MailCapAppIcon', -1, $mailClientCaps, 'ApplicationIcon', $appIconRef, 'MailtoAssoc')
    Add-Row Registry @('MailCapStartMenu', -1, "$mailClientCaps\StartMenu", 'Mail', 'EcclesiaMail', 'MailtoAssoc')
    Add-Row Registry @('MailCapUrlMailto', -1, "$mailClientCaps\URLAssociations", 'mailto', 'EcclesiaMail.Mailto', 'MailtoAssoc')

    # Mirror Capabilities under Software\EcclesiaMail\Capabilities for direct queries from in-app settings.
    $appCaps = 'Software\EcclesiaMail\Capabilities'
    Add-Row Registry @('CapAppName', -1, $appCaps, 'ApplicationName', 'EcclesiaMail', 'MailtoAssoc')
    Add-Row Registry @('CapAppDesc', -1, $appCaps, 'ApplicationDescription', $appDesc, 'MailtoAssoc')
    Add-Row Registry @('CapAppIcon', -1, $appCaps, 'ApplicationIcon', $appIconRef, 'MailtoAssoc')
    Add-Row Registry @('CapUrlMailto', -1, "$appCaps\URLAssociations", 'mailto', 'EcclesiaMail.Mailto', 'MailtoAssoc')
    Add-Row Registry @('RegAppCap', -1, 'Software\RegisteredApplications', 'EcclesiaMail', $mailClientCaps, 'MailtoAssoc')

    # --- Filetype ProgIDs (.eml -> -2, .mbox -> -3, .ics -> -4 matching crates/app/build.rs) ---
    Add-Row Registry @('FileAssocRegistered', -1, $regKey, 'FileAssociations', '#1', 'FileAssoc')
    $fileTypeSpecs = @(
        @{ Ext = '.eml';  ProgId = 'EcclesiaMail.EML';  Desc = 'EcclesiaMail Email Message';   IconId = 2 }
        @{ Ext = '.mbox'; ProgId = 'EcclesiaMail.MBOX'; Desc = 'EcclesiaMail Mailbox Archive'; IconId = 3 }
        @{ Ext = '.ics';  ProgId = 'EcclesiaMail.ICS';  Desc = 'EcclesiaMail Calendar Event';  IconId = 4 }
    )
    foreach ($ft in $fileTypeSpecs) {
        $ext = $ft.Ext
        $extTag = $ext.TrimStart('.')
        $progId = $ft.ProgId
        $iconRef = "`"[INSTALLDIR]ecclesiamail.exe`",-$($ft.IconId)"
        Add-Row Registry @("ProgDesc_$extTag", -1, "Software\Classes\$progId", $null, $ft.Desc, 'FileAssoc')
        Add-Row Registry @("ProgAumid_$extTag", -1, "Software\Classes\$progId", 'AppUserModelID', 'com.ecclesiamail.app', 'FileAssoc')
        Add-Row Registry @("ProgAppName_$extTag", -1, "Software\Classes\$progId\Application", 'ApplicationName', 'EcclesiaMail', 'FileAssoc')
        Add-Row Registry @("ProgAppCo_$extTag", -1, "Software\Classes\$progId\Application", 'ApplicationCompany', 'EccleSoft Labs', 'FileAssoc')
        Add-Row Registry @("ProgAppDesc_$extTag", -1, "Software\Classes\$progId\Application", 'ApplicationDescription', $ft.Desc, 'FileAssoc')
        Add-Row Registry @("ProgAppIcon_$extTag", -1, "Software\Classes\$progId\Application", 'ApplicationIcon', $appIconRef, 'FileAssoc')
        Add-Row Registry @("ProgIcon_$extTag", -1, "Software\Classes\$progId\DefaultIcon", $null, $iconRef, 'FileAssoc')
        Add-Row Registry @("ProgOpenIcon_$extTag", -1, "Software\Classes\$progId\shell\open", 'Icon', $iconRef, 'FileAssoc')
        Add-Row Registry @("ProgMultiSel_$extTag", -1, "Software\Classes\$progId\shell\open", 'MultiSelectModel', 'Player', 'FileAssoc')
        Add-Row Registry @("ProgCmd_$extTag", -1, "Software\Classes\$progId\shell\open\command", $null, $openCmd, 'FileAssoc')
        Add-Row Registry @("OpenWith_$extTag", -1, "Software\Classes\$ext\OpenWithProgids", $progId, '', 'FileAssoc')
        Add-Row Registry @("Supported_$extTag", -1, 'Software\Classes\Applications\ecclesiamail.exe\SupportedTypes', $ext, '', 'FileAssoc')
        Add-Row Registry @("MailCapExt_$extTag", -1, "$mailClientCaps\FileAssociations", $ext, $progId, 'FileAssoc')
        Add-Row Registry @("AppCapExt_$extTag", -1, "$appCaps\FileAssociations", $ext, $progId, 'FileAssoc')
        Add-Row Registry @("CtxVerb_$extTag", -1, "Software\Classes\SystemFileAssociations\$ext\shell\EcclesiaMail.Open", $null, 'Open in EcclesiaMail', 'FileAssoc')
        Add-Row Registry @("CtxIcon_$extTag", -1, "Software\Classes\SystemFileAssociations\$ext\shell\EcclesiaMail.Open", 'Icon', $iconRef, 'FileAssoc')
        Add-Row Registry @("CtxCmd_$extTag", -1, "Software\Classes\SystemFileAssociations\$ext\shell\EcclesiaMail.Open\command", $null, $openCmd, 'FileAssoc')
    }

    Add-Row RemoveFile @('RemoveInstallDir', 'App', $null, 'INSTALLDIR', 2)
    # Use a space in the Start Menu shortcut name ("Ecclesia Mail", matching sibling Ecclesia apps) while keeping
    # "EcclesiaMail" in the description so Windows Search matches "ecclesia", "ecclesia mail", "ecclesiamail", and "mail".
    Add-Row Shortcut @('StartMenu', 'ProgramMenuFolder', 'ECCLES~1|Ecclesia Mail', 'StartMenu', '[#ecclesiamail.exe]',
        $null, "EcclesiaMail - $appDesc", $null, $null, $null, $null, 'INSTALLDIR')
    Add-Row MsiShortcutProperty @('StartMenuAppUserModelID', 'StartMenu', 'System.AppUserModel.ID', 'com.ecclesiamail.app')

    # --- Upgrades, AppSearch, and Launch Conditions ---
    # Same or older builds are replaced (512: up to this version inclusive); a newer one stops the install (2: detect only).
    Add-Row Upgrade @($UpgradeCode, $null, $version, $null, 512, $null, 'OLDERFOUND')
    Add-Row Upgrade @($UpgradeCode, $version, $null, $null, 2, $null, 'NEWERFOUND')
    # Detect existing Current User / All Users installations (64-bit RegLocator, zero UAC needed).
    # Root 1 = HKCU (Current User), Root 2 = HKLM (All Users); Type 18 = RawValue (2) + 64-bit view (16).
    Add-Row RegLocator @('RegUserInstallDir',    1, $regKey, 'InstallDir', 18)
    Add-Row RegLocator @('RegMachineInstallDir', 2, $regKey, 'InstallDir', 18)
    Add-Row RegLocator @('RegUserInstallVer',    1, $regKey, 'Version',    18)
    Add-Row RegLocator @('RegMachineInstallVer', 2, $regKey, 'Version',    18)
    Add-Row AppSearch  @('EXISTINGUSERDIR',    'RegUserInstallDir')
    Add-Row AppSearch  @('EXISTINGMACHINEDIR', 'RegMachineInstallDir')
    Add-Row AppSearch  @('EXISTINGUSERVER',    'RegUserInstallVer')
    Add-Row AppSearch  @('EXISTINGMACHINEVER', 'RegMachineInstallVer')
    # Detect whether EcclesiaMail is already the user's default mailto: handler (Win10/11 UserChoice + Win11 24H2 UserChoiceLatest).
    Add-Row RegLocator @('MailtoUserChoiceSig', 1, 'Software\Microsoft\Windows\Shell\Associations\UrlAssociations\mailto\UserChoice', 'ProgId', 2)
    Add-Row RegLocator @('MailtoUserChoiceLatestSig', 1, 'Software\Microsoft\Windows\Shell\Associations\UrlAssociations\mailto\UserChoiceLatest\ProgId', 'ProgId', 2)
    Add-Row AppSearch @('MAILTOUSERCHOICE', 'MailtoUserChoiceSig')
    Add-Row AppSearch @('MAILTOUSERCHOICELATEST', 'MailtoUserChoiceLatestSig')
    Add-Row LaunchCondition @('NOT NEWERFOUND', 'A newer version of EcclesiaMail is already installed.')

    # --- Custom Actions ---
    Add-Row CustomAction @('MarkCustomDir', 51, 'USERCUSTOMDIR', '1')
    Add-Row CustomAction @('UncheckDefaultApps', 51, 'OPENDEFAULTAPPS', '')
    Add-Row CustomAction @('InitUserDir', 51, 'USERINSTALLDIR', '[LocalAppDataFolder]Programs\EcclesiaMail\')
    Add-Row CustomAction @('InitMachineDir', 51, 'MACHINEINSTALLDIR', '[%ProgramW6432]\EcclesiaMail\')
    Add-Row CustomAction @('InitMachineDirFallback', 51, 'MACHINEINSTALLDIR', '[ProgramFiles64Folder]EcclesiaMail\')
    Add-Row CustomAction @('AdoptExistingUserDir', 51, 'USERINSTALLDIR', '[EXISTINGUSERDIR]')
    Add-Row CustomAction @('AdoptExistingMachineDir', 51, 'MACHINEINSTALLDIR', '[EXISTINGMACHINEDIR]')
    Add-Row CustomAction @('DetectScopeMachine', 51, 'INSTALLSCOPE', 'PerMachine')
    Add-Row CustomAction @('ClearPerUserOnMachine', 51, 'MSIINSTALLPERUSER', '')
    Add-Row CustomAction @('SyncScopeUser', 51, 'INSTALLSCOPE', 'PerUser')
    Add-Row CustomAction @('SyncScopeMachine', 51, 'INSTALLSCOPE', 'PerMachine')
    Add-Row CustomAction @('SetScopeSummaryUser', 51, 'SCOPESUMMARY', 'Current user only (no administrator privileges required)')
    Add-Row CustomAction @('SetScopeSummaryMachine', 51, 'SCOPESUMMARY', 'All users on this computer (requires administrator privileges)')
    Add-Row CustomAction @('SetDefaultAppsUriUser', 51, 'DEFAULTAPPSURI', 'ms-settings:defaultapps?registeredAppUser=EcclesiaMail')
    Add-Row CustomAction @('SetDefaultAppsUriMachine', 51, 'DEFAULTAPPSURI', 'ms-settings:defaultapps?registeredAppMachine=EcclesiaMail')
    Add-Row CustomAction @('SetInstallDirUser', 35, 'INSTALLDIR', '[USERINSTALLDIR]')
    Add-Row CustomAction @('SetInstallDirMachine', 35, 'INSTALLDIR', '[MACHINEINSTALLDIR]')

    # Type 98 = 34 (EXE in Directory) + 64 (synchronous, ignore exit code): requests graceful WM_CLOSE via
    # CloseMainWindow() and waits up to 5 seconds so active SQLite WAL checkpoints complete cleanly before
    # falling back to forced termination for any hung process.
    $stopRunningCmd = '"[System64Folder]WindowsPowerShell\v1.0\powershell.exe" -NoP -NonI -W Hidden -C "Get-Process ecclesiamail -EA 0|ForEach CloseMainWindow;Wait-Process -Name ecclesiamail -Timeout 5 -EA 0;Stop-Process -Name ecclesiamail -Force -EA 0;exit 0"'
    Add-Row CustomAction @('StopRunningApp', 98, 'System64Folder', $stopRunningCmd)
    # Type 98: invokes ecclesiamail.exe --refresh-shell to broadcast SHChangeNotify(SHCNE_ASSOCCHANGED).
    Add-Row CustomAction @('RefreshShell', 98, 'INSTALLDIR', '"[INSTALLDIR]ecclesiamail.exe" --refresh-shell')
    # Type 226 = 34 (EXE in Directory) + 192 (async, ignore exit code): invoked unelevated from ExitDialog.
    Add-Row CustomAction @('OpenDefaultApps', 226, 'WindowsFolder', '"[WindowsFolder]explorer.exe" "[DEFAULTAPPSURI]"')
    Add-Row CustomAction @('LaunchApp', 226, 'INSTALLDIR', '"[INSTALLDIR]ecclesiamail.exe"')

    # --- Text Styles ---
    # Color is BGR (65536*B + 256*G + R): deep obsidian-indigo (#191E2D), blue (#0066CC), amber (#B45309), slate (#555555).
    $obsidianBgr = (65536 * 45) + (256 * 30) + 25
    $accentBgr   = (65536 * 204) + (256 * 102) + 0
    $amberBgr    = (65536 * 9) + (256 * 83) + 180
    $mutedBgr    = (65536 * 85) + (256 * 85) + 85
    Add-Row TextStyle @('DlgFont8', 'Segoe UI', 9, $null, 0)
    Add-Row TextStyle @('DlgFontBold8', 'Segoe UI', 9, $null, 1)
    Add-Row TextStyle @('NavBtnFont', 'Segoe UI', 10, $null, 0)
    Add-Row TextStyle @('DlgTitleFont', 'Segoe UI', 13, $obsidianBgr, 1)
    Add-Row TextStyle @('BannerTitleFont', 'Segoe UI', 10, $obsidianBgr, 1)
    Add-Row TextStyle @('DetectInfoFont', 'Segoe UI', 9, $accentBgr, 1)
    Add-Row TextStyle @('DetectWarnFont', 'Segoe UI', 9, $amberBgr, 1)
    Add-Row TextStyle @('DetectNoneFont', 'Segoe UI', 9, $mutedBgr, 1)

    # --- Control Attribute Constants ---
    $ATTR_VISIBLE       = 1
    $ATTR_ENABLED       = 2
    $ATTR_SUNKEN        = 4
    $ATTR_INDIRECT      = 8
    $ATTR_TRANSPARENT   = 65536
    $ATTR_NOPREFIX      = 131072
    $ATTR_PROGRESS95    = 65536
    $ATTR_REMOVABLE_VOL = 65536
    $ATTR_FIXED_VOL     = 131072
    $ATTR_REMOTE_VOL    = 262144
    $ATTR_ICON          = 524288
    $ATTR_FIXED_SIZE    = 1048576
    $ATTR_ICON_16       = 2097152
    $ATTR_ICON_32       = 4194304
    $ATTR_ELEVATION     = 8388608

    $CTL_BTN            = $ATTR_VISIBLE -bor $ATTR_ENABLED
    $CTL_BTN_DISABLED   = $ATTR_VISIBLE
    $CTL_BTN_ELEVATED   = $CTL_BTN -bor $ATTR_ELEVATION
    $CTL_BTN_ICON16     = $CTL_BTN -bor $ATTR_ICON -bor $ATTR_FIXED_SIZE -bor $ATTR_ICON_16
    $CTL_ICON_32        = $ATTR_VISIBLE -bor $ATTR_ICON -bor $ATTR_FIXED_SIZE -bor $ATTR_ICON_32
    $CTL_TEXT           = $ATTR_VISIBLE -bor $ATTR_ENABLED
    $CTL_TEXT_BANNER    = $CTL_TEXT -bor $ATTR_TRANSPARENT
    $CTL_TEXT_PATH      = $CTL_TEXT -bor $ATTR_NOPREFIX
    $CTL_PATHEDIT       = $CTL_BTN -bor $ATTR_SUNKEN
    $CTL_PATHEDIT_IND   = $CTL_PATHEDIT -bor $ATTR_INDIRECT
    $CTL_DIRCOMBO       = $CTL_BTN -bor $ATTR_INDIRECT -bor $ATTR_REMOVABLE_VOL -bor $ATTR_FIXED_VOL -bor $ATTR_REMOTE_VOL
    $CTL_DIRLIST        = $CTL_BTN -bor $ATTR_SUNKEN -bor $ATTR_INDIRECT
    $CTL_PROGRESS       = $ATTR_VISIBLE -bor $ATTR_PROGRESS95

    $DLG_MODAL          = 3      # Visible | Modal
    $DLG_WIZARD         = 7      # Visible | Modal | Minimize
    $DLG_MODELESS       = 5      # Visible | Minimize
    $DLG_ERROR          = 65539  # Visible | Modal | Error

    $dlgTitle = '[ProductName] Setup'
    $backBtnLabel = '{\NavBtnFont}' + ([char]0x276E) + '  &Back'
    $nextBtnLabel = '{\NavBtnFont}&Next  ' + ([char]0x276F)

    function Add-InteriorFrame([string] $dialog, [string] $titleText, [string] $subtitleText) {
        Add-Row Control @($dialog, 'BannerBitmap', 'Bitmap', 0, 0, 370, 44, $ATTR_VISIBLE, $null, 'TopBanner', $null, $null)
        Add-Row Control @($dialog, 'BannerLine', 'Line', 0, 44, 370, 0, $ATTR_VISIBLE, $null, $null, $null, $null)
        Add-Row Control @($dialog, 'Title', 'Text', 15, 6, 305, 15, $CTL_TEXT_BANNER, $null, "{\BannerTitleFont}$titleText", $null, $null)
        Add-Row Control @($dialog, 'Description', 'Text', 15, 23, 305, 18, $CTL_TEXT_BANNER, $null, $subtitleText, $null, $null)
        Add-Row Control @($dialog, 'BottomLine', 'Line', 0, 234, 370, 0, $ATTR_VISIBLE, $null, $null, $null, $null)
    }

    function Add-ExteriorFrame([string] $dialog) {
        Add-Row Control @($dialog, 'SideBitmap', 'Bitmap', 0, 0, 110, 234, $ATTR_VISIBLE, $null, 'BannerSide', $null, $null)
        Add-Row Control @($dialog, 'BottomLine', 'Line', 0, 234, 370, 0, $ATTR_VISIBLE, $null, $null, $null, $null)
    }

    # =========================================================================
    # 1. PrepareDialog (modeless, shown briefly while costing runs)
    # =========================================================================
    Add-Row Dialog @('PrepareDialog', 50, 50, 370, 270, $DLG_MODELESS, $dlgTitle, 'Cancel', 'Cancel', 'Cancel')
    Add-InteriorFrame 'PrepareDialog' 'Preparing to Install' 'Please wait while Windows prepares EcclesiaMail Setup.'
    Add-Row Control @('PrepareDialog', 'WaitText', 'Text', 22, 84, 326, 36, $CTL_TEXT, $null,
        'Windows Installer is computing space requirements and preparing the installation wizard...', $null, $null)
    Add-Row Control @('PrepareDialog', 'Back', 'PushButton', 207, 243, 46, 17, $CTL_BTN_DISABLED, $null, $backBtnLabel, $null, $null)
    Add-Row Control @('PrepareDialog', 'Next', 'PushButton', 259, 243, 46, 17, $CTL_BTN_DISABLED, $null, $nextBtnLabel, $null, $null)
    Add-Row Control @('PrepareDialog', 'Cancel', 'PushButton', 311, 243, 46, 17, $CTL_BTN, $null, 'Cancel', 'Cancel', $null)
    Add-Row ControlEvent @('PrepareDialog', 'Cancel', 'SpawnDialog', 'CancelDialog', '1', 1)

    # =========================================================================
    # 2. WelcomeDialog (fresh install / upgrade entry)
    # =========================================================================
    Add-Row Dialog @('WelcomeDialog', 50, 50, 370, 270, $DLG_WIZARD, $dlgTitle, 'Next', 'Next', 'Cancel')
    Add-ExteriorFrame 'WelcomeDialog'
    Add-Row Control @('WelcomeDialog', 'Title', 'Text', 124, 20, 232, 32, $CTL_TEXT, $null,
        '{\DlgTitleFont}Welcome to EcclesiaMail Setup', $null, $null)
    Add-Row Control @('WelcomeDialog', 'Intro', 'Text', 124, 62, 232, 36, $CTL_TEXT, $null,
        'This wizard will install EcclesiaMail [ProductVersion] on your computer.', $null, $null)
    Add-Row Control @('WelcomeDialog', 'Details', 'Text', 124, 102, 232, 54, $CTL_TEXT, $null,
        'You can choose to install just for your account (no administrator rights needed) or for all users on this computer, and pick any destination folder.', $null, $null)
    Add-Row Control @('WelcomeDialog', 'Prompt', 'Text', 124, 176, 232, 28, $CTL_TEXT, $null,
        'Click Next to continue, or Cancel to exit Setup.', $null, $null)
    Add-Row Control @('WelcomeDialog', 'Back', 'PushButton', 207, 243, 46, 17, $CTL_BTN_DISABLED, $null, $backBtnLabel, $null, $null)
    Add-Row Control @('WelcomeDialog', 'Next', 'PushButton', 259, 243, 46, 17, $CTL_BTN, $null, $nextBtnLabel, 'Cancel', $null)
    Add-Row Control @('WelcomeDialog', 'Cancel', 'PushButton', 311, 243, 46, 17, $CTL_BTN, $null, 'Cancel', 'Next', $null)
    Add-Row ControlEvent @('WelcomeDialog', 'Next', 'NewDialog', 'ScopeDialog', '1', 1)
    Add-Row ControlEvent @('WelcomeDialog', 'Cancel', 'SpawnDialog', 'CancelDialog', '1', 1)

    # =========================================================================
    # 3. ScopeDialog (Per-User vs Per-Machine + Detected Existing Installation)
    # =========================================================================
    Add-Row Dialog @('ScopeDialog', 50, 50, 370, 270, $DLG_WIZARD, $dlgTitle, 'ScopeGroup', 'Next', 'Cancel')
    Add-InteriorFrame 'ScopeDialog' 'Installation Scope' 'Choose who should be able to use EcclesiaMail on this computer.'
    Add-Row Control @('ScopeDialog', 'ScopePrompt', 'Text', 22, 52, 326, 12, $CTL_TEXT, $null,
        'Select how you want to install EcclesiaMail:', $null, $null)
    Add-Row Control @('ScopeDialog', 'ScopeGroup', 'RadioButtonGroup', 22, 66, 326, 76, $CTL_BTN, 'INSTALLSCOPE', $null, 'Back', $null)
    Add-Row RadioButton @('INSTALLSCOPE', 1, 'PerUser', 4, 2, 318, 34,
        '{\DlgFontBold8}Install just for me (Current User): Installs in your user profile. No administrator permission needed; supports instant in-app updates.', $null)
    Add-Row RadioButton @('INSTALLSCOPE', 2, 'PerMachine', 4, 38, 318, 34,
        '{\DlgFontBold8}Install for all users on this computer (Administrator): Installs in Program Files and Common Start Menu. Requires UAC elevation.', $null)

    # Native GroupBox displaying detected existing installation scope and directory
    Add-Row Control @('ScopeDialog', 'ExistingGroup', 'GroupBox', 22, 148, 326, 60, $ATTR_VISIBLE, $null,
        'Current installation on this computer', $null, $null)
    Add-Row Control @('ScopeDialog', 'ExistingStatusUser', 'Text', 32, 161, 306, 14, $CTL_TEXT, $null,
        '{\DetectInfoFont}Detected: Installed for Current User only', $null, $null)
    Add-Row Control @('ScopeDialog', 'ExistingStatusMachine', 'Text', 32, 161, 306, 14, $CTL_TEXT, $null,
        '{\DetectInfoFont}Detected: Installed for All Users (Administrator)', $null, $null)
    Add-Row Control @('ScopeDialog', 'ExistingStatusBoth', 'Text', 32, 161, 306, 14, $CTL_TEXT, $null,
        '{\DetectWarnFont}Detected: Both Current User and All Users installations exist', $null, $null)
    Add-Row Control @('ScopeDialog', 'ExistingStatusNone', 'Text', 32, 161, 306, 14, $CTL_TEXT, $null,
        '{\DetectNoneFont}No existing installation detected', $null, $null)
    Add-Row Control @('ScopeDialog', 'ExistingPathUserOnly', 'Text', 32, 176, 306, 28, $CTL_TEXT_PATH, $null,
        'Folder: [EXISTINGUSERDIR]', $null, $null)
    Add-Row Control @('ScopeDialog', 'ExistingPathMachineOnly', 'Text', 32, 176, 306, 28, $CTL_TEXT_PATH, $null,
        'Folder: [EXISTINGMACHINEDIR]', $null, $null)
    Add-Row Control @('ScopeDialog', 'ExistingPathNone', 'Text', 32, 176, 306, 28, $CTL_TEXT, $null,
        'This will perform a fresh installation of EcclesiaMail.', $null, $null)
    Add-Row Control @('ScopeDialog', 'ExistingPathBothUser', 'Text', 32, 176, 306, 14, $CTL_TEXT_PATH, $null,
        'Current User: [EXISTINGUSERDIR]', $null, $null)
    Add-Row Control @('ScopeDialog', 'ExistingPathBothMachine', 'Text', 32, 191, 306, 14, $CTL_TEXT_PATH, $null,
        'All Users: [EXISTINGMACHINEDIR]', $null, $null)

    Add-Row Control @('ScopeDialog', 'ScopeHint', 'Text', 22, 214, 326, 14, $CTL_TEXT, $null,
        'You will be able to review or change the installation folder on the next screen.', $null, $null)
    Add-Row Control @('ScopeDialog', 'Back', 'PushButton', 207, 243, 46, 17, $CTL_BTN, $null, $backBtnLabel, 'Next', $null)
    Add-Row Control @('ScopeDialog', 'Next', 'PushButton', 259, 243, 46, 17, $CTL_BTN, $null, $nextBtnLabel, 'Cancel', $null)
    Add-Row Control @('ScopeDialog', 'Cancel', 'PushButton', 311, 243, 46, 17, $CTL_BTN, $null, 'Cancel', 'ScopeGroup', $null)

    Add-Row ControlCondition @('ScopeDialog', 'ExistingStatusUser',      'Show', 'EXISTINGUSERDIR AND NOT EXISTINGMACHINEDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingStatusUser',      'Hide', 'NOT EXISTINGUSERDIR OR EXISTINGMACHINEDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingPathUserOnly',    'Show', 'EXISTINGUSERDIR AND NOT EXISTINGMACHINEDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingPathUserOnly',    'Hide', 'NOT EXISTINGUSERDIR OR EXISTINGMACHINEDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingStatusMachine',   'Show', 'EXISTINGMACHINEDIR AND NOT EXISTINGUSERDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingStatusMachine',   'Hide', 'NOT EXISTINGMACHINEDIR OR EXISTINGUSERDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingPathMachineOnly', 'Show', 'EXISTINGMACHINEDIR AND NOT EXISTINGUSERDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingPathMachineOnly', 'Hide', 'NOT EXISTINGMACHINEDIR OR EXISTINGUSERDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingStatusBoth',      'Show', 'EXISTINGUSERDIR AND EXISTINGMACHINEDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingStatusBoth',      'Hide', 'NOT EXISTINGUSERDIR OR NOT EXISTINGMACHINEDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingPathBothUser',    'Show', 'EXISTINGUSERDIR AND EXISTINGMACHINEDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingPathBothUser',    'Hide', 'NOT EXISTINGUSERDIR OR NOT EXISTINGMACHINEDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingPathBothMachine', 'Show', 'EXISTINGUSERDIR AND EXISTINGMACHINEDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingPathBothMachine', 'Hide', 'NOT EXISTINGUSERDIR OR NOT EXISTINGMACHINEDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingStatusNone',      'Show', 'NOT EXISTINGUSERDIR AND NOT EXISTINGMACHINEDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingStatusNone',      'Hide', 'EXISTINGUSERDIR OR EXISTINGMACHINEDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingPathNone',        'Show', 'NOT EXISTINGUSERDIR AND NOT EXISTINGMACHINEDIR')
    Add-Row ControlCondition @('ScopeDialog', 'ExistingPathNone',        'Hide', 'EXISTINGUSERDIR OR EXISTINGMACHINEDIR')

    Add-Row ControlEvent @('ScopeDialog', 'Back', 'NewDialog', 'WelcomeDialog', '1', 1)
    Add-Row ControlEvent @('ScopeDialog', 'Next', '[ALLUSERS]', '2', 'INSTALLSCOPE = "PerUser"', 1)
    Add-Row ControlEvent @('ScopeDialog', 'Next', '[MSIINSTALLPERUSER]', '1', 'INSTALLSCOPE = "PerUser"', 2)
    Add-Row ControlEvent @('ScopeDialog', 'Next', '[SCOPESUMMARY]', 'Current user only (no administrator privileges required)', 'INSTALLSCOPE = "PerUser"', 3)
    Add-Row ControlEvent @('ScopeDialog', 'Next', '[DEFAULTAPPSURI]', 'ms-settings:defaultapps?registeredAppUser=EcclesiaMail', 'INSTALLSCOPE = "PerUser"', 4)
    Add-Row ControlEvent @('ScopeDialog', 'Next', '[INSTALLDIR]', '[USERINSTALLDIR]', 'INSTALLSCOPE = "PerUser" AND (NOT USERCUSTOMDIR OR INSTALLDIR = MACHINEINSTALLDIR)', 5)
    Add-Row ControlEvent @('ScopeDialog', 'Next', 'SetTargetPath', 'INSTALLDIR', 'INSTALLSCOPE = "PerUser"', 6)

    Add-Row ControlEvent @('ScopeDialog', 'Next', '[MSIINSTALLPERUSER]', '{}', 'INSTALLSCOPE = "PerMachine"', 7)
    Add-Row ControlEvent @('ScopeDialog', 'Next', '[ALLUSERS]', '2', 'INSTALLSCOPE = "PerMachine"', 8)
    Add-Row ControlEvent @('ScopeDialog', 'Next', '[SCOPESUMMARY]', 'All users on this computer (requires administrator privileges)', 'INSTALLSCOPE = "PerMachine"', 9)
    Add-Row ControlEvent @('ScopeDialog', 'Next', '[DEFAULTAPPSURI]', 'ms-settings:defaultapps?registeredAppMachine=EcclesiaMail', 'INSTALLSCOPE = "PerMachine"', 10)
    Add-Row ControlEvent @('ScopeDialog', 'Next', '[INSTALLDIR]', '[MACHINEINSTALLDIR]', 'INSTALLSCOPE = "PerMachine" AND (NOT USERCUSTOMDIR OR INSTALLDIR = USERINSTALLDIR)', 11)
    Add-Row ControlEvent @('ScopeDialog', 'Next', 'SetTargetPath', 'INSTALLDIR', 'INSTALLSCOPE = "PerMachine"', 12)
    Add-Row ControlEvent @('ScopeDialog', 'Next', 'NewDialog', 'FolderDialog', '1', 13)
    Add-Row ControlEvent @('ScopeDialog', 'Cancel', 'SpawnDialog', 'CancelDialog', '1', 1)

    # =========================================================================
    # 4. FolderDialog (Custom directory PathEdit + Browse... + Associations + Updates)
    # =========================================================================
    Add-Row Dialog @('FolderDialog', 50, 50, 370, 270, $DLG_WIZARD, $dlgTitle, 'FolderEdit', 'Next', 'Cancel')
    Add-InteriorFrame 'FolderDialog' 'Destination Folder' 'Click Next to install to the default folder, or choose any folder below.'
    Add-Row Control @('FolderDialog', 'FolderLabel', 'Text', 22, 62, 326, 14, $CTL_TEXT, $null,
        '&Install EcclesiaMail to:', $null, $null)
    Add-Row Control @('FolderDialog', 'FolderEdit', 'PathEdit', 22, 78, 252, 18, $CTL_PATHEDIT, 'INSTALLDIR', $null, 'Browse', $null)
    Add-Row Control @('FolderDialog', 'Browse', 'PushButton', 282, 78, 66, 18, $CTL_BTN, $null, 'B&rowse...', 'FileAssocCheckBox', $null)
    Add-Row Control @('FolderDialog', 'ScopeLabel', 'Text', 22, 104, 326, 14, $CTL_TEXT, $null,
        '{\DlgFontBold8}Selected scope:', $null, $null)
    Add-Row Control @('FolderDialog', 'ScopeInfo', 'Text', 22, 118, 326, 16, $CTL_TEXT_PATH, $null,
        '[SCOPESUMMARY]', $null, $null)
    Add-Row Control @('FolderDialog', 'FolderHint', 'Text', 22, 138, 326, 22, $CTL_TEXT, $null,
        'Type any valid folder path directly above or click Browse to pick or create a folder on any drive.', $null, $null)
    Add-Row Control @('FolderDialog', 'FileAssocCheckBox', 'CheckBox', 22, 166, 326, 28, $CTL_BTN, 'REGISTERFILETYPES',
        '&Register EcclesiaMail for mailto: links and supported email/calendar files (.eml, .mbox, .ics)', 'UpdateNotifyCheckBox', $null)
    Add-Row CheckBox @('REGISTERFILETYPES', '1')
    Add-Row Control @('FolderDialog', 'UpdateNotifyCheckBox', 'CheckBox', 22, 198, 326, 28, $CTL_BTN, 'AUTOCHECKUPDATES',
        '&Check for software updates automatically on startup (can be changed in Settings)', 'Back', $null)
    Add-Row CheckBox @('AUTOCHECKUPDATES', '1')
    Add-Row Control @('FolderDialog', 'Back', 'PushButton', 207, 243, 46, 17, $CTL_BTN, $null, $backBtnLabel, 'Next', $null)
    Add-Row Control @('FolderDialog', 'Next', 'PushButton', 259, 243, 46, 17, $CTL_BTN, $null, $nextBtnLabel, 'Cancel', $null)
    Add-Row Control @('FolderDialog', 'Cancel', 'PushButton', 311, 243, 46, 17, $CTL_BTN, $null, 'Cancel', 'FolderEdit', $null)

    Add-Row ControlEvent @('FolderDialog', 'Browse', '[_BrowseProperty]', 'INSTALLDIR', '1', 1)
    Add-Row ControlEvent @('FolderDialog', 'Browse', 'SpawnDialog', 'BrowseDialog', '1', 2)
    Add-Row ControlEvent @('FolderDialog', 'Back', 'NewDialog', 'ScopeDialog', '1', 1)
    Add-Row ControlEvent @('FolderDialog', 'Next', 'SetTargetPath', 'INSTALLDIR', '1', 1)
    Add-Row ControlEvent @('FolderDialog', 'Next', '[USERCUSTOMDIR]', '1', 'INSTALLDIR <> USERINSTALLDIR AND INSTALLDIR <> MACHINEINSTALLDIR', 2)
    Add-Row ControlEvent @('FolderDialog', 'Next', '[FILEASSOCSUMMARY]', 'Register for mailto: links and email/calendar files (.eml, .mbox, .ics)', 'REGISTERFILETYPES = "1"', 3)
    Add-Row ControlEvent @('FolderDialog', 'Next', '[FILEASSOCSUMMARY]', 'Do not change protocol or file associations', 'REGISTERFILETYPES <> "1"', 4)
    Add-Row ControlEvent @('FolderDialog', 'Next', '[UPDATESUMMARY]', 'Check for software updates automatically on startup', 'AUTOCHECKUPDATES = "1"', 5)
    Add-Row ControlEvent @('FolderDialog', 'Next', '[UPDATESUMMARY]', 'Manual update checks only in Settings', 'AUTOCHECKUPDATES <> "1"', 6)
    Add-Row ControlEvent @('FolderDialog', 'Next', 'NewDialog', 'VerifyReadyDialog', '1', 7)
    Add-Row ControlEvent @('FolderDialog', 'Cancel', 'SpawnDialog', 'CancelDialog', '1', 1)

    # =========================================================================
    # 5. BrowseDialog (Standard MSI directory browser)
    # =========================================================================
    Add-Row Dialog @('BrowseDialog', 50, 50, 370, 270, $DLG_MODAL, $dlgTitle, 'PathEdit', 'OK', 'Cancel')
    Add-InteriorFrame 'BrowseDialog' 'Change Destination Folder' 'Browse to the folder where you want to install EcclesiaMail.'
    Add-Row Control @('BrowseDialog', 'ComboLabel', 'Text', 22, 58, 44, 14, $CTL_TEXT, $null, '&Look in:', $null, $null)
    Add-Row Control @('BrowseDialog', 'DirectoryCombo', 'DirectoryCombo', 70, 55, 220, 80, $CTL_DIRCOMBO, '_BrowseProperty', $null, 'Up', $null)
    Add-Row Control @('BrowseDialog', 'Up', 'PushButton', 298, 55, 19, 19, $CTL_BTN_ICON16, $null, 'UpIco', 'NewFolder', 'Up one level|')
    Add-Row Control @('BrowseDialog', 'NewFolder', 'PushButton', 325, 55, 19, 19, $CTL_BTN_ICON16, $null, 'NewFolderIco', 'DirectoryList', 'Create a new folder|')
    Add-Row Control @('BrowseDialog', 'DirectoryList', 'DirectoryList', 22, 80, 326, 108, $CTL_DIRLIST, '_BrowseProperty', 'List of folders', 'PathEdit', $null)
    Add-Row Control @('BrowseDialog', 'PathLabel', 'Text', 22, 198, 60, 14, $CTL_TEXT, $null, '&Folder name:', $null, $null)
    Add-Row Control @('BrowseDialog', 'PathEdit', 'PathEdit', 84, 195, 264, 18, $CTL_PATHEDIT_IND, '_BrowseProperty', $null, 'OK', $null)
    Add-Row Control @('BrowseDialog', 'OK', 'PushButton', 236, 243, 56, 17, $CTL_BTN, $null, 'OK', 'Cancel', $null)
    Add-Row Control @('BrowseDialog', 'Cancel', 'PushButton', 301, 243, 56, 17, $CTL_BTN, $null, 'Cancel', 'DirectoryCombo', $null)

    Add-Row ControlEvent @('BrowseDialog', 'Up', 'DirectoryListUp', '0', '1', 1)
    Add-Row ControlEvent @('BrowseDialog', 'NewFolder', 'DirectoryListNew', '0', '1', 1)
    Add-Row ControlEvent @('BrowseDialog', 'OK', 'SetTargetPath', '[_BrowseProperty]', '1', 1)
    Add-Row ControlEvent @('BrowseDialog', 'OK', 'EndDialog', 'Return', '1', 2)
    Add-Row ControlEvent @('BrowseDialog', 'Cancel', 'Reset', '0', '1', 1)
    Add-Row ControlEvent @('BrowseDialog', 'Cancel', 'EndDialog', 'Return', '1', 2)

    # =========================================================================
    # 6. VerifyReadyDialog (Summary + UAC ElevationShield when Per-Machine)
    # =========================================================================
    Add-Row Dialog @('VerifyReadyDialog', 50, 50, 370, 270, $DLG_WIZARD, $dlgTitle, 'Back', 'InstallPerUser', 'Cancel')
    Add-InteriorFrame 'VerifyReadyDialog' 'Ready to Install EcclesiaMail' 'Review your installation choices and click Install to begin.'
    Add-Row Control @('VerifyReadyDialog', 'ScopeTitle', 'Text', 22, 56, 326, 14, $CTL_TEXT, $null,
        '{\DlgFontBold8}Installation scope:', $null, $null)
    Add-Row Control @('VerifyReadyDialog', 'ScopeValue', 'Text', 32, 70, 316, 16, $CTL_TEXT_PATH, $null,
        '[SCOPESUMMARY]', $null, $null)
    Add-Row Control @('VerifyReadyDialog', 'DirTitle', 'Text', 22, 92, 326, 14, $CTL_TEXT, $null,
        '{\DlgFontBold8}Destination folder:', $null, $null)
    Add-Row Control @('VerifyReadyDialog', 'DirValue', 'Text', 32, 106, 316, 24, $CTL_TEXT_PATH, $null,
        '[INSTALLDIR]', $null, $null)
    Add-Row Control @('VerifyReadyDialog', 'FileAssocTitle', 'Text', 22, 130, 326, 13, $CTL_TEXT, $null,
        '{\DlgFontBold8}Protocol and file associations:', $null, $null)
    Add-Row Control @('VerifyReadyDialog', 'FileAssocValue', 'Text', 32, 143, 316, 16, $CTL_TEXT_PATH, $null,
        '[FILEASSOCSUMMARY]', $null, $null)
    Add-Row Control @('VerifyReadyDialog', 'UpdateTitle', 'Text', 22, 161, 326, 13, $CTL_TEXT, $null,
        '{\DlgFontBold8}Software updates:', $null, $null)
    Add-Row Control @('VerifyReadyDialog', 'UpdateValue', 'Text', 32, 174, 316, 16, $CTL_TEXT_PATH, $null,
        '[UPDATESUMMARY]', $null, $null)
    Add-Row Control @('VerifyReadyDialog', 'ElevationNote', 'Text', 22, 193, 326, 16, $CTL_TEXT, $null,
        'Windows will prompt for administrator permission (UAC) when you click Install.', $null, $null)
    Add-Row Control @('VerifyReadyDialog', 'ReadyPrompt', 'Text', 22, 211, 326, 22, $CTL_TEXT, $null,
        'Click Install to begin the installation, Back to change any settings, or Cancel to exit.', $null, $null)
    Add-Row Control @('VerifyReadyDialog', 'Back', 'PushButton', 197, 243, 46, 17, $CTL_BTN, $null, $backBtnLabel, 'InstallPerUser', $null)
    Add-Row Control @('VerifyReadyDialog', 'InstallPerUser', 'PushButton', 249, 243, 56, 17, $CTL_BTN, $null, '&Install', 'InstallPerMachine', $null)
    Add-Row Control @('VerifyReadyDialog', 'InstallPerMachine', 'PushButton', 249, 243, 56, 17, $CTL_BTN_ELEVATED, $null, '&Install', 'Cancel', $null)
    Add-Row Control @('VerifyReadyDialog', 'Cancel', 'PushButton', 311, 243, 46, 17, $CTL_BTN, $null, 'Cancel', 'Back', $null)

    Add-Row ControlCondition @('VerifyReadyDialog', 'ElevationNote', 'Show', 'INSTALLSCOPE = "PerMachine"')
    Add-Row ControlCondition @('VerifyReadyDialog', 'ElevationNote', 'Hide', 'INSTALLSCOPE <> "PerMachine"')
    Add-Row ControlCondition @('VerifyReadyDialog', 'InstallPerUser', 'Show', 'INSTALLSCOPE <> "PerMachine"')
    Add-Row ControlCondition @('VerifyReadyDialog', 'InstallPerUser', 'Hide', 'INSTALLSCOPE = "PerMachine"')
    Add-Row ControlCondition @('VerifyReadyDialog', 'InstallPerUser', 'Default', 'INSTALLSCOPE <> "PerMachine"')
    Add-Row ControlCondition @('VerifyReadyDialog', 'InstallPerMachine', 'Show', 'INSTALLSCOPE = "PerMachine"')
    Add-Row ControlCondition @('VerifyReadyDialog', 'InstallPerMachine', 'Hide', 'INSTALLSCOPE <> "PerMachine"')
    Add-Row ControlCondition @('VerifyReadyDialog', 'InstallPerMachine', 'Default', 'INSTALLSCOPE = "PerMachine"')

    Add-Row ControlEvent @('VerifyReadyDialog', 'Back', 'NewDialog', 'FolderDialog', '1', 1)
    Add-Row ControlEvent @('VerifyReadyDialog', 'InstallPerUser', 'EndDialog', 'Return', '1', 1)
    Add-Row ControlEvent @('VerifyReadyDialog', 'InstallPerMachine', 'EndDialog', 'Return', '1', 1)
    Add-Row ControlEvent @('VerifyReadyDialog', 'Cancel', 'SpawnDialog', 'CancelDialog', '1', 1)

    # =========================================================================
    # 7. MaintenanceDialog (Already installed: Repair or Remove)
    # =========================================================================
    Add-Row Dialog @('MaintenanceDialog', 50, 50, 370, 270, $DLG_WIZARD, $dlgTitle, 'Cancel', 'Cancel', 'Cancel')
    Add-InteriorFrame 'MaintenanceDialog' 'Repair or Remove EcclesiaMail' 'EcclesiaMail is already installed on this computer.'
    Add-Row Control @('MaintenanceDialog', 'RepairButton', 'PushButton', 22, 72, 88, 20, $CTL_BTN, $null, '&Repair', 'RepairButtonAdmin', $null)
    Add-Row Control @('MaintenanceDialog', 'RepairButtonAdmin', 'PushButton', 22, 72, 88, 20, $CTL_BTN_ELEVATED, $null, '&Repair', 'RemoveButton', $null)
    Add-Row Control @('MaintenanceDialog', 'RepairDesc', 'Text', 122, 72, 226, 36, $CTL_TEXT, $null,
        'Repairs errors in the current installation by restoring missing or damaged files and shortcuts.', $null, $null)
    Add-Row Control @('MaintenanceDialog', 'RemoveButton', 'PushButton', 22, 134, 88, 20, $CTL_BTN, $null, 'R&emove', 'RemoveButtonAdmin', $null)
    Add-Row Control @('MaintenanceDialog', 'RemoveButtonAdmin', 'PushButton', 22, 134, 88, 20, $CTL_BTN_ELEVATED, $null, 'R&emove', 'Cancel', $null)
    Add-Row Control @('MaintenanceDialog', 'RemoveDesc', 'Text', 122, 134, 226, 36, $CTL_TEXT, $null,
        'Removes EcclesiaMail from your computer. Your encrypted mail vault, accounts, and settings are preserved.', $null, $null)
    Add-Row Control @('MaintenanceDialog', 'Cancel', 'PushButton', 301, 243, 56, 17, $CTL_BTN, $null, 'Cancel', 'RepairButton', $null)

    Add-Row ControlCondition @('MaintenanceDialog', 'RepairButton', 'Hide', 'ALLUSERS = "1" OR NOT MSIINSTALLPERUSER')
    Add-Row ControlCondition @('MaintenanceDialog', 'RepairButton', 'Show', 'ALLUSERS <> "1" AND MSIINSTALLPERUSER')
    Add-Row ControlCondition @('MaintenanceDialog', 'RepairButtonAdmin', 'Show', 'ALLUSERS = "1" OR NOT MSIINSTALLPERUSER')
    Add-Row ControlCondition @('MaintenanceDialog', 'RepairButtonAdmin', 'Hide', 'ALLUSERS <> "1" AND MSIINSTALLPERUSER')
    Add-Row ControlCondition @('MaintenanceDialog', 'RemoveButton', 'Hide', 'ALLUSERS = "1" OR NOT MSIINSTALLPERUSER')
    Add-Row ControlCondition @('MaintenanceDialog', 'RemoveButton', 'Show', 'ALLUSERS <> "1" AND MSIINSTALLPERUSER')
    Add-Row ControlCondition @('MaintenanceDialog', 'RemoveButtonAdmin', 'Show', 'ALLUSERS = "1" OR NOT MSIINSTALLPERUSER')
    Add-Row ControlCondition @('MaintenanceDialog', 'RemoveButtonAdmin', 'Hide', 'ALLUSERS <> "1" AND MSIINSTALLPERUSER')

    foreach ($btn in @('RepairButton', 'RepairButtonAdmin')) {
        Add-Row ControlEvent @('MaintenanceDialog', $btn, '[REINSTALLMODE]', 'ecmus', '1', 1)
        Add-Row ControlEvent @('MaintenanceDialog', $btn, '[REINSTALL]', 'ALL', '1', 2)
        Add-Row ControlEvent @('MaintenanceDialog', $btn, '[MAINTMODE]', 'Repair', '1', 3)
        Add-Row ControlEvent @('MaintenanceDialog', $btn, 'EndDialog', 'Return', '1', 4)
    }
    foreach ($btn in @('RemoveButton', 'RemoveButtonAdmin')) {
        Add-Row ControlEvent @('MaintenanceDialog', $btn, '[REMOVE]', 'ALL', '1', 1)
        Add-Row ControlEvent @('MaintenanceDialog', $btn, '[MAINTMODE]', 'Remove', '1', 2)
        Add-Row ControlEvent @('MaintenanceDialog', $btn, 'EndDialog', 'Return', '1', 3)
    }
    Add-Row ControlEvent @('MaintenanceDialog', 'Cancel', 'SpawnDialog', 'CancelDialog', '1', 1)

    # =========================================================================
    # 8. ProgressDialog (Modeless progress bar subscribed to ActionText / SetProgress)
    # =========================================================================
    Add-Row Dialog @('ProgressDialog', 50, 50, 370, 270, $DLG_MODELESS, $dlgTitle, 'Cancel', 'Cancel', 'Cancel')
    Add-Row Control @('ProgressDialog', 'BannerBitmap', 'Bitmap', 0, 0, 370, 44, $ATTR_VISIBLE, $null, 'TopBanner', $null, $null)
    Add-Row Control @('ProgressDialog', 'BannerLine', 'Line', 0, 44, 370, 0, $ATTR_VISIBLE, $null, $null, $null, $null)
    Add-Row Control @('ProgressDialog', 'TitleInstall', 'Text', 15, 6, 305, 15, $CTL_TEXT_BANNER, $null, '{\BannerTitleFont}Installing EcclesiaMail', $null, $null)
    Add-Row Control @('ProgressDialog', 'DescInstall', 'Text', 15, 23, 305, 18, $CTL_TEXT_BANNER, $null, 'Please wait while EcclesiaMail is installed.', $null, $null)
    Add-Row Control @('ProgressDialog', 'TitleRepair', 'Text', 15, 6, 305, 15, $CTL_TEXT_BANNER, $null, '{\BannerTitleFont}Repairing EcclesiaMail', $null, $null)
    Add-Row Control @('ProgressDialog', 'DescRepair', 'Text', 15, 23, 305, 18, $CTL_TEXT_BANNER, $null, 'Please wait while EcclesiaMail is repaired.', $null, $null)
    Add-Row Control @('ProgressDialog', 'TitleRemove', 'Text', 15, 6, 305, 15, $CTL_TEXT_BANNER, $null, '{\BannerTitleFont}Removing EcclesiaMail', $null, $null)
    Add-Row Control @('ProgressDialog', 'DescRemove', 'Text', 15, 23, 305, 18, $CTL_TEXT_BANNER, $null, 'Please wait while EcclesiaMail is removed.', $null, $null)
    Add-Row Control @('ProgressDialog', 'StatusLabel', 'Text', 22, 92, 44, 14, $CTL_TEXT, $null, 'Status:', $null, $null)
    Add-Row Control @('ProgressDialog', 'ActionText', 'Text', 68, 92, 280, 16, $CTL_TEXT_PATH, $null, $null, $null, $null)
    Add-Row Control @('ProgressDialog', 'ActionData', 'Text', 68, 110, 280, 16, $CTL_TEXT_PATH, $null, $null, $null, $null)
    Add-Row Control @('ProgressDialog', 'ProgressBar', 'ProgressBar', 22, 134, 326, 12, $CTL_PROGRESS, $null, 'Progress done', $null, $null)
    Add-Row Control @('ProgressDialog', 'BottomLine', 'Line', 0, 234, 370, 0, $ATTR_VISIBLE, $null, $null, $null, $null)
    Add-Row Control @('ProgressDialog', 'Back', 'PushButton', 207, 243, 46, 17, $CTL_BTN_DISABLED, $null, $backBtnLabel, $null, $null)
    Add-Row Control @('ProgressDialog', 'Next', 'PushButton', 259, 243, 46, 17, $CTL_BTN_DISABLED, $null, $nextBtnLabel, $null, $null)
    Add-Row Control @('ProgressDialog', 'Cancel', 'PushButton', 311, 243, 46, 17, $CTL_BTN, $null, 'Cancel', 'Cancel', $null)

    Add-Row ControlCondition @('ProgressDialog', 'TitleInstall', 'Show', 'NOT Installed')
    Add-Row ControlCondition @('ProgressDialog', 'TitleInstall', 'Hide', 'Installed')
    Add-Row ControlCondition @('ProgressDialog', 'DescInstall', 'Show', 'NOT Installed')
    Add-Row ControlCondition @('ProgressDialog', 'DescInstall', 'Hide', 'Installed')
    Add-Row ControlCondition @('ProgressDialog', 'TitleRepair', 'Show', 'Installed AND MAINTMODE = "Repair"')
    Add-Row ControlCondition @('ProgressDialog', 'TitleRepair', 'Hide', 'NOT Installed OR MAINTMODE <> "Repair"')
    Add-Row ControlCondition @('ProgressDialog', 'DescRepair', 'Show', 'Installed AND MAINTMODE = "Repair"')
    Add-Row ControlCondition @('ProgressDialog', 'DescRepair', 'Hide', 'NOT Installed OR MAINTMODE <> "Repair"')
    Add-Row ControlCondition @('ProgressDialog', 'TitleRemove', 'Show', 'Installed AND MAINTMODE <> "Repair"')
    Add-Row ControlCondition @('ProgressDialog', 'TitleRemove', 'Hide', 'NOT Installed OR MAINTMODE = "Repair"')
    Add-Row ControlCondition @('ProgressDialog', 'DescRemove', 'Show', 'Installed AND MAINTMODE <> "Repair"')
    Add-Row ControlCondition @('ProgressDialog', 'DescRemove', 'Hide', 'NOT Installed OR MAINTMODE = "Repair"')

    Add-Row EventMapping @('ProgressDialog', 'ActionText', 'ActionText', 'Text')
    Add-Row EventMapping @('ProgressDialog', 'ActionData', 'ActionData', 'Text')
    Add-Row EventMapping @('ProgressDialog', 'ProgressBar', 'SetProgress', 'Progress')
    Add-Row ControlEvent @('ProgressDialog', 'Cancel', 'SpawnDialog', 'CancelDialog', '1', 1)

    # =========================================================================
    # 9. ExitDialog (Completion + optional unelevated Launch & Default Apps)
    # =========================================================================
    Add-Row Dialog @('ExitDialog', 50, 50, 370, 270, $DLG_MODAL, $dlgTitle, 'Finish', 'Finish', 'Finish')
    Add-ExteriorFrame 'ExitDialog'
    Add-Row Control @('ExitDialog', 'Title', 'Text', 124, 20, 232, 32, $CTL_TEXT, $null,
        '{\DlgTitleFont}EcclesiaMail Setup Complete', $null, $null)
    Add-Row Control @('ExitDialog', 'BodyInstall', 'Text', 124, 62, 232, 36, $CTL_TEXT, $null,
        'EcclesiaMail [ProductVersion] has been installed on your computer. Click Finish to exit Setup.', $null, $null)
    Add-Row Control @('ExitDialog', 'BodyMaint', 'Text', 124, 62, 232, 36, $CTL_TEXT, $null,
        'EcclesiaMail maintenance is complete. Click Finish to exit Setup.', $null, $null)
    Add-Row Control @('ExitDialog', 'LaunchCheckBox', 'CheckBox', 124, 114, 224, 18, $CTL_BTN, 'LAUNCHAPP',
        '&Launch EcclesiaMail', 'DefaultAppsCheckBox', $null)
    Add-Row Control @('ExitDialog', 'DefaultAppsCheckBox', 'CheckBox', 124, 138, 224, 28, $CTL_BTN, 'OPENDEFAULTAPPS',
        '&Open Windows Default Apps to set EcclesiaMail as default email client', 'Finish', $null)
    Add-Row Control @('ExitDialog', 'Finish', 'PushButton', 236, 243, 56, 17, $CTL_BTN, $null, '&Finish', 'LaunchCheckBox', $null)
    Add-Row CheckBox @('LAUNCHAPP', '1')
    Add-Row CheckBox @('OPENDEFAULTAPPS', '1')

    Add-Row ControlCondition @('ExitDialog', 'BodyInstall', 'Show', 'NOT Installed')
    Add-Row ControlCondition @('ExitDialog', 'BodyInstall', 'Hide', 'Installed')
    Add-Row ControlCondition @('ExitDialog', 'BodyMaint', 'Show', 'Installed')
    Add-Row ControlCondition @('ExitDialog', 'BodyMaint', 'Hide', 'NOT Installed')
    Add-Row ControlCondition @('ExitDialog', 'LaunchCheckBox', 'Show', 'NOT Installed')
    Add-Row ControlCondition @('ExitDialog', 'LaunchCheckBox', 'Hide', 'Installed')
    Add-Row ControlCondition @('ExitDialog', 'DefaultAppsCheckBox', 'Show', 'NOT Installed AND REGISTERFILETYPES = "1" AND MAILTOUSERCHOICE ~<> "EcclesiaMail.Mailto" AND MAILTOUSERCHOICELATEST ~<> "EcclesiaMail.Mailto"')
    Add-Row ControlCondition @('ExitDialog', 'DefaultAppsCheckBox', 'Hide', 'Installed OR REGISTERFILETYPES <> "1" OR MAILTOUSERCHOICE ~= "EcclesiaMail.Mailto" OR MAILTOUSERCHOICELATEST ~= "EcclesiaMail.Mailto"')

    Add-Row ControlEvent @('ExitDialog', 'Finish', 'DoAction', 'OpenDefaultApps', 'OPENDEFAULTAPPS = "1" AND REGISTERFILETYPES = "1" AND NOT Installed AND MAILTOUSERCHOICE ~<> "EcclesiaMail.Mailto" AND MAILTOUSERCHOICELATEST ~<> "EcclesiaMail.Mailto"', 1)
    Add-Row ControlEvent @('ExitDialog', 'Finish', 'DoAction', 'LaunchApp', 'LAUNCHAPP = "1" AND NOT Installed', 2)
    Add-Row ControlEvent @('ExitDialog', 'Finish', 'EndDialog', 'Return', '1', 3)

    # =========================================================================
    # 10. CancelDialog (Cancel confirmation)
    # =========================================================================
    Add-Row Dialog @('CancelDialog', 50, 50, 260, 85, $DLG_MODAL, $dlgTitle, 'No', 'No', 'No')
    Add-Row Control @('CancelDialog', 'Icon', 'Icon', 15, 15, 24, 24, $CTL_ICON_32, $null, 'AppIconBin', $null, $null)
    Add-Row Control @('CancelDialog', 'Text', 'Text', 48, 15, 194, 34, $CTL_TEXT, $null,
        'Are you sure you want to cancel EcclesiaMail Setup?', $null, $null)
    Add-Row Control @('CancelDialog', 'Yes', 'PushButton', 72, 57, 56, 17, $CTL_BTN, $null, '&Yes', 'No', $null)
    Add-Row Control @('CancelDialog', 'No', 'PushButton', 132, 57, 56, 17, $CTL_BTN, $null, '&No', 'Yes', $null)
    Add-Row ControlEvent @('CancelDialog', 'Yes', 'EndDialog', 'Exit', '1', 1)
    Add-Row ControlEvent @('CancelDialog', 'No', 'EndDialog', 'Return', '1', 1)

    # =========================================================================
    # 11. UserExitDialog (Sequence -2)
    # =========================================================================
    Add-Row Dialog @('UserExitDialog', 50, 50, 370, 270, $DLG_MODAL, $dlgTitle, 'Finish', 'Finish', 'Finish')
    Add-ExteriorFrame 'UserExitDialog'
    Add-Row Control @('UserExitDialog', 'Title', 'Text', 124, 20, 232, 32, $CTL_TEXT, $null,
        '{\DlgTitleFont}EcclesiaMail Setup Cancelled', $null, $null)
    Add-Row Control @('UserExitDialog', 'Body', 'Text', 124, 62, 232, 48, $CTL_TEXT, $null,
        'EcclesiaMail Setup was interrupted. Your system has not been modified. Run Setup again at any time to complete the installation.', $null, $null)
    Add-Row Control @('UserExitDialog', 'Finish', 'PushButton', 236, 243, 56, 17, $CTL_BTN, $null, '&Finish', 'Finish', $null)
    Add-Row ControlEvent @('UserExitDialog', 'Finish', 'EndDialog', 'Exit', '1', 1)

    # =========================================================================
    # 12. FatalErrorDialog (Sequence -3)
    # =========================================================================
    Add-Row Dialog @('FatalErrorDialog', 50, 50, 370, 270, $DLG_MODAL, $dlgTitle, 'Finish', 'Finish', 'Finish')
    Add-ExteriorFrame 'FatalErrorDialog'
    Add-Row Control @('FatalErrorDialog', 'Title', 'Text', 124, 20, 232, 32, $CTL_TEXT, $null,
        '{\DlgTitleFont}Setup Ended Prematurely', $null, $null)
    Add-Row Control @('FatalErrorDialog', 'Body', 'Text', 124, 62, 232, 56, $CTL_TEXT, $null,
        'EcclesiaMail Setup ended prematurely because of an error. Your system has not been modified. Run Setup again later to install EcclesiaMail.', $null, $null)
    Add-Row Control @('FatalErrorDialog', 'Finish', 'PushButton', 236, 243, 56, 17, $CTL_BTN, $null, '&Finish', 'Finish', $null)
    Add-Row ControlEvent @('FatalErrorDialog', 'Finish', 'EndDialog', 'Exit', '1', 1)

    # =========================================================================
    # 13. ErrorDialog (Standard MSI error message box; Property ErrorDialog='ErrorDialog')
    # =========================================================================
    Add-Row Dialog @('ErrorDialog', 50, 50, 270, 105, $DLG_ERROR, $dlgTitle, 'ErrorText', $null, $null)
    Add-Row Control @('ErrorDialog', 'ErrorIcon', 'Icon', 15, 15, 24, 24, $CTL_ICON_32, $null, 'AppIconBin', $null, $null)
    Add-Row Control @('ErrorDialog', 'ErrorText', 'Text', 48, 15, 205, 60, $CTL_TEXT, $null, 'Information text', $null, $null)
    Add-Row Control @('ErrorDialog', 'O', 'PushButton', 100, 80, 56, 17, $CTL_BTN, $null, '&OK', $null, $null)
    Add-Row Control @('ErrorDialog', 'C', 'PushButton', 100, 80, 56, 17, $CTL_BTN, $null, '&Cancel', $null, $null)
    Add-Row Control @('ErrorDialog', 'Y', 'PushButton', 100, 80, 56, 17, $CTL_BTN, $null, '&Yes', $null, $null)
    Add-Row Control @('ErrorDialog', 'N', 'PushButton', 100, 80, 56, 17, $CTL_BTN, $null, '&No', $null, $null)
    Add-Row Control @('ErrorDialog', 'R', 'PushButton', 100, 80, 56, 17, $CTL_BTN, $null, '&Retry', $null, $null)
    Add-Row Control @('ErrorDialog', 'I', 'PushButton', 100, 80, 56, 17, $CTL_BTN, $null, '&Ignore', $null, $null)
    Add-Row Control @('ErrorDialog', 'A', 'PushButton', 100, 80, 56, 17, $CTL_BTN, $null, '&Abort', $null, $null)
    Add-Row ControlEvent @('ErrorDialog', 'O', 'EndDialog', 'ErrorOk', '1', 1)
    Add-Row ControlEvent @('ErrorDialog', 'C', 'EndDialog', 'ErrorCancel', '1', 1)
    Add-Row ControlEvent @('ErrorDialog', 'Y', 'EndDialog', 'ErrorYes', '1', 1)
    Add-Row ControlEvent @('ErrorDialog', 'N', 'EndDialog', 'ErrorNo', '1', 1)
    Add-Row ControlEvent @('ErrorDialog', 'R', 'EndDialog', 'ErrorRetry', '1', 1)
    Add-Row ControlEvent @('ErrorDialog', 'I', 'EndDialog', 'ErrorIgnore', '1', 1)
    Add-Row ControlEvent @('ErrorDialog', 'A', 'EndDialog', 'ErrorAbort', '1', 1)

    # --- UIText, ActionText, Error tables ---
    $uiTexts = [ordered] @{
        NewFolder            = 'Fldr|New Folder'
        bytes                = 'bytes'
        KB                   = 'KB'
        MB                   = 'MB'
        GB                   = 'GB'
        TimeRemaining        = 'Time remaining: {[1] minutes }{[2] seconds}'
        VolumeCostAvailable  = 'Available'
        VolumeCostDifference = 'Difference'
        VolumeCostRequired   = 'Required'
        VolumeCostSize       = 'Disk Size'
        VolumeCostVolume     = 'Volume'
    }
    foreach ($k in $uiTexts.Keys) { Add-Row UIText @($k, $uiTexts[$k]) }

    Add-Row ActionText @('CostInitialize',         'Computing space requirements',             $null)
    Add-Row ActionText @('FileCost',               'Computing space requirements',             $null)
    Add-Row ActionText @('CostFinalize',           'Computing space requirements',             $null)
    Add-Row ActionText @('StopRunningApp',         'Closing running instances of EcclesiaMail', $null)
    Add-Row ActionText @('InstallValidate',        'Validating install',                       $null)
    Add-Row ActionText @('InstallInitialize',      'Preparing installation',                   $null)
    Add-Row ActionText @('RemoveExistingProducts', 'Removing older versions of EcclesiaMail',  'Application: [1]')
    Add-Row ActionText @('ProcessComponents',      'Updating component registration',          $null)
    Add-Row ActionText @('UnpublishFeatures',      'Unpublishing product features',            'Feature: [1]')
    Add-Row ActionText @('RemoveRegistryValues',   'Removing registry values',                 'Key: [1], Name: [2]')
    Add-Row ActionText @('RemoveShortcuts',        'Removing shortcuts',                       'Shortcut: [1]')
    Add-Row ActionText @('RemoveFiles',            'Removing files',                           'File: [1]')
    Add-Row ActionText @('InstallFiles',           'Copying new files',                        'File: [1]')
    Add-Row ActionText @('CreateShortcuts',        'Creating shortcuts',                       'Shortcut: [1]')
    Add-Row ActionText @('WriteRegistryValues',    'Writing system registry values',           'Key: [1], Name: [2]')
    Add-Row ActionText @('RegisterUser',           'Registering user',                         '[1]')
    Add-Row ActionText @('RegisterProduct',        'Registering product',                      '[1]')
    Add-Row ActionText @('PublishFeatures',        'Publishing product features',              'Feature: [1]')
    Add-Row ActionText @('PublishProduct',         'Publishing product information',           $null)
    Add-Row ActionText @('InstallFinalize',        'Finalizing installation',                  $null)
    Add-Row ActionText @('Rollback',               'Rolling back action:',                     '[1]')
    Add-Row ActionText @('RollbackCleanup',        'Removing backup files',                    'File: [1]')

    $errors = [ordered] @{
        0    = '{{Fatal error: }}'
        1    = '{{Error [1]. }}'
        2    = 'Warning [1]. '
        4    = 'Info [1]. '
        5    = 'The installer has encountered an unexpected error installing this package. The error code is [1]. {{Arguments: [2], [3], [4]}}'
        1101 = 'Error reading from file: [2]. Verify that the file exists and that you can access it.'
        1303 = 'The installer has insufficient privileges to access this directory: [2]. Choose another folder or run as administrator.'
        1304 = 'Error writing to file: [2]. Verify that you have access to that directory.'
        1309 = 'Error reading from file: [3]. Verify that the file exists and that you can access it.'
        1310 = 'Error writing to file: [3]. Verify that you have access to that directory.'
        1314 = "The specified path '[2]' is unavailable."
        1316 = 'A network error occurred while attempting to read from the file: [2].'
        1321 = 'The installer has insufficient privileges to modify this file: [2].'
        1324 = "The folder path '[2]' contains an invalid character."
        1325 = "'[2]' is not a valid short file name."
        1327 = 'Invalid Drive: [2]'
        1606 = 'Could not access network location [2].'
        1607 = 'The following applications should be closed before continuing the install:'
        1706 = 'An installation package for the product [2] cannot be found.'
        1707 = 'Installation completed successfully.'
        1708 = 'Installation failed.'
        1709 = 'Product: [2] -- [3]'
        1719 = 'The Windows Installer Service could not be accessed.'
        1721 = 'There is a problem with this Windows Installer package.'
        1925 = 'You do not have sufficient privileges to complete this installation for all users. Log on as administrator or choose a current-user installation.'
        1926 = "Could not set file security for file '[3]'. Verify that you have sufficient privileges."
    }
    foreach ($entry in $errors.GetEnumerator()) { Add-Row Error @([int]$entry.Key, $entry.Value) }

    # --- Sequences ---
    Add-Row InstallExecuteSequence @('FindRelatedProducts',     $null, 25)
    Add-Row InstallExecuteSequence @('AppSearch',               $null, 40)
    Add-Row InstallExecuteSequence @('MarkCustomDir',           'INSTALLDIR', 50)
    Add-Row InstallExecuteSequence @('LaunchConditions',        $null, 100)
    Add-Row InstallExecuteSequence @('ValidateProductID',       $null, 700)
    Add-Row InstallExecuteSequence @('CostInitialize',          $null, 800)
    Add-Row InstallExecuteSequence @('FileCost',                $null, 900)
    Add-Row InstallExecuteSequence @('CostFinalize',            $null, 1000)
    Add-Row InstallExecuteSequence @('InitUserDir',             'NOT USERINSTALLDIR', 1010)
    Add-Row InstallExecuteSequence @('InitMachineDir',          'NOT MACHINEINSTALLDIR AND %ProgramW6432', 1011)
    Add-Row InstallExecuteSequence @('InitMachineDirFallback',  'NOT MACHINEINSTALLDIR', 1012)
    Add-Row InstallExecuteSequence @('AdoptExistingUserDir',    'NOT Installed AND EXISTINGUSERDIR', 1015)
    Add-Row InstallExecuteSequence @('AdoptExistingMachineDir', 'NOT Installed AND EXISTINGMACHINEDIR', 1016)
    Add-Row InstallExecuteSequence @('DetectScopeMachine',      'NOT Installed AND UILevel <= 3 AND EXISTINGMACHINEDIR AND NOT EXISTINGUSERDIR AND ALLUSERS = "2"', 1017)
    Add-Row InstallExecuteSequence @('ClearPerUserOnMachine',   'NOT Installed AND UILevel <= 3 AND EXISTINGMACHINEDIR AND NOT EXISTINGUSERDIR AND ALLUSERS = "2"', 1018)
    Add-Row InstallExecuteSequence @('SetInstallDirUser',       'NOT Installed AND NOT USERCUSTOMDIR AND EXISTINGUSERDIR AND MSIINSTALLPERUSER = "1"', 1024)
    Add-Row InstallExecuteSequence @('SetInstallDirMachine',    'NOT Installed AND NOT USERCUSTOMDIR AND (ALLUSERS = "1" OR (ALLUSERS = "2" AND NOT MSIINSTALLPERUSER))', 1025)
    Add-Row InstallExecuteSequence @('StopRunningApp',          $null, 1350)
    Add-Row InstallExecuteSequence @('InstallValidate',         $null, 1400)
    Add-Row InstallExecuteSequence @('InstallInitialize',       $null, 1500)
    Add-Row InstallExecuteSequence @('RemoveExistingProducts',  $null, 1501)
    Add-Row InstallExecuteSequence @('ProcessComponents',       $null, 1600)
    Add-Row InstallExecuteSequence @('UnpublishFeatures',       $null, 1800)
    Add-Row InstallExecuteSequence @('RemoveRegistryValues',    $null, 2600)
    Add-Row InstallExecuteSequence @('RemoveShortcuts',         $null, 3200)
    Add-Row InstallExecuteSequence @('RemoveFiles',             $null, 3500)
    Add-Row InstallExecuteSequence @('InstallFiles',            $null, 4000)
    Add-Row InstallExecuteSequence @('CreateShortcuts',         $null, 4500)
    Add-Row InstallExecuteSequence @('WriteRegistryValues',     $null, 5000)
    Add-Row InstallExecuteSequence @('RegisterUser',            $null, 6000)
    Add-Row InstallExecuteSequence @('RegisterProduct',         $null, 6100)
    Add-Row InstallExecuteSequence @('PublishFeatures',         $null, 6300)
    Add-Row InstallExecuteSequence @('PublishProduct',          $null, 6400)
    Add-Row InstallExecuteSequence @('InstallFinalize',         $null, 6600)
    Add-Row InstallExecuteSequence @('RefreshShell',            'NOT REMOVE', 6650)

    Add-Row InstallUISequence @('FatalErrorDialog',         $null, -3)
    Add-Row InstallUISequence @('UserExitDialog',           $null, -2)
    Add-Row InstallUISequence @('ExitDialog',               $null, -1)
    Add-Row InstallUISequence @('FindRelatedProducts',      $null, 25)
    Add-Row InstallUISequence @('AppSearch',                $null, 40)
    Add-Row InstallUISequence @('MarkCustomDir',            'INSTALLDIR', 50)
    Add-Row InstallUISequence @('UncheckDefaultApps',       'OLDERFOUND OR MAILTOUSERCHOICE ~= "EcclesiaMail.Mailto" OR MAILTOUSERCHOICELATEST ~= "EcclesiaMail.Mailto"', 60)
    Add-Row InstallUISequence @('LaunchConditions',         $null, 100)
    Add-Row InstallUISequence @('PrepareDialog',            $null, 140)
    Add-Row InstallUISequence @('ValidateProductID',        $null, 700)
    Add-Row InstallUISequence @('CostInitialize',           $null, 800)
    Add-Row InstallUISequence @('FileCost',                 $null, 900)
    Add-Row InstallUISequence @('CostFinalize',             $null, 1000)
    Add-Row InstallUISequence @('InitUserDir',              'NOT USERINSTALLDIR', 1010)
    Add-Row InstallUISequence @('InitMachineDir',           'NOT MACHINEINSTALLDIR AND %ProgramW6432', 1011)
    Add-Row InstallUISequence @('InitMachineDirFallback',   'NOT MACHINEINSTALLDIR', 1012)
    Add-Row InstallUISequence @('AdoptExistingUserDir',     'NOT Installed AND EXISTINGUSERDIR', 1015)
    Add-Row InstallUISequence @('AdoptExistingMachineDir',  'NOT Installed AND EXISTINGMACHINEDIR', 1016)
    Add-Row InstallUISequence @('DetectScopeMachine',       'NOT Installed AND EXISTINGMACHINEDIR AND NOT EXISTINGUSERDIR AND ALLUSERS = "2"', 1017)
    Add-Row InstallUISequence @('ClearPerUserOnMachine',    'NOT Installed AND EXISTINGMACHINEDIR AND NOT EXISTINGUSERDIR AND ALLUSERS = "2"', 1018)
    Add-Row InstallUISequence @('SyncScopeUser',            'NOT Installed AND (ALLUSERS = "" OR MSIINSTALLPERUSER = "1")', 1019)
    Add-Row InstallUISequence @('SyncScopeMachine',         'NOT Installed AND (ALLUSERS = "1" OR (ALLUSERS = "2" AND NOT MSIINSTALLPERUSER))', 1020)
    Add-Row InstallUISequence @('SetScopeSummaryUser',      'INSTALLSCOPE <> "PerMachine"', 1021)
    Add-Row InstallUISequence @('SetScopeSummaryMachine',   'INSTALLSCOPE = "PerMachine"', 1022)
    Add-Row InstallUISequence @('SetDefaultAppsUriUser',    'INSTALLSCOPE <> "PerMachine"', 1023)
    Add-Row InstallUISequence @('SetDefaultAppsUriMachine', 'INSTALLSCOPE = "PerMachine"', 1024)
    Add-Row InstallUISequence @('SetInstallDirUser',        'NOT Installed AND NOT USERCUSTOMDIR AND EXISTINGUSERDIR AND INSTALLSCOPE <> "PerMachine"', 1025)
    Add-Row InstallUISequence @('SetInstallDirMachine',     'NOT Installed AND NOT USERCUSTOMDIR AND (ALLUSERS = "1" OR (ALLUSERS = "2" AND NOT MSIINSTALLPERUSER))', 1026)
    Add-Row InstallUISequence @('WelcomeDialog',            'NOT Installed', 1200)
    Add-Row InstallUISequence @('MaintenanceDialog',        'Installed AND NOT RESUME AND NOT Preselected', 1205)
    Add-Row InstallUISequence @('ProgressDialog',           $null, 1290)
    Add-Row InstallUISequence @('ExecuteAction',            $null, 1300)

    # Administrative install (msiexec /a) unpacks files without running desktop shutdown or shell actions.
    $admin = [ordered] @{
        CostInitialize = 800; FileCost = 900; CostFinalize = 1000; InstallValidate = 1400
        InstallInitialize = 1500; InstallAdminPackage = 3900; InstallFiles = 4000; InstallFinalize = 6600
    }
    foreach ($action in $admin.Keys) { Add-Row AdminExecuteSequence @($action, $null, $admin[$action]) }
    $adminUi = [ordered] @{
        CostInitialize = 800; FileCost = 900; CostFinalize = 1000; ExecuteAction = 1300
    }
    foreach ($action in $adminUi.Keys) { Add-Row AdminUISequence @($action, $null, $adminUi[$action]) }

    # --- Binary & Icon Streams ---
    Add-Stream 'Icon' 'AppIcon.ico' $appIconPath
    Add-Stream 'Binary' 'AppIconBin' $appIcon32Path
    Add-Stream 'Binary' 'BannerSide' $bannerSidePath
    Add-Stream 'Binary' 'TopBanner' $topBannerPath
    Add-Stream 'Binary' 'UpIco' $upIcoPath
    Add-Stream 'Binary' 'NewFolderIco' $newFolderIcoPath
    Add-Stream '_Streams' 'product.cab' $cab

    # --- Summary Information Stream (MSI 5.0 dual-purpose UAC-compliant) ---
    $summary = Get-ComProperty $db 'SummaryInformation' @(20)
    $fields = [ordered] @{
        1  = [int] 1252
        2  = 'Installation Database'
        3  = 'EcclesiaMail'
        4  = 'EccleSoft Labs'
        5  = 'Installer'
        6  = 'EcclesiaMail - Dual-purpose per-user / per-machine Windows installer'
        7  = 'x64;1033'
        9  = "{$([guid]::NewGuid().ToString().ToUpper())}"
        12 = [datetime]::Now
        13 = [datetime]::Now
        14 = [int] 500
        15 = [int] 2
        18 = 'EcclesiaMail build script'
    }
    foreach ($field in $fields.GetEnumerator()) { Set-ComProperty $summary 'Property' @([int] $field.Key, $field.Value) }
    [void] (Invoke-Com $summary 'Persist')
    [void] [Runtime.InteropServices.Marshal]::ReleaseComObject($summary)
    [void] (Invoke-Com $db 'Commit')
    [void] [Runtime.InteropServices.Marshal]::ReleaseComObject($db)
    [void] [Runtime.InteropServices.Marshal]::ReleaseComObject($installer)
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
}
finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $work
}

$msiItem = Get-Item $msi
$sizeMb = [math]::Round($msiItem.Length / 1MB, 2)
Write-Host ("Built MSI: {0} ({1:N2} MB, {2} payload file(s))" -f $msiItem.Name, ($msiItem.Length / 1MB), $files.Count)
if ($msiItem.Length -gt $MaxInstallerBytes) {
    throw ("MSI size ({0:N2} MB) exceeds the 20.00 MB budget: {1}" -f ($msiItem.Length / 1MB), $msiItem.FullName)
}
$msiItem | Select-Object Name, @{ n = 'MB'; e = { $sizeMb } }, FullName
