<#
.SYNOPSIS
Measures EcclesiaMail performance and footprint budgets against tests/perf/budgets.json and enforces the 10%
regression gate.

.DESCRIPTION
Validates tests/perf/budgets.json, measures:
  1. Core installer & release binary footprint (<= 20 MB via MSI or LZX:21 cabinet matching MSI compression).
  2. Cold-start latency to first visible window (<= 300 ms median across isolated launches).
  3. Idle working-set memory after startup stabilization (<= 60 MB median).
  4. Store DB UI-mutation preemption and encrypted Tantivy search integration test timings.

Enforces the configured regression_tolerance_percent (10%) over any recorded baseline in tests/perf/budgets.json,
as well as the hard <= 20 MB installer footprint cap, and emits both a console Markdown summary table (plus
GITHUB_STEP_SUMMARY when running in CI) and an optional structured JSON report.

.EXAMPLE
pwsh tests/budgets.ps1 -Exe target/release/ecclesiamail.exe -Runs 5
#>
[CmdletBinding()]
param(
    [string] $Exe = 'target/release/ecclesiamail.exe',
    [int] $Runs = 5,
    [string] $Msi,
    [string] $JsonOut,
    [switch] $Json,
    [switch] $SkipGui,
    [switch] $SkipStoreTests,
    [switch] $StrictBudgets
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($Runs -lt 1) { throw '-Runs must be at least 1' }

$root = (Resolve-Path (Split-Path -Parent $PSScriptRoot)).Path
$perfFile = Join-Path $root 'tests/perf/budgets.json'
if (-not (Test-Path $perfFile)) { throw "Missing budget specification: $perfFile" }

$perf = Get-Content -Path $perfFile -Raw | ConvertFrom-Json
if ($null -eq $perf.regression_tolerance_percent) {
    throw 'tests/perf/budgets.json missing regression_tolerance_percent'
}
$tolerancePct = [double]$perf.regression_tolerance_percent

$requiredBudgets = @(
    'cold_start_to_usable_window_ms',
    'ui_thread_stall_max_ms',
    'ui_mutation_db_commit_ms',
    'encrypted_search_1m_messages_ms',
    'live_ram_search_ms',
    'idle_memory_one_account_mb',
    'core_installer_mb'
)
foreach ($key in $requiredBudgets) {
    $entry = $perf.budgets.$key
    if ($null -eq $entry -or $null -eq $entry.budget) {
        throw "tests/perf/budgets.json missing required budget '$key'"
    }
}

$exePath = if ([IO.Path]::IsPathRooted($Exe)) { $Exe } else { Join-Path $root $Exe }
if (-not (Test-Path $exePath)) {
    throw "Target executable not found: $exePath (build with 'cargo build --release -p ecclesiamail-app' first)"
}
$exePath = (Resolve-Path $exePath).Path
$exeInfo = Get-Item $exePath
$rawBinaryMb = [math]::Round($exeInfo.Length / 1MB, 2)

# 1. Core installer footprint (<= 20 MB): prefer explicit -Msi, else compress with LZX:21 matching MSI cabinet format.
$installerSource = 'LZX:21 cabinet'
$installerMb = 0.0
if ($Msi) {
    $msiFull = if ([IO.Path]::IsPathRooted($Msi)) { $Msi } else { Join-Path $root $Msi }
    if (-not (Test-Path $msiFull)) { throw "Specified -Msi not found: $msiFull" }
    $installerMb = [math]::Round((Get-Item $msiFull).Length / 1MB, 2)
    $installerSource = (Get-Item $msiFull).Name
} else {
    $cabDir = Join-Path ([IO.Path]::GetTempPath()) "ecclesiamail-budget-cab-$PID"
    New-Item -ItemType Directory -Force $cabDir | Out-Null
    try {
        & makecab.exe /D CompressionType=LZX /D CompressionMemory=21 /L $cabDir $exePath ecclesiamail.cab | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "makecab.exe failed with exit code $LASTEXITCODE" }
        $cabFile = Join-Path $cabDir 'ecclesiamail.cab'
        $installerMb = [math]::Round((Get-Item $cabFile).Length / 1MB, 2)
    }
    finally {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $cabDir
    }
}

function Get-Median([double[]] $values) {
    if ($null -eq $values -or $values.Count -eq 0) { return $null }
    $sorted = @($values | Sort-Object)
    $mid = [int][math]::Floor($sorted.Count / 2)
    return $sorted[$mid]
}

# 2. Cold start latency (<= 300 ms) and idle working-set RAM (<= 60 MB) against a seeded warm profile
#    (matching steady-state desktop launches), plus informational first-run vault-init latency.
$firstRunMs = $null
$coldTimes = New-Object System.Collections.Generic.List[double]
$ramSamples = New-Object System.Collections.Generic.List[double]
$coldStartMs = $null
$idleRamMb = $null

if (-not $SkipGui) {
    if (-not ('EcclesiaMailBudgetWindows' -as [type])) {
        Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class EcclesiaMailBudgetWindows {
    delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc f, IntPtr l);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    public static bool HasVisible(uint pid) {
        bool found = false;
        EnumWindows((h, l) => {
            uint p;
            GetWindowThreadProcessId(h, out p);
            if (p == pid && IsWindowVisible(h)) {
                found = true;
                return false;
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }
}
"@
    }

    $savedAppData = $env:APPDATA
    $savedLocalAppData = $env:LOCALAPPDATA
    $profilesRoot = Join-Path ([IO.Path]::GetTempPath()) "ecclesiamail-budget-profiles-$PID"
    try {
        # Seed one isolated profile once so measured cold starts reflect real returning launches
        # rather than first-ever DPAPI keygen + 17-table SQLite DDL + welcome-mail seeding.
        $env:APPDATA = Join-Path $profilesRoot 'warm\Roaming'
        $env:LOCALAPPDATA = Join-Path $profilesRoot 'warm\Local'
        New-Item -ItemType Directory -Force $env:APPDATA, $env:LOCALAPPDATA | Out-Null

        $seedProc = Start-Process -FilePath $exePath -PassThru
        $seedDeadline = (Get-Date).AddSeconds(15)
        while (-not [EcclesiaMailBudgetWindows]::HasVisible([uint32]$seedProc.Id)) {
            if ($seedProc.HasExited -or (Get-Date) -gt $seedDeadline) {
                if (-not $seedProc.HasExited) { Stop-Process -Id $seedProc.Id -Force -ErrorAction SilentlyContinue }
                throw 'ecclesiamail.exe did not display a visible window within 15 s during initial profile seed'
            }
            Start-Sleep -Milliseconds 2
        }
        $firstRunMs = [math]::Round(((Get-Date) - $seedProc.StartTime).TotalMilliseconds, 1)
        Start-Sleep -Milliseconds 300
        if (-not $seedProc.HasExited) {
            try { [void]$seedProc.CloseMainWindow() } catch { }
            if (-not $seedProc.WaitForExit(1500)) {
                Stop-Process -Id $seedProc.Id -Force -ErrorAction SilentlyContinue
                [void]$seedProc.WaitForExit(2000)
            }
        }
        Start-Sleep -Milliseconds 350

        for ($i = 0; $i -lt $Runs; $i++) {
            $proc = Start-Process -FilePath $exePath -PassThru
            $deadline = (Get-Date).AddSeconds(15)
            while (-not [EcclesiaMailBudgetWindows]::HasVisible([uint32]$proc.Id)) {
                if ($proc.HasExited -or (Get-Date) -gt $deadline) {
                    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
                    throw "ecclesiamail.exe did not display a visible window within 15 s (run $($i + 1))"
                }
                Start-Sleep -Milliseconds 2
            }
            $coldTimes.Add([math]::Round(((Get-Date) - $proc.StartTime).TotalMilliseconds, 1))

            # Allow initial frame and lazy surfaces to settle, then record idle working set.
            Start-Sleep -Milliseconds 300
            $proc.Refresh()
            if (-not $proc.HasExited) {
                $ramSamples.Add([math]::Round($proc.WorkingSet64 / 1MB, 2))
                try { [void]$proc.CloseMainWindow() } catch { }
                if (-not $proc.WaitForExit(1500)) {
                    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                    [void]$proc.WaitForExit(2000)
                }
            }
            Start-Sleep -Milliseconds 350
        }
    }
    finally {
        $env:APPDATA = $savedAppData
        $env:LOCALAPPDATA = $savedLocalAppData
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $profilesRoot
    }

    $coldStartMs = Get-Median $coldTimes.ToArray()
    $idleRamMb = Get-Median $ramSamples.ToArray()
}

# 3. Store DB commit preemption & encrypted Tantivy search integration test timings.
$dbTestPassed = $null
$dbTestWallMs = $null
$searchTestPassed = $null
$searchTestWallMs = $null

if (-not $SkipStoreTests) {
    Push-Location $root
    try {
        $cargo = if ($env:CARGO) { $env:CARGO } else { 'cargo' }

        $swDb = [Diagnostics.Stopwatch]::StartNew()
        & $cargo test --offline -p ecclesiamail-store --test pool_multilabel_and_blobs ui_mutation_writer_preempts_chunked_bulk_ingestion_within_50ms_ceiling -- --exact | Out-Null
        $swDb.Stop()
        $dbTestPassed = ($LASTEXITCODE -eq 0)
        $dbTestWallMs = [math]::Round($swDb.Elapsed.TotalMilliseconds, 1)

        $swSearch = [Diagnostics.Stopwatch]::StartNew()
        & $cargo test --offline -p ecclesiamail-store --test encrypted_search dual_tier_search_supports_field_filters_date_ranges_and_fast_query_latency -- --exact | Out-Null
        $swSearch.Stop()
        $searchTestPassed = ($LASTEXITCODE -eq 0)
        $searchTestWallMs = [math]::Round($swSearch.Elapsed.TotalMilliseconds, 1)
    }
    finally {
        Pop-Location
    }
}

function Get-EntryBaseline($entry) {
    if ($null -eq $entry) { return $null }
    $prop = $entry.PSObject.Properties['baseline']
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

$metrics = New-Object System.Collections.Generic.List[hashtable]
$metrics.Add(@{
    Key       = 'core_installer_mb'
    Name      = "Core installer ($installerSource)"
    Unit      = 'MB'
    Measured  = $installerMb
    Budget    = [double]$perf.budgets.core_installer_mb.budget
    Baseline  = Get-EntryBaseline $perf.budgets.core_installer_mb
    HardCap   = $true
})
if ($null -ne $coldStartMs) {
    $metrics.Add(@{
        Key      = 'cold_start_to_usable_window_ms'
        Name     = "Cold start to usable window (median of $($coldTimes.Count))"
        Unit     = 'ms'
        Measured = $coldStartMs
        Budget   = [double]$perf.budgets.cold_start_to_usable_window_ms.budget
        Baseline = Get-EntryBaseline $perf.budgets.cold_start_to_usable_window_ms
        HardCap  = $false
    })
}
if ($null -ne $idleRamMb) {
    $metrics.Add(@{
        Key      = 'idle_memory_one_account_mb'
        Name     = "Idle memory (median of $($ramSamples.Count))"
        Unit     = 'MB'
        Measured = $idleRamMb
        Budget   = [double]$perf.budgets.idle_memory_one_account_mb.budget
        Baseline = Get-EntryBaseline $perf.budgets.idle_memory_one_account_mb
        HardCap  = $false
    })
}

$failed = $false
$reportRows = New-Object System.Collections.Generic.List[hashtable]
$tableLines = New-Object System.Collections.Generic.List[string]
$tableLines.Add('| Metric | Measured | Budget | Baseline | Status |')
$tableLines.Add('| --- | ---: | ---: | ---: | --- |')

foreach ($m in $metrics) {
    $withinBudget = ($m.Measured -le $m.Budget)
    $status = if ($withinBudget) { 'within budget' } else { 'over budget' }
    $regressed = $false
    if ($null -ne $m.Baseline) {
        $limit = [double]$m.Baseline * (1.0 + ($tolerancePct / 100.0))
        if ($m.Measured -gt $limit) {
            $status = "regression (> $tolerancePct% over baseline)"
            $regressed = $true
            $failed = $true
        }
    }
    if (-not $withinBudget -and ($m.HardCap -or $StrictBudgets)) {
        $failed = $true
    }
    $shownBaseline = if ($null -ne $m.Baseline) { "$($m.Baseline) $($m.Unit)" } else { 'none' }
    $tableLines.Add("| $($m.Name) | $($m.Measured) $($m.Unit) | $($m.Budget) $($m.Unit) | $shownBaseline | $status |")
    $reportRows.Add(@{
        key           = $m.Key
        name          = $m.Name
        unit          = $m.Unit
        measured      = $m.Measured
        budget        = $m.Budget
        baseline      = $m.Baseline
        within_budget = $withinBudget
        regressed     = $regressed
        status        = $status
    })
}

if (-not $SkipStoreTests) {
    $dbStatus = if ($dbTestPassed) { 'pass (< 50 ms ceiling)' } else { 'FAIL' }
    $searchStatus = if ($searchTestPassed) { 'pass (< 15 ms target)' } else { 'FAIL' }
    if (-not $dbTestPassed -or -not $searchTestPassed) { $failed = $true }
    $tableLines.Add("| DB UI-mutation preemption test (wall) | $dbTestWallMs ms | $($perf.budgets.ui_mutation_db_commit_ms.budget) ms (ceil $($perf.budgets.ui_mutation_db_commit_ms.ceiling) ms) | n/a | $dbStatus |")
    $tableLines.Add("| Encrypted Tantivy search test (wall) | $searchTestWallMs ms | $($perf.budgets.encrypted_search_1m_messages_ms.budget) ms | n/a | $searchStatus |")
}

$tableLines.Add('')
$tableLines.Add("Release binary size (uncompressed): $rawBinaryMb MB ($exePath)")
if ($null -ne $firstRunMs) { $tableLines.Add("First-run vault init (informational): $firstRunMs ms") }
if ($coldTimes.Count -gt 0) { $tableLines.Add("Cold start runs (warm profile, ms): $($coldTimes -join ', ')") }
if ($ramSamples.Count -gt 0) { $tableLines.Add("Idle memory runs (MB): $($ramSamples -join ', ')") }

$reportObj = [ordered] @{
    timestamp_utc                = (Get-Date).ToUniversalTime().ToString('o')
    executable                   = $exePath
    raw_binary_mb                = $rawBinaryMb
    regression_tolerance_percent = $tolerancePct
    passed                       = (-not $failed)
    metrics                      = $reportRows
    samples                      = [ordered] @{
        first_run_vault_init_ms = $firstRunMs
        cold_start_ms           = @($coldTimes)
        idle_ram_mb             = @($ramSamples)
    }
    store_tests                  = [ordered] @{
        executed             = (-not $SkipStoreTests)
        db_preemption_passed = $dbTestPassed
        db_preemption_wall_ms = $dbTestWallMs
        encrypted_search_passed = $searchTestPassed
        encrypted_search_wall_ms = $searchTestWallMs
    }
}

$jsonText = $reportObj | ConvertTo-Json -Depth 6
if ($JsonOut) {
    $jsonDir = Split-Path -Parent $JsonOut
    if ($jsonDir -and -not (Test-Path $jsonDir)) { New-Item -ItemType Directory -Force $jsonDir | Out-Null }
    Set-Content -Path $JsonOut -Value $jsonText -Encoding utf8
}

if ($Json) {
    Write-Output $jsonText
} else {
    Write-Output ($tableLines -join "`n")
}

if ($env:GITHUB_STEP_SUMMARY) {
    (@('## EcclesiaMail Budgets', '') + $tableLines) -join "`n" | Add-Content -Path $env:GITHUB_STEP_SUMMARY
}

if ($failed) {
    exit 1
}
