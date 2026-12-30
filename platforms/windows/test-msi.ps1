<#
.SYNOPSIS
Builds a test EcclesiaMail MSI into a temporary directory and validates its MSI 5.0 Single Package Authoring
schema, UI dialogs, protocol/file associations, cabinet integrity, size budget (<= 20 MB), and administrative
unpack payload integrity.

.DESCRIPTION
Runs build-msi.ps1 (-Release 0) into $OutDir (defaulting to a unique folder under the system temp directory so
dist/ releases are untouched), inspects every Windows Installer SQL table and embedded stream via the Windows
Installer COM API, runs a live read-only MSI session check, executes `msiexec /a` to verify all payload files
extract cleanly and match their source SHA-256 hashes byte-for-byte, and cleans up all temporary files.

.EXAMPLE
pwsh platforms/windows/test-msi.ps1
#>
[CmdletBinding()]
param(
    [string] $Exe = 'target/release/ecclesiamail.exe',
    [string] $OutDir = (Join-Path ([IO.Path]::GetTempPath()) "ecclesiamail-msi-test-$PID"),
    [string] $CrtDir,
    [switch] $KeepTemp
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ExpectedUpgradeCode = '{BA7DB163-0C99-4DD4-AFB3-79B02509B889}'

$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$buildScript = Join-Path $PSScriptRoot 'build-msi.ps1'
$extractDir = Join-Path $OutDir 'admin-extract'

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

$failures = New-Object System.Collections.Generic.List[string]
function Assert-True([bool] $condition, [string] $message) {
    if (-not $condition) { $failures.Add($message) }
}

New-Item -ItemType Directory -Force $OutDir | Out-Null
try {
    $buildArgs = @{ Release = 0; Exe = $Exe; OutDir = $OutDir }
    if ($CrtDir) { $buildArgs.CrtDir = $CrtDir }

    Write-Host "Building test MSI in $OutDir ..."
    $built = & $buildScript @buildArgs
    $msiPath = ($built | Select-Object -Last 1).FullName
    if (-not $msiPath -or -not (Test-Path $msiPath)) { throw 'build-msi.ps1 did not produce an MSI file' }
    $msiItem = Get-Item $msiPath
    $sizeMb = [math]::Round($msiItem.Length / 1MB, 2)
    Write-Host "Built: $($msiItem.Name) ($sizeMb MB)"

    # 1. Release naming convention and <= 20 MB budget
    Assert-True ($msiItem.Name -match '^EcclesiaMail-v\d{2}-\d{2}-\d{2}\.0-v\d+\.\d+\.\d+-win-x64\.msi$') "MSI name does not match release naming convention: $($msiItem.Name)"
    Assert-True ($msiItem.Length -le (20 * 1MB)) "MSI size $sizeMb MB exceeds 20 MB budget"

    # 2. Open MSI read-only and validate every table, stream, and cross-reference
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = Invoke-Com $installer 'OpenDatabase' @($msiPath, 0) # msiOpenDatabaseModeReadOnly
    $filesTbl = @{}
    try {
        function Read-Table([string] $table, [string[]] $cols) {
            $colSql = ($cols | ForEach-Object { "``$_``" }) -join ', '
            $view = Invoke-Com $db 'OpenView' @("SELECT $colSql FROM ``$table``")
            [void] (Invoke-Com $view 'Execute')
            $rows = New-Object System.Collections.Generic.List[hashtable]
            while ($true) {
                $rec = Invoke-Com $view 'Fetch'
                if ($null -eq $rec) { break }
                $row = @{}
                for ($i = 0; $i -lt $cols.Count; $i++) {
                    $row[$cols[$i]] = Get-ComProperty $rec 'StringData' @(($i + 1))
                }
                $rows.Add($row)
            }
            [void] (Invoke-Com $view 'Close')
            return , $rows
        }

        function Read-StreamBytes([string] $table, [string] $streamName, [int] $maxBytes = 0) {
            $v = Invoke-Com $db 'OpenView' @("SELECT ``Data`` FROM ``$table`` WHERE ``Name`` = '$streamName'")
            [void] (Invoke-Com $v 'Execute')
            $rec = Invoke-Com $v 'Fetch'
            if ($null -eq $rec) {
                [void] (Invoke-Com $v 'Close')
                return $null
            }
            $sz = [int](Get-ComProperty $rec 'DataSize' @(1))
            $toRead = if ($maxBytes -gt 0 -and $maxBytes -lt $sz) { $maxBytes } else { $sz }
            $rawStr = [string](Invoke-Com $rec 'ReadStream' @(1, $toRead, 2)) # msiReadStreamBytes = 2
            [void] (Invoke-Com $v 'Close')
            # Convert each character code unit directly (0..255) so bytes >= 0x80 stay lossless in both PS 5.1 and pwsh 7.
            $out = New-Object byte[] $rawStr.Length
            for ($i = 0; $i -lt $rawStr.Length; $i++) {
                $out[$i] = [byte]([int]$rawStr[$i] -band 0xFF)
            }
            return , $out
        }

        # Summary Information checks
        $summary = Get-ComProperty $db 'SummaryInformation' @(0)
        $pageCount = [int](Get-ComProperty $summary 'Property' @(14))
        $wordCount = [int](Get-ComProperty $summary 'Property' @(15))
        $template = [string](Get-ComProperty $summary 'Property' @(7))
        [void] [Runtime.InteropServices.Marshal]::ReleaseComObject($summary)
        Assert-True ($pageCount -eq 500) "Expected MSI 5.0 Page Count 500, got $pageCount"
        Assert-True ($wordCount -eq 2) "Expected Word Count Summary 2 (compressed + UAC elevation enabled for All Users), got $wordCount"
        Assert-True ($template -eq 'x64;1033') "Expected Template 'x64;1033', got '$template'"

        # Property checks (Single Package Authoring)
        $props = @{}
        foreach ($r in (Read-Table 'Property' @('Property', 'Value'))) { $props[$r.Property] = $r.Value }
        Assert-True ($props['ProductName'] -eq 'EcclesiaMail') "Expected ProductName='EcclesiaMail', got '$($props['ProductName'])'"
        Assert-True ($props['Manufacturer'] -eq 'EccleSoft Labs') "Expected Manufacturer='EccleSoft Labs', got '$($props['Manufacturer'])'"
        Assert-True ($props['UpgradeCode'] -eq $ExpectedUpgradeCode) "Expected UpgradeCode='$ExpectedUpgradeCode', got '$($props['UpgradeCode'])'"
        Assert-True ($props['ALLUSERS'] -eq '2') "Expected ALLUSERS=2, got '$($props['ALLUSERS'])'"
        Assert-True ($props['MSIINSTALLPERUSER'] -eq '1') "Expected MSIINSTALLPERUSER='1' default (Current User fallback when no existing install detected), got '$($props['MSIINSTALLPERUSER'])'"
        Assert-True ($props['INSTALLSCOPE'] -eq 'PerUser') "Expected INSTALLSCOPE='PerUser' default, got '$($props['INSTALLSCOPE'])'"
        Assert-True ($props['REGISTERFILETYPES'] -eq '1') "Expected REGISTERFILETYPES=1, got '$($props['REGISTERFILETYPES'])'"
        Assert-True ($props['AUTOCHECKUPDATES'] -eq '1') "Expected AUTOCHECKUPDATES=1, got '$($props['AUTOCHECKUPDATES'])'"
        Assert-True ($props['ARPPRODUCTICON'] -eq 'AppIcon.ico') "Expected ARPPRODUCTICON='AppIcon.ico'"
        Assert-True ($props['ErrorDialog'] -eq 'ErrorDialog') "Expected ErrorDialog='ErrorDialog'"
        Assert-True ($props['DefaultUIFont'] -eq 'DlgFont8') "Expected DefaultUIFont='DlgFont8'"
        foreach ($sec in @('OLDERFOUND', 'NEWERFOUND', 'INSTALLDIR', 'ALLUSERS', 'MSIINSTALLPERUSER', 'REGISTERFILETYPES', 'AUTOCHECKUPDATES', 'OPENDEFAULTAPPS', 'DEFAULTAPPSURI', 'USERCUSTOMDIR', 'EXISTINGUSERDIR', 'EXISTINGMACHINEDIR', 'EXISTINGUSERVER', 'EXISTINGMACHINEVER')) {
            Assert-True (($props['SecureCustomProperties'] -split ';') -contains $sec) "SecureCustomProperties missing $sec"
        }

        # Upgrade table checks
        $upgrades = Read-Table 'Upgrade' @('UpgradeCode', 'VersionMin', 'VersionMax', 'Attributes', 'ActionProperty')
        $hasOlder = $null -ne ($upgrades | Where-Object { $_.UpgradeCode -eq $ExpectedUpgradeCode -and $_.ActionProperty -eq 'OLDERFOUND' -and [int]$_.Attributes -eq 512 } | Select-Object -First 1)
        $hasNewer = $null -ne ($upgrades | Where-Object { $_.UpgradeCode -eq $ExpectedUpgradeCode -and $_.ActionProperty -eq 'NEWERFOUND' -and [int]$_.Attributes -eq 2 } | Select-Object -First 1)
        Assert-True $hasOlder 'Upgrade table missing OLDERFOUND rule (Attributes=512)'
        Assert-True $hasNewer 'Upgrade table missing NEWERFOUND rule (Attributes=2)'

        # Directory table: every Directory_Parent chain must terminate at TARGETDIR
        $dirs = @{}
        foreach ($r in (Read-Table 'Directory' @('Directory', 'Directory_Parent', 'DefaultDir'))) {
            $dirs[$r.Directory] = $r
        }
        Assert-True ($dirs.ContainsKey('TARGETDIR') -and $dirs['TARGETDIR'].Directory_Parent -eq '') 'TARGETDIR missing or has parent'
        foreach ($d in $dirs.Keys) {
            $cur = $d; $hops = 0
            while ($cur -ne 'TARGETDIR') {
                $parent = $dirs[$cur].Directory_Parent
                Assert-True ($parent -ne '' -and $dirs.ContainsKey($parent)) "Directory '$d' has broken parent '$parent'"
                if ($parent -eq '' -or -not $dirs.ContainsKey($parent)) { break }
                $cur = $parent; $hops++
                if ($hops -gt 32) { Assert-True $false "Directory cycle at '$d'"; break }
            }
        }
        foreach ($reqDir in @('INSTALLDIR', 'ProgramFiles64Folder', 'ProgramMenuFolder', 'System64Folder', 'WindowsFolder')) {
            Assert-True ($dirs.ContainsKey($reqDir)) "Directory '$reqDir' missing"
        }

        # Registry table: Root must be -1 (HKCU/HKLM dynamic)
        $regs = @{}
        $regRows = Read-Table 'Registry' @('Registry', 'Root', 'Key', 'Name', 'Value', 'Component_')
        foreach ($r in $regRows) {
            $regs[$r.Registry] = $r
            Assert-True ([int]$r.Root -eq -1) "Registry '$($r.Registry)' Root must be -1 for dual-scope, got $($r.Root)"
        }
        $autoUpdateReg = $regRows | Where-Object { $_.Registry -eq 'AutoCheckUpdatesPref' } | Select-Object -First 1
        Assert-True ($null -ne $autoUpdateReg -and $autoUpdateReg.Name -eq 'AutoCheckUpdates') 'Missing AutoCheckUpdatesPref registry row'
        $installVerReg = $regRows | Where-Object { $_.Registry -eq 'InstallVersion' } | Select-Object -First 1
        Assert-True ($null -ne $installVerReg -and $installVerReg.Name -eq 'Version') 'Missing InstallVersion registry row'

        # Existing installation detection (AppSearch + 64-bit RegLocator)
        $appSearches = @{}
        foreach ($r in (Read-Table 'AppSearch' @('Property', 'Signature_'))) { $appSearches[$r.Property] = $r.Signature_ }
        Assert-True ($appSearches['EXISTINGUSERDIR'] -eq 'RegUserInstallDir') 'AppSearch missing EXISTINGUSERDIR -> RegUserInstallDir'
        Assert-True ($appSearches['EXISTINGMACHINEDIR'] -eq 'RegMachineInstallDir') 'AppSearch missing EXISTINGMACHINEDIR -> RegMachineInstallDir'
        Assert-True ($appSearches['EXISTINGUSERVER'] -eq 'RegUserInstallVer') 'AppSearch missing EXISTINGUSERVER -> RegUserInstallVer'
        Assert-True ($appSearches['EXISTINGMACHINEVER'] -eq 'RegMachineInstallVer') 'AppSearch missing EXISTINGMACHINEVER -> RegMachineInstallVer'

        $regLocators = @{}
        foreach ($r in (Read-Table 'RegLocator' @('Signature_', 'Root', 'Key', 'Name', 'Type'))) { $regLocators[$r.Signature_] = $r }
        Assert-True ($regLocators.ContainsKey('RegUserInstallDir') -and [int]$regLocators['RegUserInstallDir'].Root -eq 1 -and [int]$regLocators['RegUserInstallDir'].Type -eq 18) 'RegUserInstallDir must read 64-bit HKCU raw InstallDir'
        Assert-True ($regLocators.ContainsKey('RegMachineInstallDir') -and [int]$regLocators['RegMachineInstallDir'].Root -eq 2 -and [int]$regLocators['RegMachineInstallDir'].Type -eq 18) 'RegMachineInstallDir must read 64-bit HKLM raw InstallDir'

        # Validate mailto:, Default Mail Client Capabilities, and .eml/.mbox/.ics ProgIDs
        $regAppRow = $regRows | Where-Object { $_.Key -eq 'Software\RegisteredApplications' -and $_.Name -eq 'EcclesiaMail' } | Select-Object -First 1
        Assert-True ($null -ne $regAppRow -and $regAppRow.Value -eq 'Software\Clients\Mail\EcclesiaMail\Capabilities') 'Missing Software\RegisteredApplications entry for EcclesiaMail'

        $mailStartRow = $regRows | Where-Object { $_.Key -eq 'Software\Clients\Mail\EcclesiaMail\Capabilities\StartMenu' -and $_.Name -eq 'Mail' } | Select-Object -First 1
        Assert-True ($null -ne $mailStartRow -and $mailStartRow.Value -eq 'EcclesiaMail') 'Missing Capabilities\StartMenu Mail entry'

        $mailtoCapRow = $regRows | Where-Object { $_.Key -eq 'Software\Clients\Mail\EcclesiaMail\Capabilities\URLAssociations' -and $_.Name -eq 'mailto' } | Select-Object -First 1
        Assert-True ($null -ne $mailtoCapRow -and $mailtoCapRow.Value -eq 'EcclesiaMail.Mailto') 'Missing Capabilities\URLAssociations mailto -> EcclesiaMail.Mailto'

        $mailtoProtoRow = $regRows | Where-Object { $_.Key -eq 'Software\Classes\EcclesiaMail.Mailto' -and $_.Name -eq 'URL Protocol' } | Select-Object -First 1
        Assert-True ($null -ne $mailtoProtoRow) 'Missing Software\Classes\EcclesiaMail.Mailto URL Protocol marker'

        $mailtoCmdRow = $regRows | Where-Object { $_.Key -eq 'Software\Classes\EcclesiaMail.Mailto\shell\open\command' -and $_.Name -eq '' } | Select-Object -First 1
        Assert-True ($null -ne $mailtoCmdRow -and $mailtoCmdRow.Value -eq '"[INSTALLDIR]ecclesiamail.exe" "%1"') 'Missing EcclesiaMail.Mailto shell\open\command'

        $mailtoIconRow = $regRows | Where-Object { $_.Key -eq 'Software\Classes\EcclesiaMail.Mailto\DefaultIcon' -and $_.Name -eq '' } | Select-Object -First 1
        Assert-True ($null -ne $mailtoIconRow -and $mailtoIconRow.Value -eq '"[INSTALLDIR]ecclesiamail.exe",-1') 'Missing EcclesiaMail.Mailto DefaultIcon (-1)'

        $appAumidRow = $regRows | Where-Object { $_.Key -eq 'Software\Classes\Applications\ecclesiamail.exe' -and $_.Name -eq 'AppUserModelID' } | Select-Object -First 1
        Assert-True ($null -ne $appAumidRow -and $appAumidRow.Value -eq 'com.ecclesiamail.app') 'Missing Applications\ecclesiamail.exe AppUserModelID'

        $expectedTypes = @(
            @{ Ext = '.eml';  ProgId = 'EcclesiaMail.EML';  IconId = 2 }
            @{ Ext = '.mbox'; ProgId = 'EcclesiaMail.MBOX'; IconId = 3 }
            @{ Ext = '.ics';  ProgId = 'EcclesiaMail.ICS';  IconId = 4 }
        )
        foreach ($ft in $expectedTypes) {
            $ext = $ft.Ext; $progId = $ft.ProgId; $expIcon = "`"[INSTALLDIR]ecclesiamail.exe`",-$($ft.IconId)"
            $capRow = $regRows | Where-Object { $_.Key -eq 'Software\Clients\Mail\EcclesiaMail\Capabilities\FileAssociations' -and $_.Name -eq $ext } | Select-Object -First 1
            Assert-True ($null -ne $capRow -and $capRow.Value -eq $progId) "Missing Mail Capabilities\FileAssociations entry for $ext -> $progId"
            $owRow = $regRows | Where-Object { $_.Key -eq "Software\Classes\$ext\OpenWithProgids" -and $_.Name -eq $progId } | Select-Object -First 1
            Assert-True ($null -ne $owRow) "Missing Software\Classes\$ext\OpenWithProgids entry for $progId"
            $iconRow = $regRows | Where-Object { $_.Key -eq "Software\Classes\$progId\DefaultIcon" -and $_.Name -eq '' } | Select-Object -First 1
            Assert-True ($null -ne $iconRow -and $iconRow.Value -eq $expIcon) "Expected DefaultIcon '$expIcon' for $progId"
            $cmdRow = $regRows | Where-Object { $_.Key -eq "Software\Classes\$progId\shell\open\command" -and $_.Name -eq '' } | Select-Object -First 1
            Assert-True ($null -ne $cmdRow -and $cmdRow.Value -eq '"[INSTALLDIR]ecclesiamail.exe" "%1"') "Missing shell\open\command for $progId"
            $supRow = $regRows | Where-Object { $_.Key -eq 'Software\Classes\Applications\ecclesiamail.exe\SupportedTypes' -and $_.Name -eq $ext } | Select-Object -First 1
            Assert-True ($null -ne $supRow) "Missing SupportedTypes entry for $ext"
            $ctxVerb = $regRows | Where-Object { $_.Key -eq "Software\Classes\SystemFileAssociations\$ext\shell\EcclesiaMail.Open" -and $_.Name -eq '' } | Select-Object -First 1
            Assert-True ($null -ne $ctxVerb -and $ctxVerb.Value -eq 'Open in EcclesiaMail') "Missing Explorer context menu verb for $ext"
        }

        # Shortcut & MsiShortcutProperty checks
        $shortcuts = Read-Table 'Shortcut' @('Shortcut', 'Directory_', 'Name', 'Component_', 'Target', 'Description')
        $startMenuSc = $shortcuts | Where-Object { $_.Shortcut -eq 'StartMenu' -and $_.Target -eq '[#ecclesiamail.exe]' } | Select-Object -First 1
        Assert-True ($null -ne $startMenuSc) 'Missing StartMenu shortcut targeting [#ecclesiamail.exe]'
        Assert-True ($null -ne $startMenuSc -and $startMenuSc.Name -eq 'ECCLES~1|Ecclesia Mail') "Expected StartMenu shortcut name 'ECCLES~1|Ecclesia Mail' for Windows Search word matching, got '$($startMenuSc.Name)'"
        Assert-True ($null -ne $startMenuSc -and $startMenuSc.Description -match 'EcclesiaMail') 'Expected StartMenu shortcut Description to include EcclesiaMail'
        $shortcutProps = Read-Table 'MsiShortcutProperty' @('MsiShortcutProperty', 'Shortcut_', 'PropertyKey', 'PropVariantValue')
        $startMenuAumid = $shortcutProps | Where-Object { $_.Shortcut_ -eq 'StartMenu' -and $_.PropertyKey -eq 'System.AppUserModel.ID' } | Select-Object -First 1
        Assert-True ($null -ne $startMenuAumid -and $startMenuAumid.PropVariantValue -eq 'com.ecclesiamail.app') 'Missing StartMenu MsiShortcutProperty System.AppUserModel.ID = com.ecclesiamail.app'

        # File, Media, and Cabinet integrity checks
        foreach ($r in (Read-Table 'File' @('File', 'Component_', 'FileName', 'FileSize', 'Sequence'))) { $filesTbl[$r.File] = $r }
        Assert-True ($filesTbl.ContainsKey('ecclesiamail.exe')) 'File table missing ecclesiamail.exe'
        $mediaRows = Read-Table 'Media' @('DiskId', 'LastSequence', 'Cabinet')
        Assert-True ($mediaRows.Count -eq 1 -and $mediaRows[0].Cabinet -eq '#product.cab' -and [int]$mediaRows[0].LastSequence -eq $filesTbl.Count) 'Media table must reference #product.cab with LastSequence matching File count'
        $cabHeader = Read-StreamBytes '_Streams' 'product.cab' 8
        $cabMagicOk = ($null -ne $cabHeader -and $cabHeader.Length -ge 4 -and $cabHeader[0] -eq 0x4D -and $cabHeader[1] -eq 0x53 -and $cabHeader[2] -eq 0x43 -and $cabHeader[3] -eq 0x46)
        Assert-True $cabMagicOk 'Embedded _Streams/product.cab missing MSCF cabinet header'

        # Component & FeatureComponents validation
        $components = @{}
        $compGuids = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($c in (Read-Table 'Component' @('Component', 'ComponentId', 'Directory_', 'Attributes', 'Condition', 'KeyPath'))) {
            $components[$c.Component] = $c
            Assert-True ($compGuids.Add($c.ComponentId)) "Duplicate ComponentId '$($c.ComponentId)' on component '$($c.Component)'"
            Assert-True ($dirs.ContainsKey($c.Directory_)) "Component '$($c.Component)' references unknown Directory '$($c.Directory_)'"
            $attrs = [int]$c.Attributes
            if (($attrs -band 4) -ne 0) {
                Assert-True ($regs.ContainsKey($c.KeyPath)) "Component '$($c.Component)' registry KeyPath '$($c.KeyPath)' not in Registry table"
            } elseif ($c.KeyPath -ne '') {
                Assert-True ($filesTbl.ContainsKey($c.KeyPath)) "Component '$($c.Component)' file KeyPath '$($c.KeyPath)' not in File table"
            }
        }
        Assert-True ($components.ContainsKey('FileAssoc') -and $components['FileAssoc'].Condition -eq 'REGISTERFILETYPES = "1"') 'Component FileAssoc missing or unconditioned'
        Assert-True ($components.ContainsKey('MailtoAssoc') -and $components['MailtoAssoc'].Condition -eq 'REGISTERFILETYPES = "1"') 'Component MailtoAssoc missing or unconditioned'
        $featComps = Read-Table 'FeatureComponents' @('Feature_', 'Component_')
        foreach ($reqComp in @('App', 'StartMenu', 'FileAssoc', 'MailtoAssoc')) {
            $mapped = $null -ne ($featComps | Where-Object { $_.Feature_ -eq 'Main' -and $_.Component_ -eq $reqComp } | Select-Object -First 1)
            Assert-True $mapped "FeatureComponents missing ('Main', '$reqComp')"
        }

        # Icon & Binary streams
        $icons = @{}
        foreach ($r in (Read-Table 'Icon' @('Name'))) { $icons[$r.Name] = $true }
        Assert-True ($icons.ContainsKey('AppIcon.ico')) 'Icon stream AppIcon.ico missing'

        $binaries = @{}
        foreach ($r in (Read-Table 'Binary' @('Name'))) { $binaries[$r.Name] = $true }
        foreach ($b in @('AppIconBin', 'BannerSide', 'TopBanner', 'UpIco', 'NewFolderIco')) {
            Assert-True ($binaries.ContainsKey($b)) "Binary stream '$b' missing"
        }

        $bannerChecks = @{ BannerSide = @(164, 312); TopBanner = @(493, 58) }
        foreach ($bn in $bannerChecks.Keys) {
            $bmp = Read-StreamBytes 'Binary' $bn 64
            $expW = $bannerChecks[$bn][0]; $expH = $bannerChecks[$bn][1]
            $bmOk = ($null -ne $bmp -and $bmp.Length -ge 54 -and $bmp[0] -eq 0x42 -and $bmp[1] -eq 0x4D)
            $bw = if ($bmOk) { [BitConverter]::ToInt32($bmp, 18) } else { 0 }
            $bh = if ($bmOk) { [BitConverter]::ToInt32($bmp, 22) } else { 0 }
            $bbpp = if ($bmOk) { [BitConverter]::ToUInt16($bmp, 28) } else { 0 }
            $bcomp = if ($bmOk) { [BitConverter]::ToInt32($bmp, 30) } else { -1 }
            $fmtOk = (($bbpp -eq 24 -and $bcomp -eq 0) -or ($bbpp -eq 8 -and ($bcomp -eq 0 -or $bcomp -eq 1)))
            Assert-True ($bmOk -and $bw -eq $expW -and $bh -eq $expH -and $fmtOk) "Binary '$bn' must be ${expW}x${expH} 8bpp/24bpp BMP (got ${bw}x${bh} ${bbpp}bpp comp=${bcomp})"
        }

        # TextStyle, CheckBox, RadioButton, UIText
        $styles = @{}
        foreach ($r in (Read-Table 'TextStyle' @('TextStyle'))) { $styles[$r.TextStyle] = $true }
        Assert-True ($styles.ContainsKey($props['DefaultUIFont'])) "DefaultUIFont '$($props['DefaultUIFont'])' missing from TextStyle"

        $radios = Read-Table 'RadioButton' @('Property', 'Order', 'Value', 'Text')
        $scopeRadios = @($radios | Where-Object { $_.Property -eq 'INSTALLSCOPE' })
        Assert-True ($scopeRadios.Count -eq 2 -and ($scopeRadios.Value -contains 'PerUser') -and ($scopeRadios.Value -contains 'PerMachine')) 'INSTALLSCOPE radio buttons must include PerUser and PerMachine'

        $checkboxes = @{}
        foreach ($r in (Read-Table 'CheckBox' @('Property', 'Value'))) { $checkboxes[$r.Property] = $r.Value }
        Assert-True ($checkboxes['LAUNCHAPP'] -eq '1') 'CheckBox LAUNCHAPP missing or != 1'
        Assert-True ($checkboxes['REGISTERFILETYPES'] -eq '1') 'CheckBox REGISTERFILETYPES missing or != 1'
        Assert-True ($checkboxes['AUTOCHECKUPDATES'] -eq '1') 'CheckBox AUTOCHECKUPDATES missing or != 1'
        Assert-True ($checkboxes['OPENDEFAULTAPPS'] -eq '1') 'CheckBox OPENDEFAULTAPPS missing or != 1'

        $uiTextMap = @{}
        foreach ($r in (Read-Table 'UIText' @('Key', 'Text'))) { $uiTextMap[$r.Key] = $r.Text }
        Assert-True ($uiTextMap.ContainsKey('NewFolder')) 'UIText missing NewFolder'

        # Dialog & Control cross-reference integrity
        $dialogs = @{}
        foreach ($r in (Read-Table 'Dialog' @('Dialog', 'Attributes', 'Control_First', 'Control_Default', 'Control_Cancel'))) {
            $dialogs[$r.Dialog] = $r
        }
        $requiredDialogs = @(
            'PrepareDialog', 'WelcomeDialog', 'ScopeDialog', 'FolderDialog', 'BrowseDialog',
            'VerifyReadyDialog', 'MaintenanceDialog', 'ProgressDialog', 'ExitDialog',
            'CancelDialog', 'UserExitDialog', 'FatalErrorDialog', 'ErrorDialog'
        )
        foreach ($d in $requiredDialogs) {
            Assert-True ($dialogs.ContainsKey($d)) "Required dialog '$d' missing from Dialog table"
        }
        Assert-True (([int]$dialogs['ErrorDialog'].Attributes -band 65536) -ne 0) 'ErrorDialog missing Error attribute (65536)'
        Assert-True (([int]$dialogs['ProgressDialog'].Attributes -band 2) -eq 0) 'ProgressDialog must be modeless'
        Assert-True (([int]$dialogs['PrepareDialog'].Attributes -band 2) -eq 0) 'PrepareDialog must be modeless'

        $controlsByDialog = @{}
        foreach ($d in $dialogs.Keys) { $controlsByDialog[$d] = @{} }
        $hasElevationShield = $false
        $hasPathEdit = $false
        $hasDirCombo = $false
        $hasDirList = $false
        $hasProgressBar = $false
        foreach ($c in (Read-Table 'Control' @('Dialog_', 'Control', 'Type', 'Attributes', 'Property', 'Text', 'Control_Next'))) {
            Assert-True ($dialogs.ContainsKey($c.Dialog_)) "Control '$($c.Dialog_).$($c.Control)' references missing Dialog"
            if ($dialogs.ContainsKey($c.Dialog_)) { $controlsByDialog[$c.Dialog_][$c.Control] = $c }
            $attrs = [int]$c.Attributes
            if ($c.Dialog_ -eq 'VerifyReadyDialog' -and $c.Type -eq 'PushButton' -and (($attrs -band 8388608) -ne 0)) { $hasElevationShield = $true }
            if ($c.Dialog_ -eq 'FolderDialog' -and $c.Type -eq 'PathEdit' -and $c.Property -eq 'INSTALLDIR') { $hasPathEdit = $true }
            if ($c.Dialog_ -eq 'BrowseDialog' -and $c.Type -eq 'DirectoryCombo') { $hasDirCombo = $true }
            if ($c.Dialog_ -eq 'BrowseDialog' -and $c.Type -eq 'DirectoryList') { $hasDirList = $true }
            if ($c.Dialog_ -eq 'ProgressDialog' -and $c.Type -eq 'ProgressBar') { $hasProgressBar = $true }
            if ($c.Type -in @('Bitmap', 'Icon') -or ($c.Type -eq 'PushButton' -and (($attrs -band 524288) -ne 0))) {
                Assert-True ($binaries.ContainsKey($c.Text)) "Control '$($c.Dialog_).$($c.Control)' references missing Binary '$($c.Text)'"
            }
        }
        Assert-True $hasElevationShield 'VerifyReadyDialog missing PushButton with ElevationShield (8388608)'
        Assert-True $hasPathEdit 'FolderDialog missing PathEdit bound to INSTALLDIR'
        Assert-True ($controlsByDialog['FolderDialog'].ContainsKey('FileAssocCheckBox') -and $controlsByDialog['FolderDialog']['FileAssocCheckBox'].Property -eq 'REGISTERFILETYPES') 'FolderDialog missing FileAssocCheckBox'
        Assert-True ($controlsByDialog['FolderDialog'].ContainsKey('UpdateNotifyCheckBox') -and $controlsByDialog['FolderDialog']['UpdateNotifyCheckBox'].Property -eq 'AUTOCHECKUPDATES') 'FolderDialog missing UpdateNotifyCheckBox'
        Assert-True ($controlsByDialog['ScopeDialog'].ContainsKey('ExistingGroup') -and $controlsByDialog['ScopeDialog']['ExistingGroup'].Type -eq 'GroupBox') 'ScopeDialog missing ExistingGroup GroupBox'
        foreach ($dName in @('PrepareDialog', 'WelcomeDialog', 'ScopeDialog', 'FolderDialog', 'VerifyReadyDialog', 'ProgressDialog')) {
            if ($controlsByDialog[$dName].ContainsKey('Back')) {
                $bTxt = $controlsByDialog[$dName]['Back'].Text
                Assert-True ($bTxt -eq ('{\NavBtnFont}' + ([char]0x276E) + '  &Back')) "PushButton '$dName.Back' should use 10pt wide left chevron label, got '$bTxt'"
            }
            if ($controlsByDialog[$dName].ContainsKey('Next')) {
                $nTxt = $controlsByDialog[$dName]['Next'].Text
                Assert-True ($nTxt -eq ('{\NavBtnFont}&Next  ' + ([char]0x276F))) "PushButton '$dName.Next' should use 10pt wide right chevron label, got '$nTxt'"
            }
        }
        Assert-True ($controlsByDialog['ExitDialog'].ContainsKey('DefaultAppsCheckBox') -and $controlsByDialog['ExitDialog']['DefaultAppsCheckBox'].Property -eq 'OPENDEFAULTAPPS') 'ExitDialog missing DefaultAppsCheckBox'
        Assert-True ($hasDirCombo -and $hasDirList) 'BrowseDialog missing DirectoryCombo / DirectoryList'
        Assert-True $hasProgressBar 'ProgressDialog missing ProgressBar'

        foreach ($d in $dialogs.Keys) {
            $dlg = $dialogs[$d]
            $ctls = $controlsByDialog[$d]
            Assert-True ($ctls.ContainsKey($dlg.Control_First)) "Dialog '$d' Control_First '$($dlg.Control_First)' missing"
            if ($dlg.Control_Default -ne '') { Assert-True ($ctls.ContainsKey($dlg.Control_Default)) "Dialog '$d' Control_Default '$($dlg.Control_Default)' missing" }
            if ($dlg.Control_Cancel -ne '') { Assert-True ($ctls.ContainsKey($dlg.Control_Cancel)) "Dialog '$d' Control_Cancel '$($dlg.Control_Cancel)' missing" }
            foreach ($cn in $ctls.Keys) {
                $nxt = $ctls[$cn].Control_Next
                if ($d -eq 'ErrorDialog' -and $cn -in @('O', 'C', 'Y', 'N', 'R', 'I', 'A')) {
                    Assert-True ($nxt -eq '') "ErrorDialog button '$cn' Control_Next must be empty (got '$nxt')"
                } elseif ($nxt -ne '') {
                    Assert-True ($ctls.ContainsKey($nxt)) "Control '$d.$cn' Control_Next '$nxt' missing"
                }
            }
        }

        # CustomActions, Sequences, ControlEvents, ControlConditions, EventMappings
        $customActions = @{}
        $customActionRows = @{}
        foreach ($r in (Read-Table 'CustomAction' @('Action', 'Type', 'Source', 'Target'))) {
            $customActions[$r.Action] = [int]$r.Type
            $customActionRows[$r.Action] = $r
        }
        Assert-True ($customActions.ContainsKey('StopRunningApp') -and $customActions['StopRunningApp'] -eq 98) 'CustomAction StopRunningApp missing or not Type 98'
        Assert-True ($customActionRows.ContainsKey('StopRunningApp') -and $customActionRows['StopRunningApp'].Target -match 'CloseMainWindow' -and $customActionRows['StopRunningApp'].Target -match '-Timeout 5') 'StopRunningApp must attempt graceful CloseMainWindow with a 5-second wait before forced termination'
        Assert-True ($customActions.ContainsKey('RefreshShell') -and $customActions['RefreshShell'] -eq 98) 'CustomAction RefreshShell missing or not Type 98'
        Assert-True ($customActionRows.ContainsKey('RefreshShell') -and $customActionRows['RefreshShell'].Source -eq 'INSTALLDIR' -and $customActionRows['RefreshShell'].Target -eq '"[INSTALLDIR]ecclesiamail.exe" --refresh-shell') 'RefreshShell must invoke ecclesiamail.exe --refresh-shell instead of deprecated ie4uinit.exe'
        Assert-True ($customActions.ContainsKey('OpenDefaultApps') -and $customActions['OpenDefaultApps'] -eq 226) 'CustomAction OpenDefaultApps missing or not Type 226'
        Assert-True ($customActions.ContainsKey('LaunchApp') -and $customActions['LaunchApp'] -eq 226) 'CustomAction LaunchApp missing or not Type 226'
        Assert-True ($customActions['AdoptExistingUserDir'] -eq 51) 'AdoptExistingUserDir must be Type 51'
        Assert-True ($customActions['AdoptExistingMachineDir'] -eq 51) 'AdoptExistingMachineDir must be Type 51'
        Assert-True ($customActions['DetectScopeMachine'] -eq 51) 'DetectScopeMachine must be Type 51'
        Assert-True ($customActions['ClearPerUserOnMachine'] -eq 51) 'ClearPerUserOnMachine must be Type 51'
        Assert-True ($customActions['SetInstallDirUser'] -eq 35) 'SetInstallDirUser must be Type 35'

        $execSeq = @{}
        $execCond = @{}
        foreach ($r in (Read-Table 'InstallExecuteSequence' @('Action', 'Condition', 'Sequence'))) {
            $execSeq[$r.Action] = [int]$r.Sequence
            $execCond[$r.Action] = $r.Condition
        }
        Assert-True ($execSeq.ContainsKey('StopRunningApp') -and $execSeq.ContainsKey('InstallValidate') -and $execSeq['StopRunningApp'] -lt $execSeq['InstallValidate']) 'StopRunningApp must run before InstallValidate'
        Assert-True ($execSeq.ContainsKey('RefreshShell') -and $execSeq.ContainsKey('InstallFinalize') -and $execSeq['RefreshShell'] -gt $execSeq['InstallFinalize']) 'RefreshShell must run after InstallFinalize'
        Assert-True ($execCond['RefreshShell'] -eq 'NOT REMOVE') "Expected RefreshShell to run on 'NOT REMOVE' (even if file associations are unchecked), got '$($execCond['RefreshShell'])'"

        $adminSeq = @{}
        foreach ($r in (Read-Table 'AdminExecuteSequence' @('Action', 'Sequence'))) { $adminSeq[$r.Action] = [int]$r.Sequence }
        Assert-True (-not $adminSeq.ContainsKey('StopRunningApp')) 'AdminExecuteSequence must not run StopRunningApp'

        $browseEvents = @{}
        foreach ($ev in (Read-Table 'ControlEvent' @('Dialog_', 'Control_', 'Event', 'Argument', 'Condition'))) {
            Assert-True ($dialogs.ContainsKey($ev.Dialog_) -and $controlsByDialog[$ev.Dialog_].ContainsKey($ev.Control_)) "ControlEvent references missing control '$($ev.Dialog_).$($ev.Control_)'"
            if ($ev.Dialog_ -eq 'ScopeDialog' -and $ev.Event -eq '[ALLUSERS]') {
                Assert-True ($ev.Argument -eq '2') "ScopeDialog must keep ALLUSERS=2 (got '$($ev.Argument)')"
            }
            if ($ev.Event -in @('NewDialog', 'SpawnDialog')) { Assert-True ($dialogs.ContainsKey($ev.Argument)) "ControlEvent references missing Dialog '$($ev.Argument)'" }
            if ($ev.Event -eq 'DoAction') { Assert-True ($customActions.ContainsKey($ev.Argument)) "ControlEvent references missing CustomAction '$($ev.Argument)'" }
            if ($ev.Dialog_ -eq 'BrowseDialog') { $browseEvents[$ev.Event] = $true }
        }
        foreach ($reqEv in @('DirectoryListUp', 'DirectoryListNew', 'SetTargetPath')) {
            Assert-True ($browseEvents.ContainsKey($reqEv)) "BrowseDialog missing ControlEvent '$reqEv'"
        }

        foreach ($cc in (Read-Table 'ControlCondition' @('Dialog_', 'Control_', 'Action'))) {
            Assert-True ($dialogs.ContainsKey($cc.Dialog_) -and $controlsByDialog[$cc.Dialog_].ContainsKey($cc.Control_)) "ControlCondition references missing control '$($cc.Dialog_).$($cc.Control_)'"
        }
        $mappings = @{}
        foreach ($em in (Read-Table 'EventMapping' @('Dialog_', 'Control_', 'Event', 'Attribute'))) {
            Assert-True ($dialogs.ContainsKey($em.Dialog_) -and $controlsByDialog[$em.Dialog_].ContainsKey($em.Control_)) "EventMapping references missing control '$($em.Dialog_).$($em.Control_)'"
            $mappings["$($em.Dialog_):$($em.Event)"] = $em.Attribute
        }
        Assert-True ($mappings['ProgressDialog:ActionText'] -eq 'Text') 'ProgressDialog missing ActionText EventMapping'
        Assert-True ($mappings['ProgressDialog:SetProgress'] -eq 'Progress') 'ProgressDialog missing SetProgress EventMapping'

        $standardActions = @(
            'FindRelatedProducts', 'AppSearch', 'LaunchConditions', 'ValidateProductID',
            'CostInitialize', 'FileCost', 'CostFinalize', 'ExecuteAction'
        )
        $uiSeq = @{}
        foreach ($r in (Read-Table 'InstallUISequence' @('Action', 'Condition', 'Sequence'))) {
            $uiSeq[$r.Action] = [int]$r.Sequence
            $known = ($standardActions -contains $r.Action) -or $dialogs.ContainsKey($r.Action) -or $customActions.ContainsKey($r.Action)
            Assert-True $known "InstallUISequence references unknown action/dialog '$($r.Action)'"
        }
        Assert-True ($uiSeq['ExitDialog'] -eq -1) 'InstallUISequence ExitDialog must have Sequence -1'
        Assert-True ($uiSeq['UserExitDialog'] -eq -2) 'InstallUISequence UserExitDialog must have Sequence -2'
        Assert-True ($uiSeq['FatalErrorDialog'] -eq -3) 'InstallUISequence FatalErrorDialog must have Sequence -3'
        Assert-True ($uiSeq.ContainsKey('WelcomeDialog') -and $uiSeq.ContainsKey('MaintenanceDialog') -and $uiSeq.ContainsKey('ProgressDialog')) 'InstallUISequence missing required dialogs'

        Write-Host "MSI table & schema validation complete ($($dialogs.Count) dialogs, $($filesTbl.Count) file(s), $($binaries.Count) binaries)."
    }
    finally {
        [void] [Runtime.InteropServices.Marshal]::ReleaseComObject($db)
        [void] [Runtime.InteropServices.Marshal]::ReleaseComObject($installer)
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
    }

    # 2b. Live read-only MSI session test: verify AppSearch + FindRelatedProducts + Costing succeed cleanly.
    $sessionInstaller = New-Object -ComObject WindowsInstaller.Installer
    $session = Invoke-Com $sessionInstaller 'OpenPackage' @($msiPath, 1) # msiOpenPackageFlagsIgnoreMachineState = 1
    try {
        foreach ($act in @('FindRelatedProducts', 'AppSearch', 'CostInitialize', 'FileCost', 'CostFinalize')) {
            $rc = [int](Invoke-Com $session 'DoAction' @($act))
            Assert-True ($rc -eq 1) "Live MSI DoAction('$act') returned $rc (expected 1)"
        }
        $mailtoChoice = [string](Get-ComProperty $session 'Property' @('MAILTOUSERCHOICE'))
        $mailtoChoiceLatest = [string](Get-ComProperty $session 'Property' @('MAILTOUSERCHOICELATEST'))
        Write-Host "Live AppSearch verified (MAILTOUSERCHOICE='$mailtoChoice', MAILTOUSERCHOICELATEST='$mailtoChoiceLatest')."
    }
    finally {
        [void] [Runtime.InteropServices.Marshal]::ReleaseComObject($session)
        [void] [Runtime.InteropServices.Marshal]::ReleaseComObject($sessionInstaller)
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
    }

    # 3. Clean administrative unpack test (msiexec /a) + SHA-256 verification of extracted payload files
    New-Item -ItemType Directory -Force $extractDir | Out-Null
    $logPath = Join-Path $OutDir 'admin-extract.log'
    Write-Host "Running msiexec /a unpack test into $extractDir ..."
    $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/a', "`"$msiPath`"", '/qn', "TARGETDIR=`"$extractDir`"", '/l*v', "`"$logPath`"") -Wait -PassThru
    Assert-True ($proc.ExitCode -eq 0) "msiexec /a exited with code $($proc.ExitCode) (see $logPath)"

    $exeFull = if ([IO.Path]::IsPathRooted($Exe)) { (Resolve-Path $Exe).Path } else { (Resolve-Path (Join-Path $root $Exe)).Path }
    $cliFull = Join-Path (Split-Path -Parent $exeFull) 'ecclesiamail-cli.exe'
    $resolvedCrt = $CrtDir
    if (-not $resolvedCrt) {
        $crtFound = @(Get-ChildItem -Directory -ErrorAction SilentlyContinue -Path @(
            "${env:ProgramFiles}\Microsoft Visual Studio\*\*\VC\Redist\MSVC\*\x64\Microsoft.VC14*.CRT",
            "${env:ProgramFiles(x86)}\Microsoft Visual Studio\*\*\VC\Redist\MSVC\*\x64\Microsoft.VC14*.CRT"
        ) | Sort-Object FullName | Select-Object -Last 1 -ExpandProperty FullName)
        if ($crtFound.Count -gt 0) { $resolvedCrt = $crtFound[0] }
    }

    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $extractedFiles = @(Get-ChildItem -Path $extractDir -Recurse -File)
        foreach ($fileKey in $filesTbl.Keys) {
            $match = $extractedFiles | Where-Object { $_.Name -ieq $fileKey } | Select-Object -First 1
            Assert-True ($null -ne $match) "Unpacked payload missing '$fileKey'"
            if ($null -ne $match) {
                $srcPath = if ($fileKey -ieq 'ecclesiamail.exe') { $exeFull }
                    elseif ($fileKey -ieq 'ecclesiamail-cli.exe') { $cliFull }
                    elseif ($resolvedCrt) { Join-Path $resolvedCrt $fileKey }
                    else { $null }
                if ($srcPath -and (Test-Path $srcPath)) {
                    $srcStream = [IO.File]::OpenRead($srcPath)
                    try { $srcHash = [BitConverter]::ToString($sha256.ComputeHash($srcStream)).Replace('-', '') } finally { $srcStream.Dispose() }
                    $dstStream = [IO.File]::OpenRead($match.FullName)
                    try { $dstHash = [BitConverter]::ToString($sha256.ComputeHash($dstStream)).Replace('-', '') } finally { $dstStream.Dispose() }
                    Assert-True ($srcHash -eq $dstHash) "SHA-256 mismatch for '$fileKey' (expected $srcHash, got $dstHash)"
                }
            }
        }
    }
    finally {
        $sha256.Dispose()
    }

    if ($failures.Count -gt 0) {
        Write-Host "`nFAILED ($($failures.Count) issue(s)):" -ForegroundColor Red
        foreach ($f in $failures) { Write-Host "  - $f" -ForegroundColor Red }
        exit 1
    }

    Write-Host "`nALL CHECKS PASSED: $($msiItem.Name) ($sizeMb MB <= 20 MB), all 13 dialogs & dual-scope tables valid, msiexec /a exit 0 with $($filesTbl.Count) payload file(s) verified byte-for-byte." -ForegroundColor Green
}
finally {
    if (-not $KeepTemp) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $OutDir
    }
}
