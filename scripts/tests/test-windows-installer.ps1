<#
.SYNOPSIS
    Installs and uninstalls one explicit ePassh installer in a controlled test directory.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\tests\test-windows-installer.ps1 `
        -InstallerPath .\dist\installer\amd64\epassh-0.1.0-windows-amd64-setup.exe `
        -InstallDirectory .\dist\installer-test\amd64
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallerPath,

    [Parameter(Mandatory = $true)]
    [string]$InstallDirectory,

    [Parameter(Mandatory = $false)]
    [string]$LogPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$transcriptStarted = $false
if (-not [string]::IsNullOrWhiteSpace($LogPath)) {
    if (-not [IO.Path]::IsPathRooted($LogPath)) {
        throw 'LogPath must be absolute when supplied.'
    }
    Start-Transcript -LiteralPath $LogPath -Force | Out-Null
    $transcriptStarted = $true
}

trap {
    Write-Error ($_ | Out-String)
    if ($transcriptStarted) {
        Stop-Transcript | Out-Null
        $transcriptStarted = $false
    }
    break
}

function Get-MachinePathSnapshot {
    $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $environmentKey = $baseKey.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment')
        if ($null -eq $environmentKey) {
            throw 'The machine environment registry key could not be opened.'
        }
        try {
            $valueNames = $environmentKey.GetValueNames()
            $present = $valueNames -contains 'Path'
            $value = if ($present) {
                [string]$environmentKey.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            } else {
                $null
            }
            [PSCustomObject]@{
                Present = $present
                Value = $value
            }
        } finally {
            $environmentKey.Dispose()
        }
    } finally {
        $baseKey.Dispose()
    }
}

function Normalize-PathToken {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)

    $normalized = $Value.Trim()
    if ($normalized.Length -ge 2 -and $normalized.StartsWith('"') -and $normalized.EndsWith('"')) {
        $normalized = $normalized.Substring(1, $normalized.Length - 2).Trim()
    }
    $normalized = $normalized.Replace('/', '\')
    while ($normalized.Length -gt 3 -and $normalized.EndsWith('\')) {
        $normalized = $normalized.Substring(0, $normalized.Length - 1)
    }
    return $normalized
}

function Get-ExactPathTokenCount {
    param(
        [AllowEmptyString()][string]$PathValue,
        [Parameter(Mandatory = $true)][string]$Target
    )

    if ($null -eq $PathValue) {
        return 0
    }
    $targetNormalized = Normalize-PathToken -Value $Target
    $count = 0
    foreach ($entry in $PathValue.Split(';')) {
        if ([string]::Equals((Normalize-PathToken -Value $entry), $targetNormalized, [StringComparison]::OrdinalIgnoreCase)) {
            $count++
        }
    }
    return $count
}

function Invoke-InstallerProcess {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )

    $process = Start-Process -FilePath $FilePath -ArgumentList $Arguments -Wait -PassThru -WindowStyle Hidden
    if ($process.ExitCode -ne 0) {
        throw "Installer process failed with exit code $($process.ExitCode): $FilePath"
    }
}

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$resolvedInstaller = (Resolve-Path -LiteralPath $InstallerPath -ErrorAction Stop).Path
$resolvedInstallDirectory = [IO.Path]::GetFullPath($InstallDirectory)
$testRoot = [IO.Path]::GetFullPath((Join-Path $root 'dist\installer-test'))

if (-not (Test-Path -LiteralPath $resolvedInstaller -PathType Leaf)) {
    throw "Installer was not found at: $resolvedInstaller"
}
if (-not [IO.Path]::IsPathRooted($resolvedInstallDirectory)) {
    throw 'InstallDirectory must resolve to an absolute path.'
}
if (-not $resolvedInstallDirectory.StartsWith($testRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw "InstallDirectory must be below the controlled test root: $testRoot"
}
if (Test-Path -LiteralPath $resolvedInstallDirectory) {
    $existingChildren = @(Get-ChildItem -LiteralPath $resolvedInstallDirectory -Force)
    if ($existingChildren.Count -ne 0) {
        throw "InstallDirectory is not empty; refusing to remove or overwrite existing files: $resolvedInstallDirectory"
    }
} else {
    New-Item -ItemType Directory -Force -Path $resolvedInstallDirectory | Out-Null
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'The installer integration test must run from an elevated PowerShell session because it changes the machine PATH.'
}

$before = Get-MachinePathSnapshot
$targetPath = Normalize-PathToken -Value $resolvedInstallDirectory
if ((Get-ExactPathTokenCount -PathValue $before.Value -Target $targetPath) -ne 0) {
    throw "The controlled test directory is already present in the machine PATH: $targetPath"
}

$uninstallerPath = Join-Path $resolvedInstallDirectory 'unins000.exe'
$installerArguments = @(
    '/VERYSILENT'
    '/SUPPRESSMSGBOXES'
    '/NORESTART'
    '/SP-'
    ('/DIR="' + $resolvedInstallDirectory + '"')
)

try {
    Write-Host 'Installing the explicit ePassh test package...'
    Invoke-InstallerProcess -FilePath $resolvedInstaller -Arguments $installerArguments

    if (-not (Test-Path -LiteralPath (Join-Path $resolvedInstallDirectory 'epassh.exe') -PathType Leaf)) {
        throw 'Installer did not deploy epassh.exe to the controlled directory.'
    }
    if (-not (Test-Path -LiteralPath $uninstallerPath -PathType Leaf)) {
        throw 'Installer did not deploy its uninstaller to the controlled directory.'
    }

    $afterInstall = Get-MachinePathSnapshot
    if (-not $afterInstall.Present) {
        throw 'Installer did not create the machine PATH registry value.'
    }
    $installCount = Get-ExactPathTokenCount -PathValue $afterInstall.Value -Target $targetPath
    if ($installCount -ne 1) {
        throw "Installer added the controlled directory to PATH $installCount times; expected exactly once."
    }

    Write-Host 'Uninstalling the explicit ePassh test package...'
    Invoke-InstallerProcess -FilePath $uninstallerPath -Arguments @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')

    $afterUninstall = Get-MachinePathSnapshot
    if ($afterUninstall.Present -ne $before.Present) {
        throw 'Uninstaller changed whether the machine PATH registry value exists.'
    }
    if ($afterUninstall.Value -ne $before.Value) {
        throw 'Uninstaller did not restore the machine PATH value exactly.'
    }
    if (Test-Path -LiteralPath $resolvedInstallDirectory) {
        $remainingChildren = @(Get-ChildItem -LiteralPath $resolvedInstallDirectory -Force)
        if ($remainingChildren.Count -ne 0) {
            throw "Uninstaller left files in the controlled installation directory: $resolvedInstallDirectory"
        }
        Write-Host 'Uninstaller left only an empty installation directory; all installed files and PATH state were removed.'
    }

    Write-Host 'Windows installer PATH add/remove integration test passed.'
} finally {
    if (Test-Path -LiteralPath $uninstallerPath -PathType Leaf) {
        try {
            Invoke-InstallerProcess -FilePath $uninstallerPath -Arguments @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')
        } catch {
            Write-Error "Cleanup uninstall failed; inspect the controlled test directory before retrying: $resolvedInstallDirectory"
        }
    }
    if ($transcriptStarted) {
        Stop-Transcript | Out-Null
        $transcriptStarted = $false
    }
}
