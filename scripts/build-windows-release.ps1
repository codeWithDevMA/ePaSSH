<#
.SYNOPSIS
    Builds one explicit Windows architecture and compiles its Inno Setup installer.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\build-windows-release.ps1 `
        -Architecture amd64 `
        -Version 0.1.0 `
        -InnoSetupCompiler D:\InnoSetup\ISCC.exe
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('amd64', 'arm64')]
    [string]$Architecture,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')]
    [string]$Version,

    [Parameter(Mandatory = $true)]
    [string]$InnoSetupCompiler
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Restore-ProcessEnvironmentVariable {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [AllowNull()]
        [string]$Value
    )

    if ($null -eq $Value) {
        Remove-Item -LiteralPath "Env:$Name" -ErrorAction SilentlyContinue
    } else {
        Set-Item -LiteralPath "Env:$Name" -Value $Value
    }
}

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$issPath = Join-Path $root 'scripts\innosetup\epassh.iss'
$sourceBinary = Join-Path $root "dist\windows-$Architecture\epassh.exe"
$outputDir = Join-Path $root "dist\installer\$Architecture"

if (-not [IO.Path]::IsPathRooted($InnoSetupCompiler)) {
    throw "Inno Setup compiler path must be absolute. Supply -InnoSetupCompiler with the explicit path to ISCC.exe."
}

$compilerPath = (Resolve-Path -LiteralPath $InnoSetupCompiler -ErrorAction Stop).Path
if (-not (Test-Path -LiteralPath $compilerPath -PathType Leaf)) {
    throw "Inno Setup compiler was not found at: $compilerPath"
}
if (-not (Test-Path -LiteralPath $issPath -PathType Leaf)) {
    throw "Inno Setup script was not found at: $issPath"
}

$goCommand = Get-Command go.exe -CommandType Application -ErrorAction SilentlyContinue
if ($null -eq $goCommand) {
    throw 'Go compiler go.exe was not found on PATH.'
}

New-Item -ItemType Directory -Force -Path $outputDir | Out-Null

$oldGoos = [Environment]::GetEnvironmentVariable('GOOS', 'Process')
$oldGoarch = [Environment]::GetEnvironmentVariable('GOARCH', 'Process')
$oldCgoEnabled = [Environment]::GetEnvironmentVariable('CGO_ENABLED', 'Process')
$oldGoToolchain = [Environment]::GetEnvironmentVariable('GOTOOLCHAIN', 'Process')
$oldGoCache = [Environment]::GetEnvironmentVariable('GOCACHE', 'Process')
$oldGoModCache = [Environment]::GetEnvironmentVariable('GOMODCACHE', 'Process')
$oldGoPath = [Environment]::GetEnvironmentVariable('GOPATH', 'Process')

try {
    $env:GOOS = 'windows'
    $env:GOARCH = $Architecture
    $env:CGO_ENABLED = '0'
    $env:GOTOOLCHAIN = 'local'
    $env:GOCACHE = Join-Path $root '.gocache'
    $env:GOMODCACHE = Join-Path $root '.gomodcache'
    $env:GOPATH = Join-Path $root '.gopath'

    $ldflags = "-s -w -X main.version=$Version"
    Write-Host "Building ePassh Windows $Architecture binary..."
    & $goCommand.Path build -trimpath "-ldflags=$ldflags" -o $sourceBinary './cmd/epassh'
    if ($LASTEXITCODE -ne 0) {
        throw "Go build failed with exit code $LASTEXITCODE."
    }
    if (-not (Test-Path -LiteralPath $sourceBinary -PathType Leaf)) {
        throw "Go build completed without producing the required binary: $sourceBinary"
    }
    if ((Get-Item -LiteralPath $sourceBinary).Length -le 0) {
        throw "Go build produced an empty binary: $sourceBinary"
    }

    $allowedArchitectures = if ($Architecture -eq 'amd64') { 'x64compatible' } else { 'arm64' }
    $installerPath = Join-Path $outputDir "epassh-$Version-windows-$Architecture-setup.exe"
    $innoArguments = @(
        "/DAppVersion=$Version"
        "/DAppArchitecture=$Architecture"
        "/DAppArchitecturesAllowed=$allowedArchitectures"
        "/DAppArchitecturesInstallIn64BitMode=$allowedArchitectures"
        "/DAppSourceBinary=$sourceBinary"
        "/DAppOutputDir=$outputDir"
        $issPath
    )

    Write-Host "Compiling Inno Setup installer with $compilerPath..."
    & $compilerPath @innoArguments
    if ($LASTEXITCODE -ne 0) {
        throw "Inno Setup compilation failed with exit code $LASTEXITCODE."
    }
    if (-not (Test-Path -LiteralPath $installerPath -PathType Leaf)) {
        throw "Inno Setup completed without producing the expected installer: $installerPath"
    }
    if ((Get-Item -LiteralPath $installerPath).Length -le 0) {
        throw "Inno Setup produced an empty installer: $installerPath"
    }

    $hash = (Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash
    Write-Host "Windows installer created: $installerPath"
    Write-Host "SHA256: $hash"
} finally {
    Restore-ProcessEnvironmentVariable -Name 'GOOS' -Value $oldGoos
    Restore-ProcessEnvironmentVariable -Name 'GOARCH' -Value $oldGoarch
    Restore-ProcessEnvironmentVariable -Name 'CGO_ENABLED' -Value $oldCgoEnabled
    Restore-ProcessEnvironmentVariable -Name 'GOTOOLCHAIN' -Value $oldGoToolchain
    Restore-ProcessEnvironmentVariable -Name 'GOCACHE' -Value $oldGoCache
    Restore-ProcessEnvironmentVariable -Name 'GOMODCACHE' -Value $oldGoModCache
    Restore-ProcessEnvironmentVariable -Name 'GOPATH' -Value $oldGoPath
}
