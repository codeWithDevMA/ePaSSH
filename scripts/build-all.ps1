$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$env:GOCACHE = Join-Path $Root ".gocache"
$env:GOMODCACHE = Join-Path $Root ".gomodcache"
$env:GOPATH = Join-Path $Root ".gopath"
$env:GOTOOLCHAIN = "local"
$env:CGO_ENABLED = "0"

$ClientTargets = @(
    @{ OS = "windows"; Arch = "amd64"; Bin = "epassh.exe" },
    @{ OS = "windows"; Arch = "arm64"; Bin = "epassh.exe" },
    @{ OS = "linux";   Arch = "amd64"; Bin = "epassh" },
    @{ OS = "linux";   Arch = "arm64"; Bin = "epassh" },
    @{ OS = "darwin";  Arch = "amd64"; Bin = "epassh" },
    @{ OS = "darwin";  Arch = "arm64"; Bin = "epassh" }
)

foreach ($t in $ClientTargets) {
    $outDir = Join-Path $Root "dist\$($t.OS)-$($t.Arch)"
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $env:GOOS = $t.OS
    $env:GOARCH = $t.Arch
    Write-Host "Building $($t.OS)/$($t.Arch) client..."
    go build -trimpath -ldflags="-s -w" -o (Join-Path $outDir $t.Bin) ./cmd/epassh
    if ($LASTEXITCODE -ne 0) { throw "Failed building client for $($t.OS)/$($t.Arch)" }
}

$ServerTargets = @(
    @{ OS = "linux"; Arch = "amd64" },
    @{ OS = "linux"; Arch = "arm64" }
)

foreach ($t in $ServerTargets) {
    $outDir = Join-Path $Root "dist\$($t.OS)-$($t.Arch)"
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $env:GOOS = $t.OS
    $env:GOARCH = $t.Arch
    Write-Host "Building $($t.OS)/$($t.Arch) server binaries (epasshd, epassh-server)..."
    go build -trimpath -ldflags="-s -w" -o (Join-Path $outDir "epasshd") ./cmd/epasshd
    if ($LASTEXITCODE -ne 0) { throw "Failed building epasshd for $($t.OS)/$($t.Arch)" }
    go build -trimpath -ldflags="-s -w" -o (Join-Path $outDir "epassh-server") ./cmd/epassh-server
    if ($LASTEXITCODE -ne 0) { throw "Failed building epassh-server for $($t.OS)/$($t.Arch)" }
}

Remove-Item Env:GOOS -ErrorAction SilentlyContinue
Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
Write-Host "All multi-platform artifacts built in $Root\dist"
