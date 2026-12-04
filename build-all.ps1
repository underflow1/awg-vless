param(
    [string] $OutputDirectory = (Join-Path $PSScriptRoot 'dist/dual')
)

$ErrorActionPreference = 'Stop'
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$null = New-Item -ItemType Directory -Path $output -Force
$stage = Join-Path $output ('.stage-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $stage
$win = Join-Path $stage 'Windows'
$mac = Join-Path $stage 'AWG-VLESS'
$proxy = Join-Path $stage 'Xray-Proxy'
$go = Join-Path $PSScriptRoot 'tools/go/bin/go.exe'
$envOverrides = @{
    GOOS = 'darwin'
    GOARCH = 'arm64'
    CGO_ENABLED = '0'
    GOTOOLCHAIN = 'local'
    GOPROXY = 'off'
    GOSUMDB = 'off'
    GOWORK = 'off'
    GOFLAGS = ''
}
$previous = @{}
$previousCache = $env:GOCACHE

Push-Location -LiteralPath $PSScriptRoot
try {
    if (-not $env:GOCACHE) { $env:GOCACHE = Join-Path $PSScriptRoot 'dist/go-cache' }
    & (Join-Path $PSScriptRoot 'build.ps1') -OutputDirectory $win -ProxyOutputDirectory $proxy
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'release/licenses') -Destination $win -Recurse
    foreach ($key in $envOverrides.Keys) {
        $previous[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
        [Environment]::SetEnvironmentVariable($key, $envOverrides[$key], 'Process')
    }
    & $go vet -mod=vendor ./cmd/pilot
    if ($LASTEXITCODE -ne 0) { throw 'macOS go vet failed.' }
    & $go build -mod=vendor -trimpath '-ldflags=-linkmode=internal' -o $mac ./cmd/pilot
    if ($LASTEXITCODE -ne 0) { throw 'macOS arm64 build failed.' }
    & python (Join-Path $PSScriptRoot 'scripts/package-builds.py') $stage $mac (Join-Path $PSScriptRoot 'tools/Xray-macos-arm64-v8a.zip') $win $proxy (Join-Path $PSScriptRoot 'release/licenses')
    if ($LASTEXITCODE -ne 0) { throw 'Packaging failed.' }
    foreach ($name in @('AWG-VLESS-Windows-x64.zip', 'AWG-VLESS-macOS-arm64.zip', 'Xray-Proxy-Windows-x64.zip')) {
        $archive = Join-Path $output $name
        Move-Item -LiteralPath (Join-Path $stage $name) -Destination $archive -Force
        Get-FileHash -LiteralPath $archive -Algorithm SHA256
    }
} finally {
    $env:GOCACHE = $previousCache
    foreach ($key in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($key, $previous[$key], 'Process')
    }
    Pop-Location
    $resolvedStage = (Resolve-Path -LiteralPath $stage).Path
    if ([IO.Path]::GetDirectoryName($resolvedStage) -eq (Resolve-Path -LiteralPath $output).Path -and [IO.Path]::GetFileName($resolvedStage) -like '.stage-*') {
        Remove-Item -LiteralPath $resolvedStage -Recurse -Force
    }
}
