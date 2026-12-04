param(
    [switch] $TestOnly,
    [switch] $Run,
    [string] $ProxyOutputDirectory,
    [string] $OutputDirectory = 'C:\1\AWG-VLESS-Windows-x64'
)

$ErrorActionPreference = 'Stop'
if ($TestOnly -and $Run) { throw 'Use either -TestOnly or -Run.' }

$tools = Join-Path $PSScriptRoot 'tools'
$goExe = Join-Path $tools 'go\bin\go.exe'
$goZip = Join-Path $tools 'go1.27.3.windows-amd64.zip'
$goHash = 'f26081f438319757f8a1b46d7d0b2c5ec7583d4038e485e0aa725cfde7885fff'
$goReady = Join-Path $tools "go\.extracted-$goHash"
if (-not ((Test-Path -LiteralPath $goExe -PathType Leaf) -and (Test-Path -LiteralPath $goReady -PathType Leaf))) {
    if ((Get-FileHash -LiteralPath $goZip -Algorithm SHA256).Hash -ine $goHash) {
        throw 'The bundled Go archive failed its SHA-256 check.'
    }
    Write-Host 'Extracting portable Go 1.27.3...'
    & tar.exe -xf $goZip -C $tools
    if ($LASTEXITCODE -ne 0) { throw 'Could not extract the bundled Go archive.' }
    $null = New-Item -ItemType File -Path $goReady -Force
}

function Invoke-Go {
    & $goExe @args
    if ($LASTEXITCODE -ne 0) { throw "Go failed with exit code $LASTEXITCODE." }
}

function Install-WebViewSDK([string] $Destination) {
    $package = Join-Path $tools 'Microsoft.Web.WebView2.1.0.4370.26.nupkg'
    $hash = '1C0DACAC84B70109B3FD42F90C53A0BA942ABC3A87590D7A4E0CCD86E4A06CF4'
    if ((Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash -ine $hash) {
        throw 'The bundled WebView2 SDK failed its SHA-256 check.'
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $null = New-Item -ItemType Directory -Path $Destination -Force
    $archive = [IO.Compression.ZipFile]::OpenRead($package)
    try {
        foreach ($entryName in @('lib/net462/Microsoft.Web.WebView2.Core.dll', 'lib/net462/Microsoft.Web.WebView2.WinForms.dll', 'runtimes/win-x64/native/WebView2Loader.dll', 'LICENSE.txt')) {
            $entry = $archive.GetEntry($entryName)
            if ($null -eq $entry) { throw "WebView2 SDK entry is missing: $entryName" }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $Destination $entry.Name), $true)
        }
    } finally { $archive.Dispose() }
}

$environment = @{
    GOOS = 'windows'
    GOARCH = 'amd64'
    CGO_ENABLED = '0'
    GOTOOLCHAIN = 'local'
    GOPROXY = 'off'
    GOSUMDB = 'off'
    GOWORK = 'off'
    GOFLAGS = ''
}
$previous = @{}
Push-Location -LiteralPath $PSScriptRoot
try {
    foreach ($key in $environment.Keys) {
        $previous[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
        [Environment]::SetEnvironmentVariable($key, $environment[$key], 'Process')
    }
    Invoke-Go version

    $tokens = $null
    $syntaxErrors = $null
    $native = Join-Path $PSScriptRoot 'cmd\pilot\native.ps1'
    $null = [System.Management.Automation.Language.Parser]::ParseFile(
        $native, [ref] $tokens, [ref] $syntaxErrors
    )
    if ($syntaxErrors) {
        $syntaxErrors | Format-List | Out-Host
        throw 'PowerShell syntax check failed.'
    }
    Invoke-Go test -mod=vendor -count=1 ./cmd/pilot ./internal/wfp
    Invoke-Go vet -mod=vendor ./cmd/pilot ./internal/wfp
    if ($TestOnly) { return }

    $dist = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
    $exe = Join-Path $dist 'AWG-VLESS.exe'
    $null = New-Item -ItemType Directory -Path $dist -Force
    Install-WebViewSDK (Join-Path $dist 'webview2')
    Invoke-Go build -mod=vendor -trimpath '-ldflags=-H=windowsgui' -o $exe ./cmd/pilot
    foreach ($name in @('xray.exe', 'wintun.dll')) {
        Copy-Item -LiteralPath (Join-Path "$PSScriptRoot\release" $name) -Destination $dist -Force
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'release/Restore-Internet.cmd') -Destination $dist -Force
    if ($ProxyOutputDirectory) {
        $proxy = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ProxyOutputDirectory)
        $null = New-Item -ItemType Directory -Path $proxy -Force
        Invoke-Go test -mod=vendor -tags=xrayproxy -run '^TestProxyClient' -count=1 ./cmd/pilot
        Invoke-Go vet -mod=vendor -tags=xrayproxy ./cmd/pilot
        Invoke-Go build -mod=vendor -tags=xrayproxy -trimpath '-ldflags=-H=windowsgui' -o (Join-Path $proxy 'Xray-Proxy.exe') ./cmd/pilot
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'release/xray.exe') -Destination $proxy
        Copy-Item -LiteralPath (Join-Path $dist 'webview2') -Destination $proxy -Recurse
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'release/licenses/Xray.txt') -Destination $proxy
    }
    Write-Host "Built $exe"
    if ($Run) { Start-Process -FilePath $exe }
} finally {
    foreach ($key in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($key, $previous[$key], 'Process')
    }
    Pop-Location
}
