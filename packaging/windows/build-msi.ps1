param(
    [string]$Binary = "target/release/netsentinel.exe",
    [string]$OutputDirectory = "dist",
    [string]$Version
)

$ErrorActionPreference = "Stop"
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
$binaryPath = (Resolve-Path $Binary).Path
if (-not $Version) {
    $metadataJson = cargo metadata --no-deps --locked --format-version 1 --manifest-path (Join-Path $repoRoot "Cargo.toml")
    if ($LASTEXITCODE -ne 0) { throw "Could not read the Cargo package version." }
    $metadata = $metadataJson | ConvertFrom-Json
    $Version = ($metadata.packages | Where-Object { $_.name -eq "netsentinel" }).version
}
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Expected a three-part MSI package version." }

$outputPath = (New-Item -Path $OutputDirectory -ItemType Directory -Force).FullName
$artifact = Join-Path $outputPath "netsentinel_${Version}_x64.msi"
$tools = Join-Path $repoRoot "target/packaging-tools"
$wix = Join-Path $tools "wix.exe"
if (-not (Test-Path $wix)) {
    dotnet tool install wix --tool-path $tools --version 6.0.2
    if ($LASTEXITCODE -ne 0) { throw "Could not install the pinned WiX toolset." }
}

$buildArguments = @(
    'build', '-arch', 'x64', '-pdbtype', 'none', '-o', $artifact,
    '-d', "ProductVersion=$Version",
    '-d', "AppBinary=$binaryPath",
    '-d', "LicenseFile=$(Join-Path $repoRoot 'LICENSE')",
    (Join-Path $PSScriptRoot "NetSentinel.wxs")
)
& $wix @buildArguments
if ($LASTEXITCODE -ne 0) { throw "WiX build failed." }

$hash = (Get-FileHash -Algorithm SHA256 -Path $artifact).Hash.ToLowerInvariant()
Set-Content -Encoding ascii -Path "$artifact.sha256" -Value "$hash  $(Split-Path -Leaf $artifact)"
