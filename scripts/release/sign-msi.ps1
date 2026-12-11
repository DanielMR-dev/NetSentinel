param(
    [Parameter(Mandatory)][string]$Binary,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$CertificateThumbprint,
    [Parameter(Mandatory)][string]$TimestampUrl,
    [string]$SignTool = 'signtool.exe'
)

$ErrorActionPreference = 'Stop'
if (([uri]$TimestampUrl).Scheme -notin @('https', 'http')) {
    throw 'Use an RFC 3161 timestamp service URL.'
}

function Sign-ReleaseFile([string]$Path) {
    & $SignTool sign /sha1 $CertificateThumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $Path
    if ($LASTEXITCODE -ne 0) { throw "Could not sign $Path." }
    & $SignTool verify /pa /tw /v $Path
    if ($LASTEXITCODE -ne 0) { throw "Could not verify the timestamped signature for $Path." }
}

$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$output = (New-Item -ItemType Directory -Path $OutputDirectory -Force).FullName
$stage = (New-Item -ItemType Directory -Path (Join-Path $output ".signing-$([guid]::NewGuid())")).FullName
try {
    $signedBinary = Join-Path $stage 'netsentinel.exe'
    Copy-Item -LiteralPath $Binary -Destination $signedBinary
    Sign-ReleaseFile $signedBinary
    & (Join-Path $repo 'packaging/windows/build-msi.ps1') -Binary $signedBinary -OutputDirectory $stage

    $installer = Get-ChildItem -LiteralPath $stage -Filter '*.msi' -File
    if (@($installer).Count -ne 1) { throw 'Expected exactly one staged MSI.' }
    Sign-ReleaseFile $installer.FullName
    $hash = (Get-FileHash -LiteralPath $installer.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $checksum = "$($installer.FullName).sha256"
    Set-Content -LiteralPath $checksum -Encoding ascii -Value "$hash  $($installer.Name)"

    if ((Test-Path (Join-Path $output $installer.Name)) -or
        (Test-Path (Join-Path $output "$($installer.Name).sha256"))) {
        throw 'Use a fresh output directory to keep the reviewed installer immutable.'
    }
    Move-Item -LiteralPath $installer.FullName, $checksum -Destination $output
} finally {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
