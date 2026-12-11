param(
    [Parameter(Mandatory)]
    [string]$Directory,
    [Parameter(Mandatory)]
    [string]$Binary
)

$ErrorActionPreference = "Stop"
$binaryPath = (Resolve-Path -LiteralPath $Binary).Path
$packages = @(Get-ChildItem -LiteralPath $Directory -Filter 'netsentinel_*_x64.msi' -File)
if ($packages.Count -ne 1) { throw "Expected exactly one NetSentinel x64 MSI in $Directory." }
$package = $packages[0]
$expectedHash = (Get-Content -LiteralPath "$($package.FullName).sha256" -Raw).Trim().Split(' ')[0]
if ((Get-FileHash -LiteralPath $package.FullName -Algorithm SHA256).Hash -ne $expectedHash) {
    throw "MSI SHA-256 does not match the checksum file."
}

$installedBinary = Join-Path $env:LOCALAPPDATA 'NetSentinel/netsentinel.exe'
$shortcut = Join-Path ([Environment]::GetFolderPath('Programs')) 'NetSentinel.lnk'
$registration = 'HKCU:\Software\NetSentinel\Installer'
if ((Test-Path -LiteralPath $installedBinary) -or (Test-Path -LiteralPath $registration) -or (Test-Path -LiteralPath $shortcut)) {
    throw "Run the MSI check in a clean Windows user profile."
}

$logDirectory = Join-Path ([IO.Path]::GetTempPath()) ("netsentinel-msi-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $logDirectory | Out-Null
$msiexec = Join-Path $env:WINDIR 'System32/msiexec.exe'

function Invoke-Installer([string]$Operation, [string]$LogName) {
    $log = Join-Path $logDirectory $LogName
    $process = Start-Process -FilePath $msiexec -ArgumentList "$Operation `"$($package.FullName)`" /qn /norestart /l*v `"$log`"" -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        Get-Content -LiteralPath $log -Tail 50 -ErrorAction SilentlyContinue
        throw "MSI operation $Operation exited with code $($process.ExitCode). Full log: $log"
    }
}

Invoke-Installer '/i' 'install.log'
try {
    if ((Get-FileHash -LiteralPath $installedBinary -Algorithm SHA256).Hash -ne
        (Get-FileHash -LiteralPath $binaryPath -Algorithm SHA256).Hash) {
        throw "The installed executable differs from the build output."
    }
    if (-not (Test-Path -LiteralPath $shortcut -PathType Leaf)) {
        throw "The per-user Start menu shortcut is missing."
    }
} finally {
    Invoke-Installer '/x' 'uninstall.log'
}

if ((Test-Path -LiteralPath $installedBinary) -or (Test-Path -LiteralPath $shortcut)) {
    throw "The MSI left the installed executable or shortcut behind."
}
Remove-Item -LiteralPath $logDirectory -Recurse
