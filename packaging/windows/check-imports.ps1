param(
    [Parameter(Mandatory)]
    [string]$Binary
)

$ErrorActionPreference = "Stop"
$binaryPath = (Resolve-Path -LiteralPath $Binary).Path
$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio/Installer/vswhere.exe"
if (-not (Test-Path -LiteralPath $vswhere)) {
    throw "Visual Studio Installer is missing. Install the Visual Studio x64 build tools."
}
$dumpbin = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe' | Select-Object -First 1
if ($LASTEXITCODE -ne 0 -or -not $dumpbin) { throw "Could not find x64 dumpbin in the Visual Studio build tools." }

$headers = & $dumpbin /HEADERS $binaryPath
if ($LASTEXITCODE -ne 0 -or -not ($headers -match '8664 machine \(x64\)')) {
    throw "Expected a Windows x64 executable at $binaryPath."
}

$importTable = & $dumpbin /IMPORTS $binaryPath
if ($LASTEXITCODE -ne 0) { throw "Could not read the import table for $binaryPath." }
$importedDlls = foreach ($line in $importTable) {
    if ($line -match '^\s+([\w.-]+\.dll)\s*$') { $Matches[1] }
}
if (-not $importedDlls) { throw "No DLL imports detected in $binaryPath." }

$forbidden = $importedDlls | Where-Object {
    $_ -match '^(packet|wpcap|npcap)\.dll$|^(vcruntime|msvcp|msvcr[0-9]|concrt|vcomp|mfc[0-9]|atl[0-9]).*\.dll$'
}
if ($forbidden) { throw "Unexpected capture or Visual C++ runtime DLL import: $($forbidden -join ', ')." }
$importedDlls | Sort-Object -Unique
