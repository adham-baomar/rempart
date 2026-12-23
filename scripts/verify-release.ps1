# scripts/verify-release.ps1
#
# Vérifie la signature de SHA256SUMS, puis l'empreinte des fichiers présents.
# Le fichier des signataires (docs/release-signers) doit venir d'une source sûre,
# pas de l'archive que l'on vérifie. Client OpenSSH de Windows, aucun accès réseau.
#
#   .\verify-release.ps1 -Directory .\telechargements -Signers .\release-signers
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Directory,
    [Parameter(Mandatory = $true)] [string] $Signers
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$dir = (Resolve-Path -LiteralPath $Directory).Path
$signersPath = (Resolve-Path -LiteralPath $Signers).Path
$sums = Join-Path $dir 'SHA256SUMS'
$signature = Join-Path $dir 'SHA256SUMS.sig'
foreach ($f in $sums, $signature) {
    if (-not (Test-Path -LiteralPath $f)) { Write-Host "ÉCHEC : fichier absent : $f"; exit 1 }
}

# Les octets de SHA256SUMS doivent arriver tels quels à ssh-keygen. Sous Windows,
# cmd redirige le fichier : un « | » PowerShell le réencode, et l'entrée standard
# de .NET Framework peut le faire précéder d'une marque UTF-8 (page de codes 65001).
$arguments = "-Y verify -f `"$signersPath`" -I rempart-release -n rempart-release -s `"$signature`""
$start = New-Object System.Diagnostics.ProcessStartInfo
$start.UseShellExecute = $false
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
$onWindows = [Environment]::OSVersion.Platform -eq 'Win32NT'
if ($onWindows) {
    $start.FileName = $env:ComSpec
    $start.Arguments = "/d /s /c `"ssh-keygen $arguments < `"$sums`"`""
} else {
    $start.FileName = 'ssh-keygen'
    $start.Arguments = $arguments
    $start.RedirectStandardInput = $true
}
$process = [System.Diagnostics.Process]::Start($start)
if (-not $onWindows) {
    $bytes = [IO.File]::ReadAllBytes($sums)
    $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $process.StandardInput.Close()
}
$null = $process.StandardOutput.ReadToEnd()
$detail = $process.StandardError.ReadToEnd()
$process.WaitForExit()
if ($process.ExitCode -ne 0) { Write-Host "ÉCHEC : la signature de SHA256SUMS n'est pas valide`n$detail"; exit 1 }
Write-Host 'Signature de SHA256SUMS : valide'

$checked = 0
foreach ($line in Get-Content -LiteralPath $sums) {
    if ($line -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') { continue }
    $expected, $name = $Matches[1], $Matches[2]
    $file = Join-Path $dir $name
    if (-not (Test-Path -LiteralPath $file)) { Write-Host "absent, non vérifié : $name"; continue }
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $expected) {
        Write-Host "ÉCHEC : empreinte différente : $name"; exit 1
    }
    Write-Host "conforme : $name"
    $checked++
}
if ($checked -eq 0) { Write-Host "ÉCHEC : aucun fichier de SHA256SUMS n'est présent"; exit 1 }
exit 0
