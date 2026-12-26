# scripts/test-codesign-rules.ps1
#
# Vérifie, SANS appliquer aucune politique, qu'une règle d'éditeur AppLocker
# créée sur une version signée de rempart.exe autorise la suivante, et montre la
# règle WDAC FilePublisher générée. Importe l'AC et le certificat de signature
# dans les magasins de la machine le temps de l'essai, puis les retire (sauf
# -KeepCertificates ou s'ils y étaient déjà). PowerShell administrateur.
#
#   .\test-codesign-rules.ps1 -Current .\a\rempart.exe -Next .\b\rempart.exe `
#       -Unsigned .\temoin\rempart.exe -CaCert .\ac.cer -SigningCert .\signature.cer
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string]$Current,
    [Parameter(Mandatory)][string]$Next,
    [Parameter(Mandatory)][string]$Unsigned,
    [Parameter(Mandatory)][string]$CaCert,
    [Parameter(Mandatory)][string]$SigningCert,
    [switch]$KeepCertificates
)
$ErrorActionPreference = 'Stop'
$Current, $Next, $Unsigned, $CaCert, $SigningCert = $Current, $Next, $Unsigned, $CaCert, $SigningCert |
    ForEach-Object { (Resolve-Path -LiteralPath $_).Path }

$added = @()
foreach ($item in @(@{ File = $CaCert; Store = 'Root' }, @{ File = $SigningCert; Store = 'TrustedPublisher' })) {
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $item.File
    $path = "Cert:\LocalMachine\$($item.Store)\$($cert.Thumbprint)"
    Write-Host "$($item.Store) : $($cert.Subject), empreinte $($cert.Thumbprint)"
    if (-not (Test-Path $path)) {
        Import-Certificate -FilePath $item.File -CertStoreLocation "Cert:\LocalMachine\$($item.Store)" | Out-Null
        $added += $path
    }
}

$work = Join-Path $env:TEMP ('rempart-regles-' + [guid]::NewGuid())
try {
    New-Item -ItemType Directory -Path $work, "$work\scan" | Out-Null

    Write-Host "`n== Signatures ==" -ForegroundColor Cyan
    foreach ($f in $Current, $Next, $Unsigned) {
        $s = Get-AuthenticodeSignature -LiteralPath $f
        $v = (Get-Item -LiteralPath $f).VersionInfo
        '{0,-12} {1} {2}  {3}' -f $s.Status, $v.ProductName, $v.FileVersion, $f
    }

    Write-Host "`n== AppLocker : règle créée sur la version actuelle ==" -ForegroundColor Cyan
    $xml = Get-AppLockerFileInformation -Path $Current |
        New-AppLockerPolicy -RuleType Publisher -User ((New-Object System.Security.Principal.SecurityIdentifier "S-1-1-0").Translate([System.Security.Principal.NTAccount]).Value) -Xml
    $xml = $xml -replace 'HighSection="[^"]*"', 'HighSection="*"'
    Set-Content -LiteralPath "$work\applocker.xml" -Value $xml -Encoding UTF8
    $rule = ([xml]$xml).AppLockerPolicy.RuleCollection.FilePublisherRule
    $c = $rule.Conditions.FilePublisherCondition
    "éditeur  : $($c.PublisherName)"
    "produit  : $($c.ProductName)   fichier : $($c.BinaryName)"
    "versions : $($c.BinaryVersionRange.LowSection) à $($c.BinaryVersionRange.HighSection)"
    Test-AppLockerPolicy -XmlPolicy "$work\applocker.xml" -Path $Current, $Next, $Unsigned -User ((New-Object System.Security.Principal.SecurityIdentifier "S-1-1-0").Translate([System.Security.Principal.NTAccount]).Value) |
        ForEach-Object { '{0,-16} {1}' -f $_.PolicyDecision, $_.FilePath }

    Write-Host "`n== WDAC : règle FilePublisher (générée, non déployée) ==" -ForegroundColor Cyan
    try {
        Copy-Item -LiteralPath $Current -Destination "$work\scan\rempart.exe"
        New-CIPolicy -FilePath "$work\wdac.xml" -ScanPath "$work\scan" -UserPEs -Level FilePublisher `
            -MultiplePolicyFormat 3> $null | Out-Null
        $ci = [xml](Get-Content -LiteralPath "$work\wdac.xml" -Raw)
        $ci.SiPolicy.FileRules.ChildNodes | ForEach-Object {
            "$($_.LocalName) : FileName=$($_.FileName) MinimumFileVersion=$($_.MinimumFileVersion) Hash=$([bool]$_.Hash)"
        }
        $ci.SiPolicy.Signers.Signer | ForEach-Object {
            "Signer : $($_.Name) ; CertPublisher=$($_.CertPublisher.Value)"
        }
    } catch {
        Write-Warning "WDAC : $($_.Exception.Message)"
    }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    if (-not $KeepCertificates) {
        foreach ($p in $added) { Remove-Item -Path $p -Force; Write-Host "certificat retiré : $p" }
    }
}

