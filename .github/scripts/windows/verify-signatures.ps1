param(
    [Parameter(Mandatory=$true)]
    [string[]]$FilePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($env:WINDOWS_PUBLISHER_NAME)) {
    throw 'WINDOWS_PUBLISHER_NAME is required'
}
if ([string]::IsNullOrWhiteSpace($env:AZURE_SIGNING_PROFILE_EKU)) {
    throw 'AZURE_SIGNING_PROFILE_EKU is required'
}

foreach ($file in $FilePath) {
    $resolved = (Resolve-Path -LiteralPath $file).Path
    $signature = Get-AuthenticodeSignature -LiteralPath $resolved
    if ($signature.Status -ne 'Valid') {
        throw "$resolved has an invalid Authenticode signature: $($signature.Status)"
    }

    $certificate = $signature.SignerCertificate
    $publisher = $certificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ($publisher -cne $env:WINDOWS_PUBLISHER_NAME) {
        throw "$resolved has an unexpected publisher: $publisher"
    }

    $usages = @($certificate.Extensions |
        Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } |
        ForEach-Object { $_.EnhancedKeyUsages } |
        ForEach-Object { $_.Value })
    if ($env:AZURE_SIGNING_PROFILE_EKU -notin $usages) {
        throw "$resolved was not signed by the expected certificate profile"
    }

    if ($null -eq $signature.TimeStamperCertificate) {
        throw "$resolved has no Authenticode timestamp"
    }

    Write-Host "Verified $resolved signed by $publisher"
}
