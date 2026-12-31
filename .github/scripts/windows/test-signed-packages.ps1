param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('amd64', 'arm64')]
    [string]$Arch,

    [Parameter(Mandatory=$true)]
    [string]$Version
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if (-not $IsWindows -or $env:GITHUB_ACTIONS -ne 'true') {
    throw 'The signed packages test requires an isolated GitHub Actions Windows runner'
}

$temporaryPath = Join-Path $env:RUNNER_TEMP 'octelium-signed-packages'
New-Item -ItemType Directory -Force -Path $temporaryPath | Out-Null

function Invoke-Msiexec {
    param(
        [string]$Action,
        [string]$Package
    )

    $logPath = Join-Path $temporaryPath "$([System.IO.Path]::GetFileName($Package))$($Action.Replace('/', '.')).log"
    $process = Start-Process msiexec.exe -ArgumentList @($Action, "`"$Package`"", '/qn', '/norestart', '/L*v', "`"$logPath`"") -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        Get-Content -LiteralPath $logPath -Tail 100 | Write-Host
        throw "msiexec $Action failed for ${Package}: $($process.ExitCode)"
    }
}

function Assert-SignatureRejected {
    param(
        [string]$Path,
        [string]$Pattern
    )

    $message = $null
    try {
        & "$PSScriptRoot/verify-signatures.ps1" -FilePath $Path
    } catch {
        $message = $_.Exception.Message
    }
    if ($null -eq $message -or $message -notmatch $Pattern) {
        throw "Expected $Path to be rejected with '$Pattern', got '$message'"
    }
}

foreach ($name in @('octelium', 'octeliumctl', 'octops')) {
    $extractedPath = Join-Path $temporaryPath $name
    Expand-Archive -LiteralPath "archives/$name-windows-$Arch.zip" -DestinationPath $extractedPath
    $extractedExecutable = Join-Path $extractedPath "$name.exe"
    & "$PSScriptRoot/verify-signatures.ps1" -FilePath $extractedExecutable
    & $extractedExecutable version
    if ($LASTEXITCODE -ne 0) {
        throw "The signed $name failed to run: $LASTEXITCODE"
    }

    $package = (Resolve-Path "packages/$name-$Version-$Arch.msi").Path
    & "$PSScriptRoot/verify-signatures.ps1" -FilePath $package
    $installPath = Join-Path $env:ProgramFiles "Octelium/$name"
    Invoke-Msiexec -Action '/i' -Package $package
    try {
        $installedExecutable = Join-Path $installPath "$name.exe"
        & "$PSScriptRoot/verify-signatures.ps1" -FilePath $installedExecutable
        if ((Get-FileHash -Algorithm SHA256 $installedExecutable).Hash -ne (Get-FileHash -Algorithm SHA256 $extractedExecutable).Hash) {
            throw "The installed $name does not match the archived executable"
        }
        if ($name -eq 'octelium') {
            & "$PSScriptRoot/prepare-drivers.ps1" -Arch $Arch -Destination $installPath -VerifyOnly
            & "$PSScriptRoot/prepare-drivers.ps1" -Arch $Arch -Destination $extractedPath -VerifyOnly
        }
    } finally {
        Invoke-Msiexec -Action '/x' -Package $package
    }
}

Assert-SignatureRejected -Path 'unsigned/octelium.exe' -Pattern 'NotSigned'

$tamperedPath = Join-Path $temporaryPath 'tampered.exe'
$bytes = [System.IO.File]::ReadAllBytes((Join-Path $temporaryPath 'octops/octops.exe'))
$offset = [int]($bytes.Length / 2)
$bytes[$offset] = $bytes[$offset] -bxor 0xFF
[System.IO.File]::WriteAllBytes($tamperedPath, $bytes)
Assert-SignatureRejected -Path $tamperedPath -Pattern 'HashMismatch'

$vendorPath = Join-Path $temporaryPath 'octelium/wintun.dll'
Assert-SignatureRejected -Path $vendorPath -Pattern 'unexpected publisher'
