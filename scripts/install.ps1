# LIMES deterministic Windows installer (PowerShell, fail-closed SHA-256 verification).
# Installs `limes.exe` into %USERPROFILE%\.limes\bin and `limes_cabi.dll` into %USERPROFILE%\.limes\lib.
#
# Usage:
#   irm https://raw.githubusercontent.com/LManuXx/Limes/main/scripts/install.ps1 | iex
#   .\scripts\install.ps1 -Version v0.2.0
#   .\scripts\install.ps1 -LocalDir .\target\release -Prefix C:\tmp\limes-test
#   .\scripts\install.ps1 -DryRun

[CmdletBinding()]
param(
    [string]$Version = $(if ($env:LIMES_VERSION) { $env:LIMES_VERSION } else { "latest" }),
    [string]$Repo = $(if ($env:LIMES_REPO) { $env:LIMES_REPO } else { "LManuXx/Limes" }),
    [string]$Prefix = $(if ($env:LIMES_HOME) { $env:LIMES_HOME } else { Join-Path $HOME ".limes" }),
    [string]$LocalDir = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Get-WindowsTarget {
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    switch ($arch) {
        "x64"   { return "x86_64-pc-windows-msvc" }
        "arm64" { return "aarch64-pc-windows-msvc" }
        default { throw "limes install: unsupported Windows architecture '$arch'" }
    }
}

function Assert-Sha256Match {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string]$ExpectedHex
    )
    $actual = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $expected = $ExpectedHex.Trim().ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "limes install: SHA-256 mismatch! expected=$expected actual=$actual"
    }
}

$BinDir = Join-Path $Prefix "bin"
$LibDir = Join-Path $Prefix "lib"

if ($LocalDir -ne "") {
    $localBin = Join-Path $LocalDir "limes.exe"
    if (-not (Test-Path $localBin -PathType Leaf)) {
        throw "limes install: '$localBin' not found"
    }
    if ($DryRun) {
        Write-Host "dry-run: would install '$localBin' -> '$BinDir\limes.exe'"
        exit 0
    }
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    New-Item -ItemType Directory -Force -Path $LibDir | Out-Null
    Copy-Item -Path $localBin -Destination (Join-Path $BinDir "limes.exe") -Force
    $localDll = Join-Path $LocalDir "limes_cabi.dll"
    if (Test-Path $localDll -PathType Leaf) {
        Copy-Item -Path $localDll -Destination (Join-Path $LibDir "limes_cabi.dll") -Force
    }
    Write-Host "Installed LIMES from '$LocalDir' into '$Prefix'"
    & (Join-Path $BinDir "limes.exe") --version
    exit 0
}

$Target = Get-WindowsTarget

if ($DryRun) {
    Write-Host "dry-run: repo=$Repo version=$Version target=$Target prefix=$Prefix"
    exit 0
}

if ($Version -eq "latest") {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "limes-installer" }
    if (-not $release.tag_name) {
        throw "limes install: failed to resolve latest release tag from GitHub (pass -Version v0.2.0)"
    }
    $Version = [string]$release.tag_name
}

$Archive = "limes-$Version-$Target.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("limes-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $archivePath = Join-Path $TmpDir $Archive
    $sumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "Downloading $Archive ($Version)..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $archivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $sumsPath -UseBasicParsing

    $expectedSha = $null
    foreach ($line in (Get-Content -Path $sumsPath)) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $Archive) {
                $expectedSha = $Matches[1]
                break
            }
        }
    }
    if (-not $expectedSha) {
        throw "limes install: checksum entry for '$Archive' missing in SHA256SUMS.txt"
    }

    Assert-Sha256Match -FilePath $archivePath -ExpectedHex $expectedSha
    Write-Host "SHA-256 verified ($expectedSha)"

    $extractDir = Join-Path $TmpDir "extract"
    Expand-Archive -Path $archivePath -DestinationPath $extractDir -Force

    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    New-Item -ItemType Directory -Force -Path $LibDir | Out-Null

    $extractedExe = Join-Path $extractDir "limes.exe"
    if (-not (Test-Path $extractedExe -PathType Leaf)) {
        throw "limes install: archive did not contain limes.exe"
    }
    Copy-Item -Path $extractedExe -Destination (Join-Path $BinDir "limes.exe") -Force

    $extractedDll = Join-Path $extractDir "limes_cabi.dll"
    if (Test-Path $extractedDll -PathType Leaf) {
        Copy-Item -Path $extractedDll -Destination (Join-Path $LibDir "limes_cabi.dll") -Force
    }

    & (Join-Path $BinDir "limes.exe") --version

    Write-Host ""
    Write-Host "LIMES $Version installed successfully!"
    Write-Host "  CLI:   $BinDir\limes.exe"
    Write-Host "  C-ABI: $LibDir"
    Write-Host ""
    Write-Host "Add to your user PATH if not already present:"
    Write-Host "  [Environment]::SetEnvironmentVariable('Path', `$env:Path + ';$BinDir', 'User')"
    Write-Host ""
    Write-Host "Next steps:"
    Write-Host "  limes hooks . --preset coding-safe"
    Write-Host "  limes doctor ."
}
finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
