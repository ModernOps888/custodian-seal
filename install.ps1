<#
.SYNOPSIS
    One-command installer for Custodian Seal on Windows (x86_64).
.DESCRIPTION
    Downloads the prebuilt Custodian Seal (`custodian`) single-binary release
    from GitHub Releases, strictly verifies its SHA-256 checksum against
    checksums.txt (fail-closed), installs it to
    %LOCALAPPDATA%\custodian-seal\bin\custodian.exe, and adds that directory
    to the current user's PATH.

    Usage:
      $p="$env:TEMP\custodian-install.ps1"; irm https://github.com/ModernOps888/custodian-seal/releases/latest/download/install.ps1 -OutFile $p; powershell -ExecutionPolicy Bypass -File $p; Remove-Item $p -Force

    Optional environment overrides:
      $env:CUSTODIAN_VERSION          = "v0.3.2"
      $env:CUSTODIAN_INSTALL_DIR      = "$env:LOCALAPPDATA\custodian-seal\bin"
      $env:CUSTODIAN_ALLOW_UNVERIFIED = "1"
#>
$ErrorActionPreference = 'Stop'

$Repo = 'ModernOps888/custodian-seal'
$Artifact = 'custodian-windows-x86_64.exe'
$InstallDir = if ($env:CUSTODIAN_INSTALL_DIR) { $env:CUSTODIAN_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'custodian-seal\bin' }
$Version = if ($env:CUSTODIAN_VERSION) { $env:CUSTODIAN_VERSION.Trim() } else { '' }
$AllowUnverified = ($env:CUSTODIAN_ALLOW_UNVERIFIED -eq '1')

if ($Version) {
    if (-not $Version.StartsWith('v')) { $Version = "v$Version" }
    $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
    $Label = $Version
} else {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
    $Label = 'latest'
}

$BinaryUrl = "$BaseUrl/$Artifact"
$ChecksumsUrl = "$BaseUrl/checksums.txt"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("custodian-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $TmpBin = Join-Path $TmpDir $Artifact
    $TmpChecksums = Join-Path $TmpDir 'checksums.txt'

    Write-Host "Downloading Custodian Seal ($Label) for Windows x86_64..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $BinaryUrl -OutFile $TmpBin -UseBasicParsing

    $ChecksumsAvailable = $false
    try {
        Invoke-WebRequest -Uri $ChecksumsUrl -OutFile $TmpChecksums -UseBasicParsing
        $ChecksumsAvailable = $true
    } catch {
        if (-not $AllowUnverified) {
            throw "Refusing unverified install: failed to download checksums.txt for release $Label. Set `$env:CUSTODIAN_ALLOW_UNVERIFIED='1' only if intentionally installing a legacy release without checksums."
        }
        Write-Warning "CUSTODIAN_ALLOW_UNVERIFIED=1 set; proceeding without SHA-256 verification for release $Label."
    }

    if ($ChecksumsAvailable) {
        $ExpectedLine = Get-Content -Path $TmpChecksums | Where-Object { $_ -match ("\s+" + [regex]::Escape($Artifact) + "$") } | Select-Object -First 1
        if (-not $ExpectedLine) {
            throw "Entry for $Artifact was not found in checksums.txt."
        }
        $ExpectedHash = ($ExpectedLine.Trim() -split '\s+')[0].ToLowerInvariant()
        if ($ExpectedHash -notmatch '^[0-9a-f]{64}$') {
            throw "Invalid SHA-256 digest format in checksums.txt for $Artifact."
        }
        $ActualHash = (Get-FileHash -Path $TmpBin -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualHash -ne $ExpectedHash) {
            throw "SHA-256 checksum mismatch for $Artifact. Expected $ExpectedHash, got $ActualHash."
        }
        Write-Host "Verified SHA-256 checksum: $ActualHash" -ForegroundColor Green
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $TargetExe = Join-Path $InstallDir 'custodian.exe'
    Copy-Item -Path $TmpBin -Destination $TargetExe -Force

    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $UserPath) { $UserPath = '' }
    $PathEntries = $UserPath -split ';' | Where-Object { $_ -and $_.Trim() -ne '' }
    $AlreadyInPath = $PathEntries | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') }
    if (-not $AlreadyInPath) {
        $NewUserPath = if ($UserPath.TrimEnd(';')) { "$($UserPath.TrimEnd(';'));$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable('Path', $NewUserPath, 'User')
        $env:Path = "$InstallDir;$env:Path"
        Write-Host "Added $InstallDir to your user PATH." -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "Custodian Seal installed successfully: $TargetExe" -ForegroundColor Green
    Write-Host "Verify version:  custodian --version"
    Write-Host "Launch Cockpit:  custodian serve --port 7777"
    Write-Host "Run MCP server:  custodian mcp --workspace-root <PATH>"
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
