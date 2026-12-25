# Homestead Windows Client Installer
# Can be run via Discord one-liner:
#   irm http://YOUR-SERVER:8744/install.ps1 | iex
# Or directly from the extracted Discord zip via install.cmd.

param(
    [string]$ServerUrls = "__HOMESTEAD_SERVER_URLS__",
    [string]$DownloadUrl = "__HOMESTEAD_DOWNLOADS__/homestead-agent.exe",
    [string]$ExpectedSha256 = "__HOMESTEAD_WINDOWS_SHA256__",
    [string]$TlsCertSha256 = "__HOMESTEAD_TLS_SHA256__",
    [string]$EnrollmentToken = "__HOMESTEAD_ENROLL_TOKEN__",
    [string]$AuthorizedSshKeys = "__HOMESTEAD_SSH_KEYS__",
    [string]$Label = "",
    [switch]$EnableSsh,
    [switch]$NoSsh,
    [switch]$NonInteractive,
    [string]$LocalBundleDir = ""
)

$ErrorActionPreference = "Stop"

function Write-Banner {
    Write-Host ""
    Write-Host "==================================================" -ForegroundColor Cyan
    Write-Host "          HOMESTEAD WINDOWS INSTALLER             " -ForegroundColor Cyan
    Write-Host "==================================================" -ForegroundColor Cyan
    Write-Host ""
}

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

Write-Banner

if (-not (Test-IsAdmin)) {
    Write-Host "ERROR: This installer must be run as Administrator." -ForegroundColor Red
    Write-Host "Right-click PowerShell and choose 'Run as administrator', or double-click install.cmd." -ForegroundColor Yellow
    if ($PSCommandPath) {
        exit 1
    } else {
        throw "Administrator privileges required. Re-run from an elevated PowerShell window."
    }
}

# Pre-check Windows 11 Smart App Control (blocks unsigned executables even as Administrator)
try {
    $sacState = Get-ItemPropertyValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy" -Name "VerifiedAndReputablePolicyState" -ErrorAction SilentlyContinue
    if ($sacState -eq 1) {
        Write-Host "ERROR: Windows Smart App Control is ON and will block homestead-agent.exe." -ForegroundColor Red
        Write-Host ""
        Write-Host "Turn it off in 15 seconds, then re-run this installer:" -ForegroundColor Yellow
        Write-Host "  1. Press Start, type 'Windows Security', and open it" -ForegroundColor Yellow
        Write-Host "  2. Go to 'App & browser control' -> 'Smart App Control settings'" -ForegroundColor Yellow
        Write-Host "  3. Set Smart App Control to 'Off' (approve the UAC prompt)" -ForegroundColor Yellow
        Write-Host "  4. Re-run this PowerShell command" -ForegroundColor Yellow
        Write-Host ""
        if ($PSCommandPath) {
            exit 1
        } else {
            return
        }
    }
} catch {}

$InstallDir = "C:\ProgramData\Homestead"
$AgentDest  = Join-Path $InstallDir "homestead-agent.exe"
$ConfigPath = Join-Path $InstallDir "homestead.toml"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# The agent runs from this folder with full control of the PC, and Windows lets every account add files to a new
# folder here. Let only SYSTEM and administrators in, and refuse files that another account left behind.
function Assert-Trusted([string]$Path) {
    $trusted = "S-1-5-18", "S-1-5-32-544", [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    $isLink = (Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint
    if ($isLink -or $owner -notin $trusted) {
        throw "$Path was put there by another account on this PC. If you do not need it, delete it, then run this installer again."
    }
}
function Set-Access([string]$Path) {
    & "$env:SystemRoot\System32\icacls.exe" $Path @args /L /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not restrict who can change $Path (icacls exit code $LASTEXITCODE)" }
}
Assert-Trusted $InstallDir
Set-Access $InstallDir /reset
Set-Access $InstallDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
foreach ($item in Get-ChildItem -LiteralPath $InstallDir -Force) {
    Assert-Trusted $item.FullName
    Set-Access $item.FullName /reset
}

# Detect whether we are running from an extracted Discord zip bundle
$BundleDir = $LocalBundleDir
if (-not $BundleDir -and $PSScriptRoot -and (Test-Path (Join-Path $PSScriptRoot "homestead-agent.exe"))) {
    $BundleDir = $PSScriptRoot
}

if ($BundleDir -and (Test-Path (Join-Path $BundleDir "homestead-agent.exe"))) {
    Write-Host "[1/4] Using bundled homestead-agent.exe from $BundleDir" -ForegroundColor Cyan
    Get-ChildItem -Path $BundleDir -File -ErrorAction SilentlyContinue | ForEach-Object {
        try { Unblock-File -Path $_.FullName -ErrorAction SilentlyContinue } catch {}
    }

    $SourceAgent = Join-Path $BundleDir "homestead-agent.exe"
    if ($ExpectedSha256 -and ($ExpectedSha256 -notlike "__HOMESTEAD_*")) {
        $ActualHash = (Get-FileHash -Path $SourceAgent -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualHash -ne $ExpectedSha256.ToLowerInvariant()) {
            throw "SHA-256 verification failed for bundled agent! Expected $ExpectedSha256, got $ActualHash"
        }
        Write-Host "      SHA-256 verified ($($ActualHash.Substring(0, 16))...)" -ForegroundColor Green
    }

    # Stop existing service if present before overwriting binary
    $svc = Get-Service -Name "HomesteadAgent" -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne "Stopped") {
        Write-Host "      Stopping existing HomesteadAgent service..." -ForegroundColor Yellow
        Stop-Service -Name "HomesteadAgent" -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }

    Copy-Item -Path $SourceAgent -Destination $AgentDest -Force
    try { Unblock-File -Path $AgentDest -ErrorAction SilentlyContinue } catch {}

    $BundledConfig = Join-Path $BundleDir "homestead.toml"
    if (Test-Path $BundledConfig) {
        Copy-Item -Path $BundledConfig -Destination $ConfigPath -Force
    }
} else {
    if (-not $DownloadUrl -or ($DownloadUrl -like "__HOMESTEAD_*")) {
        throw "No bundled homestead-agent.exe found and no DownloadUrl configured."
    }

    Write-Host "[1/4] Downloading homestead-agent.exe from $DownloadUrl" -ForegroundColor Cyan
    $TempExe = Join-Path $env:TEMP ("homestead-agent-" + [Guid]::NewGuid().ToString("N") + ".exe")

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    } catch {}

    Invoke-WebRequest -Uri $DownloadUrl -OutFile $TempExe -UseBasicParsing
    try { Unblock-File -Path $TempExe -ErrorAction SilentlyContinue } catch {}

    $ActualHash = (Get-FileHash -Path $TempExe -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ExpectedSha256 -and ($ExpectedSha256 -notlike "__HOMESTEAD_*")) {
        if ($ActualHash -ne $ExpectedSha256.ToLowerInvariant()) {
            Remove-Item -Path $TempExe -Force -ErrorAction SilentlyContinue
            throw "SHA-256 verification failed! Expected $ExpectedSha256, got $ActualHash"
        }
        Write-Host "      SHA-256 verified ($($ActualHash.Substring(0, 16))...)" -ForegroundColor Green
    } else {
        Write-Host "      Downloaded SHA-256: $ActualHash" -ForegroundColor Yellow
    }

    $svc = Get-Service -Name "HomesteadAgent" -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne "Stopped") {
        Write-Host "      Stopping existing HomesteadAgent service..." -ForegroundColor Yellow
        Stop-Service -Name "HomesteadAgent" -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }

    Move-Item -Path $TempExe -Destination $AgentDest -Force
}

if (-not $Label -and -not $NonInteractive) {
    Write-Host ""
    $PromptLabel = Read-Host "[2/4] Optional room/owner label for this PC (e.g. 'Living Room', 'Office PC') [Enter to skip]"
    if ($PromptLabel) {
        $Label = $PromptLabel.Trim()
    }
} else {
    Write-Host "[2/4] Machine label: $(if ($Label) { $Label } else { '(none)' })" -ForegroundColor Cyan
}

# Build CLI arguments for homestead-agent.exe install
$InstallArgs = @("install", "--data-dir", $InstallDir)

if (Test-Path $ConfigPath) {
    $InstallArgs += @("--config", $ConfigPath)
}

if ($ServerUrls -and ($ServerUrls -notlike "__HOMESTEAD_*")) {
    foreach ($u in ($ServerUrls -split ",")) {
        $trimmed = $u.Trim()
        if ($trimmed) {
            $InstallArgs += @("--server", $trimmed)
        }
    }
}

if ($TlsCertSha256 -and ($TlsCertSha256 -notlike "__HOMESTEAD_*")) {
    $InstallArgs += @("--tls-sha256", $TlsCertSha256.Trim())
}

if ($EnrollmentToken -and ($EnrollmentToken -notlike "__HOMESTEAD_*")) {
    $InstallArgs += @("--token", $EnrollmentToken.Trim())
}

if ($Label) {
    $InstallArgs += @("--label", $Label)
}

if ($AuthorizedSshKeys -and ($AuthorizedSshKeys -notlike "__HOMESTEAD_*")) {
    foreach ($k in ($AuthorizedSshKeys -split "\|\|")) {
        $trimmed = $k.Trim()
        if ($trimmed) {
            $InstallArgs += @("--ssh-key", $trimmed)
        }
    }
}

# Skip inline OpenSSH Windows Update install by default so rollout finishes in ~5 seconds;
# OpenSSH + Windows Updates can be installed remotely afterward via Homestead.
if ($NoSsh -or (-not $EnableSsh)) {
    $InstallArgs += "--no-ssh"
}

if ($EnableSsh -and (-not $NoSsh)) {
    Write-Host "[3/4] Registering machine, configuring OpenSSH (best-effort), and installing Windows Service..." -ForegroundColor Cyan
} else {
    Write-Host "[3/4] Registering machine and installing Windows Service (SSH will be enabled remotely later)..." -ForegroundColor Cyan
}
& $AgentDest @InstallArgs | Tee-Object -Variable InstallOutput | Out-Host
if ($LASTEXITCODE -ne 0) {
    Write-Host ""
    Write-Host "FAILED: homestead-agent install exited with code $LASTEXITCODE" -ForegroundColor Red
    if ($PSCommandPath) {
        exit $LASTEXITCODE
    } else {
        throw "homestead-agent install exited with code $LASTEXITCODE"
    }
}

Write-Host "[4/4] Verifying agent status..." -ForegroundColor Cyan
& $AgentDest status --data-dir $InstallDir

Write-Host ""
$Code = "$InstallOutput" -replace '(?s)^.*Approval code: (\S+).*$', '$1'
if ($Code -ne "$InstallOutput") {
    Write-Host "==================================================" -ForegroundColor Yellow
    Write-Host "  INSTALLED - now approve this PC in the dashboard" -ForegroundColor Yellow
    Write-Host "  Its code there must be: $Code" -ForegroundColor Yellow
    Write-Host "==================================================" -ForegroundColor Yellow
} else {
    Write-Host "==================================================" -ForegroundColor Green
    Write-Host "  REGISTERED - safe to move to the next PC        " -ForegroundColor Green
    Write-Host "==================================================" -ForegroundColor Green
}
Write-Host ""
