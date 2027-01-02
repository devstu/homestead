# Installs the Windows agent the way a new owner would, then runs a command on this PC through the server.
# For throwaway Windows machines only: it installs a service that takes remote commands.
# usage: test-install.ps1 -Agent homestead-agent.exe -Published homestead-agent.exe -Bin FOLDER
# FOLDER holds homestead-server.exe and homestead.exe. Published is the agent that PCs have now.
param([Parameter(Mandatory)][string]$Agent, [Parameter(Mandatory)][string]$Published, [Parameter(Mandatory)][string]$Bin)
$ErrorActionPreference = "Stop"

$data = Join-Path ([IO.Path]::GetTempPath()) "homestead-install-test"
$env:HOMESTEAD_DATA_DIR = $data
$env:HOMESTEAD_BIND = "127.0.0.1"
$env:HOMESTEAD_PUBLIC_URLS = "https://127.0.0.1:8743"
$env:HOMESTEAD_BUNDLED_AGENTS_DIR = Split-Path (Resolve-Path $Agent).Path
$env:HOMESTEAD_CHECK_FOR_UPDATES = "off"
$env:HOMESTEAD_HEALTH_SCHEDULE = "off"
$server = Start-Process (Join-Path $Bin "homestead-server.exe") -PassThru -NoNewWindow
$cli = Join-Path $Bin "homestead.exe"

function Wait-For([string]$What, [scriptblock]$Check, [int]$Tries = 30) {
    foreach ($i in 1..$Tries) {
        try { if (& $Check) { return } } catch {}
        Start-Sleep 1
    }
    throw "timed out waiting for $What"
}

# An ordinary account on this PC, like a child's.
$login = [pscredential]::new("hs-child", (ConvertTo-SecureString "Aa1!$([guid]::NewGuid())" -AsPlainText -Force))
New-LocalUser $login.UserName -Password $login.Password | Out-Null
Add-LocalGroupMember -SID S-1-5-32-545 -Member $login.UserName
function Invoke-AsChild([string]$Command) {
    (Start-Process cmd.exe "/c $Command" -Credential $login -WorkingDirectory C:\ -WindowStyle Hidden -Wait -PassThru).ExitCode
}
$folder = "C:\ProgramData\Homestead"

try {
    Wait-For "the server" { Invoke-RestMethod http://127.0.0.1:8744/health }
    $env:HOMESTEAD_SERVER = "https://127.0.0.1:8743"
    $env:HOMESTEAD_ADMIN_TOKEN = (Get-Content "$data\admin.token" -Raw).Trim()
    $env:HOMESTEAD_TLS_SHA256 = (Get-Content "$data\certs\server.sha256" -Raw).Trim()

    # Windows PowerShell, because that is what a home PC has.
    Invoke-WebRequest http://127.0.0.1:8744/install.ps1 -OutFile "$data\install.ps1" -UseBasicParsing
    $install = { powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$data\install.ps1" -NonInteractive -Label "Install test" }

    # Files planted before the install must stop it. This also proves that the account can write there by default.
    if (Invoke-AsChild "mkdir $folder && echo x > $folder\powershell.exe") { throw "the test account could not plant a file" }
    & $install
    if (-not $LASTEXITCODE -or (Test-Path "$folder\homestead-agent.exe")) { throw "installed into another account's folder" }
    Remove-Item $folder -Recurse -Force
    New-Item -ItemType Directory $folder | Out-Null
    if (Invoke-AsChild "echo x > $folder\powershell.exe") { throw "the test account could not plant a file" }
    & $install
    if (-not $LASTEXITCODE -or (Test-Path "$folder\homestead-agent.exe")) { throw "installed next to another account's file" }
    Remove-Item $folder -Recurse -Force

    $output = (& $install) -join "`n"
    Write-Host $output
    if ($LASTEXITCODE) { throw "the installer failed with exit code $LASTEXITCODE" }

    $pc = $env:COMPUTERNAME
    # The agent has started, but the server must not let it in before the owner approves it.
    if ($output -notmatch "Its code there must be: (\S+)") { throw "the installer did not show an approval code" }
    $code = $Matches[1]
    Start-Sleep 5
    if (((& $cli exec $pc hostname 2>&1) -join " ") -notmatch "404") { throw "a command could reach $pc before it was approved" }
    & $cli approve $code
    if ($LASTEXITCODE) { throw "could not approve code $code" }
    Wait-For "a command to run on $pc" {
        $script:reply = (& $cli exec $pc '"ran as $(whoami) on $env:COMPUTERNAME"' 2>&1) -join "`n"
        $script:reply -match "ran as nt authority\\system on $pc"
    }
    Write-Host $script:reply

    function Assert-Locked([string]$When) {
        Invoke-AsChild "echo x > $folder\planted.dll" | Out-Null
        if (Test-Path "$folder\planted.dll") { throw "$When, an ordinary account can add files to the agent's folder" }
        foreach ($file in "homestead.toml", "agent.key") {
            if (-not (Invoke-AsChild "type $folder\$file")) { throw "$When, an ordinary account can read $file" }
        }
    }
    Assert-Locked "after installing"
    # A PC set up by an older version: starting the new agent must lock the folder.
    icacls $folder /reset /T /Q | Out-Null
    if (Invoke-AsChild "type $folder\homestead.toml") { throw "the folder was not unlocked for the test" }
    Restart-Service HomesteadAgent
    Wait-For "the agent to lock its folder" { Invoke-AsChild "type $folder\homestead.toml" }
    Assert-Locked "after starting the agent"
    Wait-For "the agent to reconnect" { (& $cli exec $pc '"back"' 2>&1) -match "back" }

    & $cli games $pc --set watch --game Fortnite
    if ($LASTEXITCODE) { throw "could not set a rule for games" }
    Wait-For "the rule for games to arrive" { (Get-Content "$folder\games.json" -Raw) -match "Fortnite" }
    & $cli games $pc
    & $cli games $pc --clear
    Wait-For "the rule for games to be removed" { -not (Test-Path "$folder\games.json") }

    # Give this PC the published agent, then let the server update it on its own.
    $new = (& $Agent --version).Split()[-1]
    $old = (& $Published --version).Split()[-1]
    if ($old -eq $new) {
        Write-Host "Skipped the automatic update: version $new is already published"
    } else {
        $agentVersion = { ((& $cli status $pc 2>&1) -join "`n") -match "Agent Version:\s+$([regex]::Escape($args[0]))\s" }
        # A file in the downloads folder is used first, and stops automatic updates.
        Copy-Item $Published "$data\downloads\homestead-agent.exe"
        & $cli update $pc
        if ($LASTEXITCODE) { throw "could not install the published agent" }
        Wait-For "this PC to run version $old" { & $agentVersion $old }
        Remove-Item "$data\downloads\homestead-agent.exe"
        Wait-For "this PC to be updated to version $new" { & $agentVersion $new } 120
        Wait-For "a command after the update" { (& $cli exec $pc '"updated"' 2>&1) -match "updated" }
        Write-Host "Updated by the server from $old to $new"
    }

    & $cli list
    if ($LASTEXITCODE) { throw "homestead list failed" }
    Write-Host "OK: installed, connected, ran a command, and kept an ordinary account out"
} catch {
    Write-Host "Last reply: $script:reply"
    Get-Service HomesteadAgent -ErrorAction SilentlyContinue | Format-List Name, Status
    throw
} finally {
    if (Test-Path C:\ProgramData\Homestead\homestead-agent.exe) {
        & C:\ProgramData\Homestead\homestead-agent.exe uninstall
    }
    Stop-Process $server -Force -ErrorAction SilentlyContinue
    Remove-LocalUser $login.UserName -ErrorAction SilentlyContinue
}
