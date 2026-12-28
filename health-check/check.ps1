# Homestead health check. READ-ONLY: must never change the PC.
# Output: GRADE|item|detail   (RED, YELLOW, GREEN, INFO)
# Past events are written as "COUNTS in 30 days SCOPE, latest DATE". The server reads that to tell new events from
# accepted ones (health_accept.rs).
$ErrorActionPreference = "SilentlyContinue"
function G($g,$i,$d) { "$g|$i|$d" }
$now = Get-Date
$os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem
G INFO "System" ("{0} build {1}, up {2:n1} days, {3:n0} GB RAM, user {4}" -f $os.Caption,$os.BuildNumber,($now-$os.LastBootUpTime).TotalDays,($cs.TotalPhysicalMemory/1GB),$cs.UserName)
# Windows 11 Home/Pro 24H2 (26100) support ended 2026-10-13
$b=[int]$os.BuildNumber
if ($b -lt 26200) { G RED "Windows version" "build $b is past end of support" } else { G GREEN "Windows version" "build $b" }

# Drives
foreach ($v in Get-Volume | ? { $_.DriveLetter -and $_.DriveType -eq "Fixed" -and $_.Size } | sort DriveLetter) {
  $p=100*$v.SizeRemaining/$v.Size
  $g= if($v.SizeRemaining -lt 30GB){"RED"}else{"GREEN"}
  G $g "Free space $($v.DriveLetter):" ("{0:n1} GB free of {1:n0} GB ({2:n1}%)" -f ($v.SizeRemaining/1GB),($v.Size/1GB),$p)
}
foreach ($d in Get-PhysicalDisk) {
  $r=$d|Get-StorageReliabilityCounter
  $t="$($d.FriendlyName) $($d.BusType) $($d.HealthStatus), temp $($r.Temperature)C, wear $($r.Wear)%, hours $($r.PowerOnHours)"
  $g= if($d.HealthStatus -ne "Healthy" -or $r.Wear -ge 90){"RED"}elseif($r.Wear -ge 75 -or $r.Temperature -ge 65){"YELLOW"}else{"GREEN"}
  G $g "Drive health" $t
}
if (Get-CimInstance -Namespace root/wmi -Class MSStorageDriver_FailurePredictStatus | ? PredictFailure) { G RED "SMART" "a drive predicts failure" }
$att=@{}; Get-Disk | ? BusType -ne "USB" | % { $att["$($_.Number)"]=(Get-Partition -DiskNumber $_.Number | ? DriveLetter | % { "$($_.DriveLetter):" }) -join "," }
$de=Get-WinEvent -FilterHashtable @{LogName="System";ProviderName="disk";Id=7,11,51,153,154;StartTime=$now.AddDays(-30)}
if ($de) {
  $de | group { if ($_.Message -match "(?:Harddisk|Disk |\\DR)(\d+)") { $matches[1] } else { "?" } } | % {
    $in=$att.ContainsKey($_.Name)
    G $(if($in){"RED"}else{"YELLOW"}) "Disk errors" ("{0} in 30 days on disk {1} ({2}), latest {3:yyyy-MM-dd}" -f $_.Count,$_.Name,$(if($in){"internal, "+$att[$_.Name]}else{"external or not attached now"}),$_.Group[0].TimeCreated) }
} else { G GREEN "Disk errors" "none in 30 days" }
$lw=Get-WinEvent -FilterHashtable @{LogName="System";ProviderName="Ntfs","Microsoft-Windows-Ntfs";Id=50,55,140;StartTime=$now.AddDays(-30)}
if ($lw) { $dl=@($lw | % { if ($_.Message -match "\b([A-Z]:)") { $matches[1] } else { "unknown" } } | sort -Unique) -join ","; G RED "Lost writes" ("{0} failed-write or corruption events in 30 days on {1}, latest {2:yyyy-MM-dd}" -f @($lw).Count,$dl,$lw[0].TimeCreated) }

# Security
$m=Get-MpComputerStatus
$av=@(Get-CimInstance -Namespace root/SecurityCenter2 -Class AntiVirusProduct | % displayName) -join ", "
if ($m.RealTimeProtectionEnabled -and $m.IsTamperProtected -and $m.AntivirusSignatureAge -le 3) { G GREEN "Defender" "on, tamper protected, definitions $($m.AntivirusSignatureAge) days old" }
elseif ($m.RealTimeProtectionEnabled) { G YELLOW "Defender" "on, tamper=$($m.IsTamperProtected), definitions $($m.AntivirusSignatureAge) days old" }
else { G RED "Defender" "real-time protection off (registered AV: $av)" }
$off=@(Get-NetFirewallProfile | ? { -not $_.Enabled } | % Name)
if ($off) { G RED "Firewall" "off for: $($off -join ', ')" } else { G GREEN "Firewall" "on for all profiles" }
$h=Get-HotFix | ? { $_.Description -eq "Security Update" -and $_.InstalledOn } | sort InstalledOn -desc | select -First 1
if ($h) { $a=($now-$h.InstalledOn).Days; G $(if($a -gt 75){"RED"}elseif($a -gt 45){"YELLOW"}else{"GREEN"}) "Security update" "$($h.HotFixID) installed $a days ago" } else { G YELLOW "Security update" "none found in the hotfix list" }
$adm=@(Get-LocalGroupMember -SID S-1-5-32-544 | % { ($_.Name -split '\\')[-1] })
$en=@(Get-LocalUser | ? Enabled | % Name)
$ea=@($adm | ? { $en -contains $_ })
$cu=($cs.UserName -split '\\')[-1]
G INFO "Admin accounts" "enabled: $($ea -join ', ')"
if ($cu -and $ea -contains $cu) { G YELLOW "Daily account" "$cu is signed in with an admin account" }
G INFO "BitLocker" ((Get-BitLockerVolume | % { "$($_.MountPoint)$($_.ProtectionStatus)" }) -join ", ")

# Stability
$k=@(Get-WinEvent -FilterHashtable @{LogName="System";ProviderName="Microsoft-Windows-Kernel-Power";Id=41;StartTime=$now.AddDays(-30)})
$bc=@(Get-WinEvent -FilterHashtable @{LogName="System";ProviderName="Microsoft-Windows-WER-SystemErrorReporting";StartTime=$now.AddDays(-30)})
$g= if($k.Count -ge 3 -or $bc.Count -ge 2){"RED"}elseif($k.Count -or $bc.Count){"YELLOW"}else{"GREEN"}
G $g "Crashes" ("{0} unexpected shutdowns, {1} blue screens in 30 days{2}" -f $k.Count,$bc.Count,$(if($k -or $bc){"; latest $((@($k+$bc) | sort TimeCreated -desc)[0].TimeCreated.ToString('yyyy-MM-dd HH:mm'))"}))
$wh=@(Get-WinEvent -FilterHashtable @{LogName="System";ProviderName="Microsoft-Windows-WHEA-Logger";Level=1,2,3;StartTime=$now.AddDays(-30)})
if ($wh) { G YELLOW "Hardware errors" "$($wh.Count) logged in 30 days; latest $($wh[0].TimeCreated.ToString('yyyy-MM-dd HH:mm'))" } else { G GREEN "Hardware errors" "none in 30 days" }
$bad=@(Get-PnpDevice -PresentOnly | ? Status -ne "OK")
if ($bad) { G YELLOW "Devices" (($bad | select -First 5 | % { "$(if($_.FriendlyName){$_.FriendlyName}else{$_.InstanceId}) [$($_.Problem)]" }) -join "; ") } else { G GREEN "Devices" "no failed devices" }
$cv="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion"
if ((Test-Path "$cv\WindowsUpdate\Auto Update\RebootRequired") -or (Test-Path "$cv\Component Based Servicing\RebootPending")) { G YELLOW "Pending reboot" "yes" } else { G GREEN "Pending reboot" "no" }

# Recovery (looks for backup tools; cannot prove a backup restores)
$bk=@(Get-Service | ? { $_.DisplayName -match "Backblaze|Veeam|Macrium|Acronis|CrashPlan|Carbonite|Duplicati|UrBackup|iDrive" } | % DisplayName)
$fh=Get-ChildItem C:\Users -Directory | ? { Test-Path "$($_.FullName)\AppData\Local\Microsoft\Windows\FileHistory\Configuration\Config1.xml" }
if ($fh) { $bk+="File History" }
if ($bk) { G INFO "Backup" "tools found: $($bk -join ', '); not verified" } else { G YELLOW "Backup" "no backup tool found (OneDrive not checked)" }

# Remote access
$s=Get-Service sshd
if (-not $s) { G YELLOW "SSH service" "not installed" } else {
  $kf="C:\ProgramData\ssh\administrators_authorized_keys"
  $n=@(Get-Content $kf | ? { $_ -match '\S' }).Count
  $pw="allowed"
  foreach ($l in Get-Content C:\ProgramData\ssh\sshd_config) { if ($l -match '^\s*Match\s') { break }; if ($l -match '^\s*PasswordAuthentication\s+no') { $pw="off"; break } }
  $r=Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow | ? { $_.Name -match "ssh" } | % { "$($_.Profile) from $(($_|Get-NetFirewallAddressFilter).RemoteAddress -join ',')" }
  $g= if($s.Status -eq "Running" -and $n -and $pw -eq "off"){"GREEN"}else{"YELLOW"}
  G $g "SSH service" "$($s.Status), $n admin keys, password login $pw, firewall: $($r -join '; '), network: $((Get-NetConnectionProfile | % NetworkCategory) -join ',')"
}
"META|admins|" + ($ea -join ',')
"META|agentsha|" + (Get-FileHash C:\ProgramData\Homestead\homestead-agent.exe).Hash.ToLower()
"META|done|1"
