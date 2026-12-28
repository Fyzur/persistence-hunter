# Made-up findings for trying the report without scanning a PC. Nothing here is read from or run on the computer.

function Get-PHDemoData {
    $profilePath = 'C:\Users\sam'
    $run = 'HKU\S-1-5-21-1000\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    # Decodes to a harmless Write-Output line.
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Write-Output "This is only a demo"'))
    $entries = @(
        New-PHEntry RunKey 'OneDrive' $run "`"$profilePath\AppData\Local\Microsoft\OneDrive\OneDrive.exe`" /background" 'sam'
        New-PHEntry RunKey 'SecurityHealth' 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' '%windir%\system32\SecurityHealthSystray.exe' 'All users'
        New-PHEntry RunKey 'Windows Update Helper' $run ("powershell.exe -NoProfile -W Hidden" + " -Enc $encoded") 'sam'
        New-PHEntry RunKey 'Host Process' $run "$profilePath\AppData\Roaming\svchost.exe" 'sam'
        New-PHEntry RunKey 'OldScanner' 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' '"C:\Program Files\OldScanner\tray.exe"' 'All users'
        New-PHEntry StartupFolder 'notes.lnk' "$profilePath\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" 'C:\Tools\notes.exe' 'sam'
        New-PHEntry Winlogon 'Shell' 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'explorer.exe' 'All users'
        New-PHEntry Winlogon 'Userinit' 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'C:\Windows\system32\userinit.exe' 'All users'
        New-PHEntry Service 'Spooler' 'HKLM\SYSTEM\CurrentControlSet\Services\Spooler' '%SystemRoot%\System32\spoolsv.exe' 'LocalSystem' -Note 'Print Spooler'
        New-PHEntry Service 'AcmeBackup' 'HKLM\SYSTEM\CurrentControlSet\Services\AcmeBackup' '"C:\Program Files\Acme\backup.exe" --service' 'LocalSystem' -Note 'Acme Backup'
        New-PHEntry Driver 'fltmgr' 'HKLM\SYSTEM\CurrentControlSet\Services\FltMgr' 'system32\drivers\fltmgr.sys' 'Kernel'
        New-PHEntry LsaPackage 'scecli' 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa > Notification Packages' 'scecli' 'SYSTEM' -Dll
        New-PHEntry ScheduledTask 'StartupAppTask' '\Microsoft\Windows\Application Experience\' '%windir%\system32\rundll32.exe Startupscan.dll,SusRunTask' 'SYSTEM'
        New-PHEntry ScheduledTask 'Updater' '\' 'wscript.exe "C:\Users\Public\update.vbs"' 'sam' -Note 'Author: PC\sam.'
        New-PHEntry ScheduledTask 'HostSync' '\' "$profilePath\AppData\Roaming\svchost.exe" 'sam' -Note 'Author: PC\sam.'
        New-PHEntry WmiSubscription 'SyncConsumer' 'root\subscription > CommandLineEventConsumer' 'C:\ProgramData\sync\agent.exe' 'SYSTEM' -Note 'Trigger: SELECT * FROM __InstanceModificationEvent WITHIN 60' -Unusual 'WMI is set to run a command or script when an event happens.' -Weight 45
        New-PHEntry ImageHijack 'sethc.exe > Debugger' 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe' 'C:\Windows\System32\cmd.exe' 'All users' -Unusual 'Starting sethc.exe runs this instead. It can be opened from the lock screen without signing in.' -Weight 80
        New-PHEntry PsProfile 'profile.ps1' "$profilePath\Documents\PowerShell" "`"$profilePath\Documents\PowerShell\profile.ps1`"" 'sam'
    )
    foreach ($entry in $entries) { if ($entry.User -eq 'sam') { $entry.ProfilePath = $profilePath } }

    $microsoft = 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
    $files = @{}
    $system = 'C:\Windows\System32'
    foreach ($path in "$system\SecurityHealthSystray.exe", "$system\WindowsPowerShell\v1.0\powershell.exe", 'C:\Windows\explorer.exe', "$system\userinit.exe", "$system\spoolsv.exe", "$system\drivers\fltmgr.sys", "$system\scecli.dll", "$system\rundll32.exe", "$system\Startupscan.dll", "$system\cmd.exe", "$system\wscript.exe", "$profilePath\AppData\Local\Microsoft\OneDrive\OneDrive.exe") { $files[$path] = @('Valid', $microsoft, 400) }
    $files['C:\Program Files\Acme\backup.exe'] = @('Valid', 'CN=Acme Example Inc, O=Acme Example Inc, C=US', 200)
    $files["$profilePath\AppData\Roaming\svchost.exe"] = @('NotSigned', '', 2)
    $files['C:\Tools\notes.exe'] = @('NotSigned', '', 300)
    $files['C:\ProgramData\sync\agent.exe'] = @('NotSigned', '', 5)
    $files['C:\Users\Public\update.vbs'] = @('NotSigned', '', 3)
    $files["$profilePath\Documents\PowerShell\profile.ps1"] = @('NotSigned', '', 120)
    return [pscustomobject]@{ Entries = $entries; Files = $files }
}

function Get-PHDemoFinding {
    # Swaps the file lookups for the made-up file list while the real scoring code runs.
    $demo = Get-PHDemoData
    $files = $demo.Files
    $now = [datetime]::UtcNow
    function Get-PHWindowsDirectory { return 'C:\Windows' }
    function Get-PHFileState { param([string]$Path) if (Test-PHNetworkPath $Path) { return 'Network' }; if ($files.ContainsKey($Path)) { return 'Present' }; return 'Missing' }
    function Get-PHScriptText { return '' }
    function Get-PHCachedFact {
        param([string]$Path)
        $file = $files[$Path]
        $when = $now.AddDays(-1 * $file[2]).ToString('o')
        return [pscustomobject]@{ Signature = $file[0]; Signer = $file[1]; Sha256 = ((Get-PHId $Path) * 4).ToUpperInvariant(); Created = $when; Modified = $when; Company = ''; Description = ''; OriginalName = ''; Size = 48128 }
    }
    foreach ($entry in $demo.Entries) {
        $entry.Command = $entry.Command -replace '(?i)%(windir|systemroot)%', 'C:\Windows'
        ConvertTo-PHFinding -Entry $entry -Now $now
    }
}
