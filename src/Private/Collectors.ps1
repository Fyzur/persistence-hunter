# Each collector returns raw entries from one group of autostart locations.
# To add one: write Get-PHxxx, add its category to Categories.ps1, and register it in $script:Collectors below.

function New-PHEntry {
    param(
        [string]$Category, [string]$Name, [string]$Location, [string]$Command, [string]$User = '',
        [string]$ProfilePath = '',
        [string]$Unusual = '',   # why this entry is unusual by itself; empty when it is normal
        [int]$Weight = 0,        # points for being unusual
        [string]$Note = '',      # extra context for the report
        [switch]$Dll             # the command is a DLL name, not a command line
    )
    return [pscustomobject]@{
        Category = $Category; Name = $Name; Location = $Location; Command = $Command; User = $User; ProfilePath = $ProfilePath
        Unusual = $Unusual; Weight = $Weight; Note = $Note; Dll = [bool]$Dll
    }
}

function Get-PHUserHive {
    # Signed-in users (local, domain and Entra ID) plus the system account.
    $profileRoot = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($sid in @(Get-PHRegistrySubKey -Hive HKU -Path '')) {
        if ($sid -notmatch '^S-1-(5-21|12-1)-[\d-]+$' -and $sid -ne 'S-1-5-18') { continue }
        $folder = Expand-PHPath ([string](Get-PHRegistryData -Hive HKLM -Path "$profileRoot\$sid" -Name 'ProfileImagePath'))
        $name = $sid
        if ($sid -eq 'S-1-5-18') { $name = 'SYSTEM' } elseif ($folder) { $name = Get-PHLeaf $folder }
        [pscustomobject]@{ Sid = $sid; Name = $name; Folder = $folder }
    }
}

function Get-PHRunKey {
    $base = 'SOFTWARE\Microsoft\Windows\CurrentVersion'
    $paths = @("$base\Run", "$base\RunOnce", "$base\RunOnceEx", "$base\RunServices", "$base\RunServicesOnce", "$base\Policies\Explorer\Run")
    foreach ($view in 64, 32) {
        $label = ''
        if ($view -eq 32) { $label = ' (32-bit)' }
        foreach ($path in $paths) {
            foreach ($item in @(Get-PHRegistryValue -Hive HKLM -Path $path -View $view)) {
                if ($null -eq $item -or -not [string]$item.Value) { continue }
                New-PHEntry -Category RunKey -Name $item.Name -Location "HKLM\$path$label" -Command ([string]$item.Value) -User 'All users'
            }
        }
    }
    foreach ($user in @(Get-PHUserHive)) {
        foreach ($path in $paths + 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
            foreach ($item in @(Get-PHRegistryValue -Hive HKU -Path "$($user.Sid)\$path")) {
                if ($null -eq $item -or -not [string]$item.Value) { continue }
                New-PHEntry -Category RunKey -Name $item.Name -Location "HKU\$($user.Sid)\$path" -Command ([string]$item.Value) -User $user.Name -ProfilePath $user.Folder
            }
        }
    }
}

function Get-PHStartupFolder {
    $shellFolders = 'Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    $folders = @()
    $common = [string](Get-PHRegistryData -Hive HKLM -Path $shellFolders -Name 'Common Startup')
    if ($common) { $folders += [pscustomobject]@{ User = 'All users'; Profile = ''; Path = (Expand-PHPath $common) } }
    foreach ($user in @(Get-PHUserHive)) {
        if (-not $user.Folder) { continue }
        $standard = "$($user.Folder)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
        $custom = Expand-PHPath -Text ([string](Get-PHRegistryData -Hive HKU -Path "$($user.Sid)\$shellFolders" -Name 'Startup')) -ProfilePath $user.Folder
        $actual = $standard
        if ($custom) { $actual = $custom }
        $folders += [pscustomobject]@{ User = $user.Name; Profile = $user.Folder; Path = $actual }
    }
    foreach ($folder in $folders) {
        $unusual = ''; $weight = 0
        if ($folder.Path -notlike '*\Start Menu\Programs\Startup') { $unusual = 'The Startup folder has been moved from its normal location.'; $weight = 30 }
        foreach ($file in @(Get-PHFolderFile $folder.Path)) {
            if (-not $file -or (Get-PHLeaf $file) -eq 'desktop.ini') { continue }
            $command = "`"$file`""
            if ($file -like '*.lnk') {
                $link = Get-PHShortcut $file
                if ($link.Target) { $command = "`"$($link.Target)`" $($link.Arguments)".Trim() }
            }
            New-PHEntry -Category StartupFolder -Name (Get-PHLeaf $file) -Location $folder.Path -Command $command -User $folder.User -ProfilePath $folder.Profile -Unusual $unusual -Weight $weight
        }
    }
}

function Get-PHWinlogon {
    $path = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $system32 = "$(Get-PHWindowsDirectory)\System32"
    $sources = @([pscustomobject]@{ Hive = 'HKLM'; Path = $path; User = 'All users'; Folder = '' })
    foreach ($user in @(Get-PHUserHive)) { $sources += [pscustomobject]@{ Hive = 'HKU'; Path = "$($user.Sid)\$path"; User = $user.Name; Folder = $user.Folder } }
    foreach ($source in $sources) {
        foreach ($name in 'Shell', 'Userinit', 'Taskman', 'AppSetup') {
            $value = [string](Get-PHRegistryData -Hive $source.Hive -Path $source.Path -Name $name)
            foreach ($part in ($value -split ',')) {
                $part = $part.Trim()
                if (-not $part) { continue }
                $normal = $source.Hive -eq 'HKLM' -and (
                    ($name -eq 'Shell' -and $part -in @('explorer.exe', "$(Get-PHWindowsDirectory)\explorer.exe")) -or
                    ($name -eq 'Userinit' -and (Expand-PHPath $part).Trim('"') -in @("$system32\userinit.exe", 'userinit.exe')))
                $unusual = ''; $weight = 0
                if (-not $normal) { $unusual = "The $name value is not the Windows default."; $weight = 50 }
                New-PHEntry -Category Winlogon -Name $name -Location "$($source.Hive)\$($source.Path)" -Command $part -User $source.User -ProfilePath $source.Folder -Unusual $unusual -Weight $weight
            }
        }
    }
}

function Get-PHUserTrigger {
    # Small per-user settings: logon script, screensaver and cmd AutoRun.
    $autoRun = 'SOFTWARE\Microsoft\Command Processor'
    foreach ($view in 64, 32) {
        $value = [string](Get-PHRegistryData -Hive HKLM -Path $autoRun -Name 'AutoRun' -View $view)
        if ($value) { New-PHEntry -Category CmdAutoRun -Name "AutoRun ($view-bit)" -Location "HKLM\$autoRun" -Command $value -User 'All users' -Unusual 'Command Prompt is set to run something every time it opens.' -Weight 30 }
    }
    foreach ($user in @(Get-PHUserHive)) {
        $value = [string](Get-PHRegistryData -Hive HKU -Path "$($user.Sid)\$autoRun" -Name 'AutoRun')
        if ($value) { New-PHEntry -Category CmdAutoRun -Name 'AutoRun' -Location "HKU\$($user.Sid)\$autoRun" -Command $value -User $user.Name -ProfilePath $user.Folder -Unusual 'Command Prompt is set to run something every time it opens.' -Weight 30 }
        $value = [string](Get-PHRegistryData -Hive HKU -Path "$($user.Sid)\Environment" -Name 'UserInitMprLogonScript')
        if ($value) { New-PHEntry -Category LogonScript -Name 'UserInitMprLogonScript' -Location "HKU\$($user.Sid)\Environment" -Command $value -User $user.Name -ProfilePath $user.Folder -Unusual 'A hidden per-user logon script is set.' -Weight 45 }
        $value = [string](Get-PHRegistryData -Hive HKU -Path "$($user.Sid)\Control Panel\Desktop" -Name 'SCRNSAVE.EXE')
        if ($value) { New-PHEntry -Category Screensaver -Name 'SCRNSAVE.EXE' -Location "HKU\$($user.Sid)\Control Panel\Desktop" -Command $value -User $user.Name -ProfilePath $user.Folder }
    }
}

function Get-PHActiveSetup {
    $path = 'SOFTWARE\Microsoft\Active Setup\Installed Components'
    foreach ($view in 64, 32) {
        foreach ($id in @(Get-PHRegistrySubKey -Hive HKLM -Path $path -View $view)) {
            if (-not $id) { continue }
            $command = [string](Get-PHRegistryData -Hive HKLM -Path "$path\$id" -Name 'StubPath' -View $view)
            if (-not $command) { continue }
            New-PHEntry -Category ActiveSetup -Name "$id ($view-bit)" -Location "HKLM\$path" -Command $command -User 'All users'
        }
    }
}

function Get-PHService {
    # Read from the registry so services hidden from the service manager still show up.
    $root = 'SYSTEM\CurrentControlSet\Services'
    foreach ($name in @(Get-PHRegistrySubKey -Hive HKLM -Path $root)) {
        if (-not $name) { continue }
        $values = @{}
        foreach ($item in @(Get-PHRegistryValue -Hive HKLM -Path "$root\$name")) { if ($null -ne $item) { $values[$item.Name] = $item.Value } }
        if (-not $values.ContainsKey('Type') -or -not $values.ContainsKey('Start')) { continue }
        $type = [int]$values['Type']; $start = [int]$values['Start']
        $image = ''
        if ($values.ContainsKey('ImagePath')) { $image = [string]$values['ImagePath'] }
        $note = ''
        if ($values.ContainsKey('DisplayName') -and -not ([string]$values['DisplayName']).StartsWith('@')) { $note = [string]$values['DisplayName'] }
        $location = "HKLM\$root\$name"

        if (($type -band 0x0B) -ne 0) {
            if ($start -gt 2) { continue }
            if (-not $image) { $image = "\SystemRoot\System32\drivers\$name.sys" }
            New-PHEntry -Category Driver -Name $name -Location $location -Command $image -User 'Kernel' -Note $note
            continue
        }
        if (($type -band 0x30) -eq 0) { continue }

        # Windows ships a few services with a placeholder here instead of a real command.
        if ($values.ContainsKey('FailureCommand') -and [string]$values['FailureCommand'] -and [string]$values['FailureCommand'] -notin @('not used', 'customScript.cmd')) {
            New-PHEntry -Category ServiceRecovery -Name $name -Location $location -Command ([string]$values['FailureCommand']) -User 'SYSTEM' -Note $note -Unusual 'A command runs if this service fails.' -Weight 10
        }
        $kind = 'Service'
        if ($start -eq 3 -and $image -and @(Get-PHRegistrySubKey -Hive HKLM -Path "$root\$name\TriggerInfo").Count -gt 0) { $kind = 'TriggerService' }
        elseif ($start -ne 2 -or -not $image) { continue }
        $account = 'SYSTEM'
        if ($values.ContainsKey('ObjectName') -and [string]$values['ObjectName']) { $account = [string]$values['ObjectName'] }
        if ($image -match '(?i)\\svchost\.exe') {
            # svchost only hosts the service. The DLL is what matters.
            $library = [string](Get-PHRegistryData -Hive HKLM -Path "$root\$name\Parameters" -Name 'ServiceDll')
            if (-not $library -and $values.ContainsKey('ServiceDll')) { $library = [string]$values['ServiceDll'] }
            if ($library) { New-PHEntry -Category $kind -Name $name -Location $location -Command $library -User $account -Note "$note Hosted by: $image".Trim() -Dll; continue }
        }
        New-PHEntry -Category $kind -Name $name -Location $location -Command $image -User $account -Note $note
    }
}

function Get-PHBootAndLsa {
    $manager = 'SYSTEM\CurrentControlSet\Control\Session Manager'
    foreach ($name in 'BootExecute', 'SetupExecute', 'Execute', 'S0InitialCommand') {
        foreach ($command in @(Get-PHRegistryData -Hive HKLM -Path $manager -Name $name)) {
            if (-not [string]$command) { continue }
            $unusual = ''; $weight = 0; $shown = [string]$command
            if ($shown -match '^autocheck\s+autochk(\s|$)') { $shown = $shown -replace '^autocheck\s+autochk', 'autochk.exe' }
            else { $unusual = 'This is not the Windows default boot command.'; $weight = 40; $shown = $shown -replace '^autocheck\s+', '' }
            New-PHEntry -Category BootExecute -Name $name -Location "HKLM\$manager" -Command $shown -User 'SYSTEM' -Unusual $unusual -Weight $weight
        }
    }

    $known = 'msv1_0', 'kerberos', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'livessp', 'negoexts', 'scecli', 'rassfm'
    $lsa = 'SYSTEM\CurrentControlSet\Control\Lsa'
    foreach ($place in @(@($lsa, 'Authentication Packages'), @($lsa, 'Notification Packages'), @($lsa, 'Security Packages'), @("$lsa\OSConfig", 'Security Packages'))) {
        foreach ($package in @(Get-PHRegistryData -Hive HKLM -Path $place[0] -Name $place[1])) {
            $package = ([string]$package).Trim().Trim('"')
            if (-not $package) { continue }
            $unusual = ''; $weight = 0
            if ($package -notin $known) { $unusual = 'This package does not ship with Windows and can see sign-in credentials.'; $weight = 35 }
            New-PHEntry -Category LsaPackage -Name $package -Location "HKLM\$($place[0]) > $($place[1])" -Command $package -User 'SYSTEM' -Unusual $unusual -Weight $weight -Dll
        }
    }

    foreach ($set in @(@('PrintMonitor', 'SYSTEM\CurrentControlSet\Control\Print\Monitors', 'Driver'), @('TimeProvider', 'SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders', 'DllName'))) {
        foreach ($name in @(Get-PHRegistrySubKey -Hive HKLM -Path $set[1])) {
            if (-not $name) { continue }
            $library = [string](Get-PHRegistryData -Hive HKLM -Path "$($set[1])\$name" -Name $set[2])
            if ($library) { New-PHEntry -Category $set[0] -Name $name -Location "HKLM\$($set[1])" -Command $library -User 'SYSTEM' -Dll }
        }
    }
}

function Get-PHTask {
    foreach ($task in @(Get-PHScheduledTask)) {
        if ($null -eq $task) { continue }
        $runAs = ''
        if ($task.Principal) { $runAs = [string]$task.Principal.UserId; if (-not $runAs) { $runAs = [string]$task.Principal.GroupId } }
        $notes = @()
        if ([string]$task.State -eq 'Disabled') { $notes += 'Disabled.' }
        if ($task.Author -and -not ([string]$task.Author).StartsWith('$(')) { $notes += "Author: $($task.Author)." }
        if ($task.Principal -and [string]$task.Principal.RunLevel -eq 'Highest') { $notes += 'Runs with highest privileges.' }
        $index = 0
        foreach ($action in @($task.Actions)) {
            if ($null -eq $action) { continue }
            $index++
            $name = [string]$task.TaskName
            if ($index -gt 1) { $name = "$name (action $index)" }
            $properties = @($action.PSObject.Properties | ForEach-Object { $_.Name })
            $command = ''; $isDll = $false
            if ($properties -contains 'Execute' -and $action.Execute) {
                $program = ([string]$action.Execute).Trim()
                if ($program -match '\s' -and -not $program.StartsWith('"')) { $program = "`"$program`"" }
                $command = "$program $($action.Arguments)".Trim()
            }
            elseif ($properties -contains 'ClassId' -and $action.ClassId) {
                $command = [string](Get-PHRegistryData -Hive HKLM -Path "SOFTWARE\Classes\CLSID\$($action.ClassId)\InprocServer32" -Name '')
                $isDll = [bool]$command
                if (-not $command) { $command = [string](Get-PHRegistryData -Hive HKLM -Path "SOFTWARE\Classes\CLSID\$($action.ClassId)\LocalServer32" -Name '') }
                if (-not $command) { $notes += "Runs COM class $($action.ClassId)." }
            }
            New-PHEntry -Category ScheduledTask -Name $name -Location ([string]$task.TaskPath) -Command $command -User $runAs -Note ($notes -join ' ') -Dll:$isDll
        }
    }
}

function Get-PHHiddenTask {
    # Deleting a task's SD value hides it from Task Scheduler while it keeps running (used by the Tarrask malware).
    $root = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
    $queue = New-Object System.Collections.Generic.Queue[string]
    $queue.Enqueue('')
    while ($queue.Count -gt 0) {
        $relative = $queue.Dequeue()
        $names = @(Get-PHRegistryValue -Hive HKLM -Path "$root$relative" | ForEach-Object { $_.Name })
        if ($names -contains 'Id' -and $names -notcontains 'SD') {
            New-PHEntry -Category ScheduledTask -Name (Get-PHLeaf $relative) -Location "HKLM\$root$relative" -Command '' -User '' -Unusual 'This task is hidden from Task Scheduler because its security descriptor was removed.' -Weight 70
        }
        foreach ($child in @(Get-PHRegistrySubKey -Hive HKLM -Path "$root$relative")) { if ($child) { $queue.Enqueue("$relative\$child") } }
    }
}

function Get-PHWmiSubscription {
    foreach ($namespace in 'root\subscription', 'root\default') {
        $filters = @{}
        foreach ($filter in @(Get-PHWmiInstance -Namespace $namespace -ClassName '__EventFilter')) { if ($null -ne $filter) { $filters[[string]$filter.Name] = [string]$filter.Query } }
        $queries = @{}
        foreach ($binding in @(Get-PHWmiInstance -Namespace $namespace -ClassName '__FilterToConsumerBinding')) {
            if ($null -eq $binding) { continue }
            $filterName = [string]$binding.Filter.Name
            if ($filters.ContainsKey($filterName)) { $queries[[string]$binding.Consumer.Name] = $filters[$filterName] }
        }
        foreach ($className in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
            foreach ($consumer in @(Get-PHWmiInstance -Namespace $namespace -ClassName $className)) {
                if ($null -eq $consumer) { continue }
                $command = ''
                if ($className -eq 'CommandLineEventConsumer') {
                    $command = [string]$consumer.CommandLineTemplate
                    if (-not $command) { $command = [string]$consumer.ExecutablePath }
                }
                else {
                    $command = [string]$consumer.ScriptFileName
                    if (-not $command) { $command = "[inline $($consumer.ScriptingEngine)] $($consumer.ScriptText)" }
                }
                $note = 'Not connected to a trigger, so it is currently inactive.'
                if ($queries.ContainsKey([string]$consumer.Name)) { $note = "Trigger: $($queries[[string]$consumer.Name])" }
                New-PHEntry -Category WmiSubscription -Name ([string]$consumer.Name) -Location "$namespace > $className" -Command $command -User 'SYSTEM' -Note $note -Unusual 'WMI is set to run a command or script when an event happens.' -Weight 45
            }
        }
    }
}

function Get-PHBitsCommand {
    foreach ($job in @(Get-PHBitsJob -AllUsers (Test-PHIsAdmin))) {
        if ($null -eq $job -or -not $job.NotifyCmdLine) { continue }
        $command = (@($job.NotifyCmdLine) -join ' ').Trim()
        if (-not $command) { continue }
        New-PHEntry -Category BitsJob -Name ([string]$job.DisplayName) -Location "BITS job $($job.JobId)" -Command $command -User ([string]$job.OwnerAccount) -Unusual 'A download job is set to run a command when it finishes.' -Weight 40
    }
}

function Get-PHAppHijack {
    $current = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $lockScreen = 'sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe'
    $seen = @{}
    foreach ($view in 64, 32) {
        foreach ($program in @(Get-PHRegistrySubKey -Hive HKLM -Path "$current\Image File Execution Options" -View $view)) {
            if (-not $program) { continue }
            foreach ($name in 'Debugger', 'VerifierDlls') {
                $value = [string](Get-PHRegistryData -Hive HKLM -Path "$current\Image File Execution Options\$program" -Name $name -View $view)
                if (-not $value -or $seen.ContainsKey("$program|$name|$value")) { continue }
                $seen["$program|$name|$value"] = $true
                $unusual = "Starting $program runs this instead."; $weight = 45
                if ($name -eq 'VerifierDlls') { $unusual = "This DLL loads into $program." }
                if ($program -in $lockScreen) { $unusual += ' It can be opened from the lock screen without signing in.'; $weight = 80 }
                New-PHEntry -Category ImageHijack -Name "$program > $name" -Location "HKLM\$current\Image File Execution Options\$program" -Command $value -User 'All users' -Unusual $unusual -Weight $weight -Dll:($name -eq 'VerifierDlls')
            }
        }
        $value = [string](Get-PHRegistryData -Hive HKLM -Path "$current\Windows" -Name 'AppInit_DLLs' -View $view)
        $enabled = [string](Get-PHRegistryData -Hive HKLM -Path "$current\Windows" -Name 'LoadAppInit_DLLs' -View $view)
        foreach ($library in @($value -split '[,\s]+')) {
            if (-not $library) { continue }
            $note = 'AppInit loading is currently turned off.'; $weight = 30
            if ($enabled -eq '1') { $note = 'AppInit loading is turned on.'; $weight = 45 }
            New-PHEntry -Category AppInit -Name "AppInit_DLLs ($view-bit)" -Location "HKLM\$current\Windows" -Command $library -User 'All users' -Note $note -Unusual 'This DLL is set to load into most desktop programs.' -Weight $weight -Dll
        }
    }
    foreach ($program in @(Get-PHRegistrySubKey -Hive HKLM -Path "$current\SilentProcessExit")) {
        if (-not $program) { continue }
        $value = [string](Get-PHRegistryData -Hive HKLM -Path "$current\SilentProcessExit\$program" -Name 'MonitorProcess')
        if ($value) { New-PHEntry -Category ImageHijack -Name "$program > MonitorProcess" -Location "HKLM\$current\SilentProcessExit\$program" -Command $value -User 'All users' -Unusual "Closing $program runs this." -Weight 45 }
    }
    $certificates = 'SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
    foreach ($item in @(Get-PHRegistryValue -Hive HKLM -Path $certificates)) {
        if ($null -eq $item -or -not [string]$item.Value) { continue }
        New-PHEntry -Category AppCert -Name $item.Name -Location "HKLM\$certificates" -Command ([string]$item.Value) -User 'All users' -Unusual 'This DLL loads into every program that starts another program.' -Weight 50 -Dll
    }
    foreach ($item in @(Get-PHRegistryValue -Hive HKLM -Path 'SOFTWARE\Microsoft\NetSh')) {
        if ($null -eq $item -or -not [string]$item.Value) { continue }
        New-PHEntry -Category NetshHelper -Name $item.Name -Location 'HKLM\SOFTWARE\Microsoft\NetSh' -Command ([string]$item.Value) -User 'All users' -Dll
    }

    $system32 = "$(Get-PHWindowsDirectory)\System32"
    foreach ($program in $lockScreen) {
        $path = "$system32\$program"
        if ((Get-PHFileState $path) -ne 'Present') { continue }
        $unusual = ''; $weight = 0
        $original = ([string](Get-PHCachedFact $path).OriginalName) -replace '(?i)\.mui$', ''
        if ($original -match '^(?i:cmd|powershell|pwsh|explorer|taskmgr|mmc|conhost)(\.exe)?$') { $unusual = "This file is really $original, placed where $program should be."; $weight = 90 }
        New-PHEntry -Category Accessibility -Name $program -Location $system32 -Command "`"$path`"" -User 'Lock screen' -Unusual $unusual -Weight $weight
    }
}

function Get-PHComOverride {
    foreach ($user in @(Get-PHUserHive)) {
        if ($user.Sid -eq 'S-1-5-18') { continue }
        $root = "$($user.Sid)_Classes\CLSID"
        foreach ($id in @(Get-PHRegistrySubKey -Hive HKU -Path $root)) {
            if (-not $id) { continue }
            foreach ($kind in 'InprocServer32', 'LocalServer32') {
                $command = [string](Get-PHRegistryData -Hive HKU -Path "$root\$id\$kind" -Name '')
                if (-not $command) { continue }
                $system = [string](Get-PHRegistryData -Hive HKLM -Path "SOFTWARE\Classes\CLSID\$id\$kind" -Name '')
                if (-not $system) { continue }
                if ((Expand-PHPath $system).Trim('"') -eq (Expand-PHPath -Text $command -ProfilePath $user.Folder).Trim('"')) { continue }
                # A newer copy of the same file, as Python installs, is less odd than a different file. The signature still counts.
                $weight = 30
                if ((Get-PHLeaf $system).Trim('"') -eq (Get-PHLeaf $command).Trim('"')) { $weight = 15 }
                New-PHEntry -Category ComHijack -Name $id -Location "HKU\$root\$id\$kind" -Command $command -User $user.Name -ProfilePath $user.Folder -Note "System-wide value: $system" -Unusual 'This replaces a system component for one user.' -Weight $weight -Dll:($kind -eq 'InprocServer32')
            }
        }
    }
}

function Get-PHPowerShellProfile {
    $files = @()
    $programFiles = $env:ProgramFiles
    if (-not $programFiles) { $programFiles = 'C:\Program Files' }
    foreach ($folder in "$(Get-PHWindowsDirectory)\System32\WindowsPowerShell\v1.0", "$programFiles\PowerShell\7") {
        foreach ($name in 'profile.ps1', 'Microsoft.PowerShell_profile.ps1') { $files += [pscustomobject]@{ Path = "$folder\$name"; User = 'All users' } }
    }
    foreach ($user in @(Get-PHUserHive)) {
        if (-not $user.Folder) { continue }
        $documents = Expand-PHPath -Text ([string](Get-PHRegistryData -Hive HKU -Path "$($user.Sid)\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" -Name 'Personal')) -ProfilePath $user.Folder
        if (-not $documents) { $documents = "$($user.Folder)\Documents" }
        foreach ($folder in 'WindowsPowerShell', 'PowerShell') {
            foreach ($name in 'profile.ps1', 'Microsoft.PowerShell_profile.ps1') { $files += [pscustomobject]@{ Path = "$documents\$folder\$name"; User = $user.Name } }
        }
    }
    foreach ($file in $files) {
        if ((Get-PHFileState $file.Path) -ne 'Present') { continue }
        New-PHEntry -Category PsProfile -Name (Get-PHLeaf $file.Path) -Location ($file.Path -replace '\\[^\\]+$', '') -Command "`"$($file.Path)`"" -User $file.User
    }
}

$script:Collectors = @(
    @{ Title = 'Run keys'; Function = 'Get-PHRunKey' }
    @{ Title = 'Startup folders'; Function = 'Get-PHStartupFolder' }
    @{ Title = 'Winlogon'; Function = 'Get-PHWinlogon' }
    @{ Title = 'Logon scripts, screensavers, AutoRun'; Function = 'Get-PHUserTrigger' }
    @{ Title = 'Active Setup'; Function = 'Get-PHActiveSetup' }
    @{ Title = 'Services and drivers'; Function = 'Get-PHService' }
    @{ Title = 'Boot, LSA, print and time DLLs'; Function = 'Get-PHBootAndLsa' }
    @{ Title = 'Scheduled tasks'; Function = 'Get-PHTask' }
    @{ Title = 'Hidden scheduled tasks'; Function = 'Get-PHHiddenTask' }
    @{ Title = 'WMI subscriptions'; Function = 'Get-PHWmiSubscription' }
    @{ Title = 'BITS jobs'; Function = 'Get-PHBitsCommand' }
    @{ Title = 'Program launch hijacks'; Function = 'Get-PHAppHijack' }
    @{ Title = 'Per-user COM overrides'; Function = 'Get-PHComOverride' }
    @{ Title = 'PowerShell profiles'; Function = 'Get-PHPowerShellProfile' }
    @{ Title = 'Old and hidden start values'; Function = 'Get-PHOldStartValue' }
    @{ Title = 'Sign-in and password DLLs'; Function = 'Get-PHSignInDll' }
    @{ Title = 'AMSI providers'; Function = 'Get-PHAmsiProvider' }
    @{ Title = 'Crash and hang debuggers'; Function = 'Get-PHCrashHandler' }
    @{ Title = '.NET hooks'; Function = 'Get-PHDotNetHook' }
    @{ Title = 'System DLL hooks'; Function = 'Get-PHDllHook' }
    @{ Title = 'Print processors'; Function = 'Get-PHPrintProcessor' }
    @{ Title = 'Group Policy scripts'; Function = 'Get-PHPolicyScript' }
    @{ Title = 'Office add-ins and startup files'; Function = 'Get-PHOffice' }
    @{ Title = 'Browser extensions added from outside'; Function = 'Get-PHBrowserExtension' }
    @{ Title = 'File type hijacks'; Function = 'Get-PHFileTypeHijack' }
    @{ Title = 'Windows maintenance commands'; Function = 'Get-PHWindowsTool' }
    @{ Title = 'Remote Desktop programs'; Function = 'Get-PHRemoteDesktopProgram' }
    @{ Title = 'Compatibility fixes'; Function = 'Get-PHAppShim' }
    @{ Title = 'Installed programs: Modify buttons'; Function = 'Get-PHModifyButton' }
    @{ Title = 'Right-click add-ons and trust checks'; Function = 'Get-PHShellAddOn' }
    @{ Title = 'Planted files'; Function = 'Get-PHPlantedDll' }
    @{ Title = 'Tampered shortcuts'; Function = 'Get-PHShortcutHijack' }
    @{ Title = 'SSH keys and hidden accounts'; Function = 'Get-PHWayBackIn' }
    @{ Title = 'Known bad drivers'; Function = 'Get-PHKnownBadDriver' }
)
