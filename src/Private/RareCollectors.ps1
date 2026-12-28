# Less common autostart places. Most are empty or hold only signed Windows files on a healthy PC.
# Collectors.ps1 has the everyday ones and the list that registers both.

function Get-PHScope {
    # The machine and every signed-in user, so one loop can read the same setting for all of them.
    [pscustomobject]@{ Hive = 'HKLM'; Prefix = ''; User = 'All users'; Folder = '' }
    foreach ($user in @(Get-PHUserHive)) { [pscustomobject]@{ Hive = 'HKU'; Prefix = "$($user.Sid)\"; User = $user.Name; Folder = $user.Folder } }
}

function Get-PHClassFile {
    # The file behind a COM class id, from the machine-wide list.
    param([string]$ClassId, [int]$View = 64)
    foreach ($kind in 'InprocServer32', 'LocalServer32') {
        $file = [string](Get-PHRegistryData -Hive HKLM -Path "SOFTWARE\Classes\CLSID\$ClassId\$kind" -Name '' -View $View)
        if ($file) { return $file }
    }
    return ''
}

function Get-PHOldStartValue {
    # Load and Run come from the old win.ini file. Windows still honours them. The policy shell replaces the desktop.
    foreach ($scope in @(Get-PHScope)) {
        $path = "$($scope.Prefix)SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
        foreach ($name in 'Load', 'Run') {
            $value = [string](Get-PHRegistryData -Hive $scope.Hive -Path $path -Name $name)
            if ($value.Trim()) { New-PHEntry -Category RunKey -Name $name -Location "$($scope.Hive)\$path" -Command $value -User $scope.User -ProfilePath $scope.Folder -Unusual 'Uses an old start setting that is empty on modern PCs and easy to overlook.' -Weight 40 }
        }
        $path = "$($scope.Prefix)SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        $value = [string](Get-PHRegistryData -Hive $scope.Hive -Path $path -Name 'Shell')
        if ($value -and $value -ne 'explorer.exe') { New-PHEntry -Category Winlogon -Name 'Policy shell' -Location "$($scope.Hive)\$path" -Command $value -User $scope.User -ProfilePath $scope.Folder -Unusual 'A policy replaces the normal Windows desktop with this program.' -Weight 50 }
    }
    $path = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $value = [string](Get-PHRegistryData -Hive HKLM -Path $path -Name 'mpnotify')
    if ($value) { New-PHEntry -Category Winlogon -Name 'mpnotify' -Location "HKLM\$path" -Command $value -User 'All users' -Unusual 'This setting is not present on a normal PC and runs a program at sign-in.' -Weight 50 }
    $path = 'SYSTEM\CurrentControlSet\Control\BootVerificationProgram'
    $value = [string](Get-PHRegistryData -Hive HKLM -Path $path -Name 'ImagePath')
    if ($value) { New-PHEntry -Category BootExecute -Name 'BootVerificationProgram' -Location "HKLM\$path" -Command $value -User 'SYSTEM' -Unusual 'A boot verification program is set, which is not normal on a modern PC.' -Weight 50 }
}

function Get-PHSignInDll {
    $services = 'SYSTEM\CurrentControlSet\Services'
    $known = 'RDPNP', 'LanmanWorkstation', 'webclient', 'P9NP'
    $order = [string](Get-PHRegistryData -Hive HKLM -Path 'SYSTEM\CurrentControlSet\Control\NetworkProvider\Order' -Name 'ProviderOrder')
    foreach ($name in @($order -split ',')) {
        $name = $name.Trim()
        if (-not $name) { continue }
        $file = [string](Get-PHRegistryData -Hive HKLM -Path "$services\$name\NetworkProvider" -Name 'ProviderPath')
        if (-not $file) { continue }
        $unusual = ''; $weight = 0
        if ($name -notin $known) { $unusual = 'This network provider does not ship with Windows and can receive your password when you sign in.'; $weight = 20 }
        New-PHEntry -Category SignInDll -Name "$name (network provider)" -Location "HKLM\$services\$name\NetworkProvider" -Command $file -User 'SYSTEM' -Unusual $unusual -Weight $weight -Dll
    }
    $root = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication'
    foreach ($kind in 'Credential Providers', 'Credential Provider Filters') {
        foreach ($id in @(Get-PHRegistrySubKey -Hive HKLM -Path "$root\$kind")) {
            if (-not $id) { continue }
            $file = Get-PHClassFile $id
            if (-not $file) { continue }
            $name = [string](Get-PHRegistryData -Hive HKLM -Path "$root\$kind\$id" -Name '')
            if (-not $name) { $name = $id }
            New-PHEntry -Category SignInDll -Name $name -Location "HKLM\$root\$kind\$id" -Command $file -User 'SYSTEM' -Note $kind -Dll
        }
    }
}

function Get-PHAmsiProvider {
    foreach ($view in 64, 32) {
        foreach ($id in @(Get-PHRegistrySubKey -Hive HKLM -Path 'SOFTWARE\Microsoft\AMSI\Providers' -View $view)) {
            if (-not $id) { continue }
            $file = Get-PHClassFile $id -View $view
            if ($file) { New-PHEntry -Category AmsiProvider -Name "$id ($view-bit)" -Location 'HKLM\SOFTWARE\Microsoft\AMSI\Providers' -Command $file -User 'All users' -Dll }
        }
    }
}

function Get-PHCrashHandler {
    $places = @(
        @('SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug', 'Debugger', 'Runs when a program crashes.'),
        @('SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug', 'ProtectedDebugger', 'Runs when a protected program crashes.'),
        @('SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs', 'Debugger', 'Runs when a program stops responding.')
    )
    foreach ($view in 64, 32) {
        foreach ($place in $places) {
            $value = [string](Get-PHRegistryData -Hive HKLM -Path $place[0] -Name $place[1] -View $view)
            if ($value -match '\w') { New-PHEntry -Category CrashHandler -Name "$(Get-PHLeaf $place[0]) $($place[1]) ($view-bit)" -Location "HKLM\$($place[0])" -Command $value -User 'All users' -Unusual $place[2] -Weight 10 }
        }
    }
}

function Get-PHDotNetHook {
    foreach ($scope in @(Get-PHScope)) {
        $path = "$($scope.Prefix)Environment"
        if ($scope.Hive -eq 'HKLM') { $path = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment' }
        $values = @{}
        foreach ($item in @(Get-PHRegistryValue -Hive $scope.Hive -Path $path)) { if ($null -ne $item) { $values[$item.Name] = [string]$item.Value } }
        foreach ($name in 'DOTNET_STARTUP_HOOKS', 'APPDOMAIN_MANAGER_ASM', 'COR_PROFILER', 'COR_PROFILER_PATH', 'COR_PROFILER_PATH_32', 'COR_PROFILER_PATH_64', 'CORECLR_PROFILER', 'CORECLR_PROFILER_PATH', 'CORECLR_PROFILER_PATH_32', 'CORECLR_PROFILER_PATH_64') {
            if (-not $values.ContainsKey($name) -or -not $values[$name]) { continue }
            $command = $values[$name]; $note = ''
            if ($name -like '*_PROFILER') {
                # Only a class id. The *_PATH values are listed separately.
                if (@($values.Keys | Where-Object { $_ -like "${name}_PATH*" }).Count -gt 0) { continue }
                $note = "Class: $command"
                $command = Get-PHClassFile $command
            }
            New-PHEntry -Category DotNetHook -Name $name -Location "$($scope.Hive)\$path" -Command $command -User $scope.User -ProfilePath $scope.Folder -Note $note -Unusual 'This setting loads extra code into every .NET program.' -Weight 35 -Dll
        }
    }
}

function Get-PHDllHook {
    # Single settings that make a Windows component load a DLL. Weight applies when the value is normally absent.
    $absent = 'Windows does not normally have this setting. It makes a system component load this DLL.'
    $places = @(
        @('SYSTEM\CurrentControlSet\Services\WinSock2\Parameters', 'AutodialDLL', 0),
        @('SYSTEM\CurrentControlSet\Services\DNS\Parameters', 'ServerLevelPluginDll', 45),
        @('SYSTEM\CurrentControlSet\Control\LsaExtensionConfig\LsaSrv', 'Extensions', 0)
    )
    foreach ($place in $places) {
        foreach ($file in @(Get-PHRegistryData -Hive HKLM -Path $place[0] -Name $place[1])) {
            if (-not [string]$file) { continue }
            $unusual = ''
            if ($place[2] -gt 0) { $unusual = $absent }
            New-PHEntry -Category DllHook -Name $place[1] -Location "HKLM\$($place[0])" -Command ([string]$file) -User 'SYSTEM' -Unusual $unusual -Weight $place[2] -Dll
        }
    }
    $language = 'SYSTEM\CurrentControlSet\Control\ContentIndex\Language'
    foreach ($id in @(Get-PHRegistrySubKey -Hive HKLM -Path $language)) {
        if (-not $id) { continue }
        foreach ($name in 'DLLOverridePath', 'WBDLLPathOverride', 'StemmerDLLPathOverride') {
            $file = [string](Get-PHRegistryData -Hive HKLM -Path "$language\$id" -Name $name)
            if ($file) { New-PHEntry -Category DllHook -Name "$id > $name" -Location "HKLM\$language\$id" -Command $file -User 'SYSTEM' -Unusual $absent -Weight 45 -Dll }
        }
    }
    foreach ($user in @(Get-PHUserHive)) {
        $path = "$($user.Sid)\SOFTWARE\Microsoft\HtmlHelp Author"
        $file = [string](Get-PHRegistryData -Hive HKU -Path $path -Name 'location')
        if ($file) { New-PHEntry -Category DllHook -Name 'HtmlHelp Author' -Location "HKU\$path" -Command $file -User $user.Name -ProfilePath $user.Folder -Unusual 'Opening any Windows help file loads this DLL.' -Weight 45 -Dll }
    }
    $policy = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions'
    foreach ($id in @(Get-PHRegistrySubKey -Hive HKLM -Path $policy)) {
        if (-not $id) { continue }
        $file = [string](Get-PHRegistryData -Hive HKLM -Path "$policy\$id" -Name 'DllName')
        $name = [string](Get-PHRegistryData -Hive HKLM -Path "$policy\$id" -Name '')
        if (-not $name) { $name = $id }
        if ($file) { New-PHEntry -Category DllHook -Name "$name (Group Policy extension)" -Location "HKLM\$policy\$id" -Command $file -User 'SYSTEM' -Dll }
    }
}

function Get-PHPrintProcessor {
    $environments = 'SYSTEM\CurrentControlSet\Control\Print\Environments'
    foreach ($environment in @(Get-PHRegistrySubKey -Hive HKLM -Path $environments)) {
        if (-not $environment) { continue }
        $folder = [string](Get-PHRegistryData -Hive HKLM -Path "$environments\$environment" -Name 'Directory')
        foreach ($name in @(Get-PHRegistrySubKey -Hive HKLM -Path "$environments\$environment\Print Processors")) {
            if (-not $name) { continue }
            $file = [string](Get-PHRegistryData -Hive HKLM -Path "$environments\$environment\Print Processors\$name" -Name 'Driver')
            if (-not $file) { continue }
            if ($file -notmatch '[\\/]' -and $folder) { $file = "$(Get-PHWindowsDirectory)\System32\spool\prtprocs\$folder\$file" }
            New-PHEntry -Category PrintProcessor -Name "$name ($environment)" -Location "HKLM\$environments\$environment\Print Processors\$name" -Command $file -User 'SYSTEM' -Dll
        }
    }
}

function Get-PHPolicyScript {
    $root = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts'
    foreach ($scope in @(Get-PHScope)) {
        $events = 'Startup', 'Shutdown'
        if ($scope.Hive -eq 'HKU') { $events = 'Logon', 'Logoff' }
        foreach ($when in $events) {
            foreach ($policy in @(Get-PHRegistrySubKey -Hive $scope.Hive -Path "$($scope.Prefix)$root\$when")) {
                if (-not $policy) { continue }
                $path = "$($scope.Prefix)$root\$when\$policy"
                $folder = [string](Get-PHRegistryData -Hive $scope.Hive -Path $path -Name 'FileSysPath')
                foreach ($number in @(Get-PHRegistrySubKey -Hive $scope.Hive -Path $path)) {
                    if (-not $number) { continue }
                    $script = ([string](Get-PHRegistryData -Hive $scope.Hive -Path "$path\$number" -Name 'Script')).Trim('"')
                    if (-not $script) { continue }
                    if ($script -notmatch '[\\/]' -and $folder) { $script = "$folder\Scripts\$when\$script" }
                    $options = [string](Get-PHRegistryData -Hive $scope.Hive -Path "$path\$number" -Name 'Parameters')
                    New-PHEntry -Category PolicyScript -Name "$when script: $(Get-PHLeaf $script)" -Location "$($scope.Hive)\$path\$number" -Command "`"$script`" $options".Trim() -User $scope.User -ProfilePath $scope.Folder -Unusual 'Group Policy is set to run a script.' -Weight 10
                }
            }
        }
    }
}

function Get-PHOffice {
    foreach ($scope in @(Get-PHScope)) {
        foreach ($view in 64, 32) {
            if ($scope.Hive -eq 'HKU' -and $view -eq 32) { continue }
            $path = "$($scope.Prefix)SOFTWARE\Microsoft\Office Test\Special\Perf"
            $file = [string](Get-PHRegistryData -Hive $scope.Hive -Path $path -Name '' -View $view)
            if ($file) { New-PHEntry -Category Office -Name "Office Test ($view-bit)" -Location "$($scope.Hive)\$path" -Command $file -User $scope.User -ProfilePath $scope.Folder -Unusual 'A leftover test setting loads this DLL into every Office program. It should not exist.' -Weight 60 -Dll }
            foreach ($app in 'Word', 'Excel', 'PowerPoint', 'Outlook', 'Access') {
                $path = "$($scope.Prefix)SOFTWARE\Microsoft\Office\$app\Addins"
                foreach ($id in @(Get-PHRegistrySubKey -Hive $scope.Hive -Path $path -View $view)) {
                    if (-not $id) { continue }
                    $file = [string](Get-PHRegistryData -Hive $scope.Hive -Path "$path\$id" -Name 'Manifest' -View $view)
                    $file = $file -replace '\|vstolocal$', '' -replace '^file:///', '' -replace '/', '\'
                    if (-not $file) {
                        $class = ''
                        if ($scope.Hive -eq 'HKU') { $class = [string](Get-PHRegistryData -Hive HKU -Path "$($scope.Prefix.TrimEnd('\'))_Classes\$id\CLSID" -Name '') }
                        if ($class) { $file = [string](Get-PHRegistryData -Hive HKU -Path "$($scope.Prefix.TrimEnd('\'))_Classes\CLSID\$class\InprocServer32" -Name '') }
                        else { $class = [string](Get-PHRegistryData -Hive HKLM -Path "SOFTWARE\Classes\$id\CLSID" -Name '' -View $view) }
                        if ($class -and -not $file) { $file = Get-PHClassFile $class -View $view }
                    }
                    $note = ''
                    if ([string](Get-PHRegistryData -Hive $scope.Hive -Path "$path\$id" -Name 'LoadBehavior' -View $view) -notin @('3', '9', '16')) { $note = 'Not set to load when the program opens.' }
                    New-PHEntry -Category Office -Name "$app add-in: $id" -Location "$($scope.Hive)\$path\$id" -Command $file -User $scope.User -ProfilePath $scope.Folder -Note $note -Dll
                }
            }
        }
        if ($scope.Hive -ne 'HKU') { continue }
        foreach ($version in '14.0', '15.0', '16.0') {
            $path = "$($scope.Prefix)SOFTWARE\Microsoft\Office\$version\Outlook\WebView"
            foreach ($folder in @(Get-PHRegistrySubKey -Hive HKU -Path $path)) {
                if (-not $folder) { continue }
                $url = [string](Get-PHRegistryData -Hive HKU -Path "$path\$folder" -Name 'URL')
                if ($url) { New-PHEntry -Category Office -Name "Outlook home page: $folder" -Location "HKU\$path\$folder" -Command $url -User $scope.User -Unusual 'Opening this Outlook folder loads a web page that can run code.' -Weight 50 }
            }
        }
        if (-not $scope.Folder) { continue }
        foreach ($folder in 'Word\STARTUP', 'Excel\XLSTART') {
            foreach ($file in @(Get-PHFolderFile "$($scope.Folder)\AppData\Roaming\Microsoft\$folder")) {
                if (-not $file -or (Get-PHLeaf $file) -like '~$*') { continue }
                $unusual = 'A file is set to open with this Office program every time.'; $weight = 15
                if ((Get-PHLeaf $file) -eq 'PERSONAL.XLSB') { $unusual = ''; $weight = 0 }
                New-PHEntry -Category Office -Name (Get-PHLeaf $file) -Location "$($scope.Folder)\AppData\Roaming\Microsoft\$folder" -Command "`"$file`"" -User $scope.User -Unusual $unusual -Weight $weight -Note 'Loads every time the Office program opens.'
            }
        }
    }
}

function Get-PHBrowserExtension {
    # Extensions pushed in from outside the browser. Ones the user added in the browser are not listed.
    $stores = '^https://(clients2\.google\.com/service/update2/crx|edge\.microsoft\.com/extensionwebstorebase/v1/crx)'
    $browsers = @(@('Chrome', 'Google\Chrome'), @('Edge', 'Microsoft\Edge'), @('Brave', 'BraveSoftware\Brave'))
    foreach ($scope in @(Get-PHScope)) {
        foreach ($browser in $browsers) {
            $path = "$($scope.Prefix)SOFTWARE\Policies\$($browser[1])\ExtensionInstallForcelist"
            foreach ($item in @(Get-PHRegistryValue -Hive $scope.Hive -Path $path)) {
                if ($null -eq $item -or -not [string]$item.Value) { continue }
                $parts = @(([string]$item.Value) -split ';', 2)
                $unusual = 'A policy installs this extension and stops you removing it. Normal on a work PC, a warning sign on a home PC.'; $weight = 15
                if ($parts.Count -gt 1 -and $parts[1] -notmatch $stores) { $unusual = 'A policy installs this extension from outside the official store.'; $weight = 45 }
                New-PHEntry -Category BrowserExtension -Name "$($browser[0]) extension $($parts[0])" -Location "$($scope.Hive)\$path" -Command '' -User $scope.User -Note "Policy value: $($item.Value)" -Unusual $unusual -Weight $weight
            }
            foreach ($view in 64, 32) {
                if ($scope.Hive -eq 'HKU' -and $view -eq 32) { continue }
                $path = "$($scope.Prefix)SOFTWARE\$($browser[1])\Extensions"
                foreach ($id in @(Get-PHRegistrySubKey -Hive $scope.Hive -Path $path -View $view)) {
                    if (-not $id) { continue }
                    $file = [string](Get-PHRegistryData -Hive $scope.Hive -Path "$path\$id" -Name 'path' -View $view)
                    $unusual = 'Another program added this extension from the store.'; $weight = 5
                    if ($file) { $unusual = 'Another program added this extension from a file on this PC.'; $weight = 30 }
                    New-PHEntry -Category BrowserExtension -Name "$($browser[0]) extension $id" -Location "$($scope.Hive)\$path\$id" -Command $file -User $scope.User -ProfilePath $scope.Folder -Unusual $unusual -Weight $weight -Dll
                }
            }
        }
    }
}

function Get-PHFileTypeHijack {
    # What really happens when a file of this type is opened. Only values that differ from Windows are listed.
    $types = 'exefile', 'comfile', 'batfile', 'cmdfile', 'scrfile', 'htafile', 'vbsfile', 'jsfile', 'mscfile', 'ms-settings', 'Folder', 'Directory', 'Drive', 'CLSID\{645FF040-5081-101B-9F08-00AA002F954E}'
    foreach ($user in @(Get-PHUserHive)) {
        if ($user.Sid -eq 'S-1-5-18') { continue }
        foreach ($type in $types) {
            $path = "$($user.Sid)_Classes\$type\shell\open\command"
            $value = [string](Get-PHRegistryData -Hive HKU -Path $path -Name '')
            if (-not $value -or $value -eq '"%1" %*') { continue }
            New-PHEntry -Category FileTypeHijack -Name "$type for one user" -Location "HKU\$path" -Command $value -User $user.Name -ProfilePath $user.Folder -Unusual "For this user, opening $type items runs this instead of the Windows default." -Weight 60
        }
    }
    $expected = @{ exefile = '"%1" %*'; comfile = '"%1" %*'; batfile = '"%1" %*'; cmdfile = '"%1" %*'; scrfile = '"%1" /S'; 'CLSID\{645FF040-5081-101B-9F08-00AA002F954E}' = '' }
    foreach ($type in @($expected.Keys | Sort-Object)) {
        $path = "SOFTWARE\Classes\$type\shell\open\command"
        $value = [string](Get-PHRegistryData -Hive HKLM -Path $path -Name '')
        if (-not $value -or $value -eq $expected[$type]) { continue }
        New-PHEntry -Category FileTypeHijack -Name $type -Location "HKLM\$path" -Command $value -User 'All users' -Unusual "Opening $type items runs this instead of the Windows default." -Weight 60
    }
}

function Get-PHWindowsTool {
    $telemetry = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController'
    foreach ($id in @(Get-PHRegistrySubKey -Hive HKLM -Path $telemetry)) {
        if (-not $id) { continue }
        $command = [string](Get-PHRegistryData -Hive HKLM -Path "$telemetry\$id" -Name 'Command')
        if ($command) { New-PHEntry -Category WindowsTool -Name "Telemetry: $id" -Location "HKLM\$telemetry\$id" -Command $command -User 'SYSTEM' }
    }
    $tools = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer'
    foreach ($id in 'BackupPath', 'CleanupPath', 'DefragPath') {
        $command = [string](Get-PHRegistryData -Hive HKLM -Path "$tools\$id" -Name '')
        if ($command) { New-PHEntry -Category WindowsTool -Name $id -Location "HKLM\$tools\$id" -Command $command -User 'All users' }
    }
}

function Get-PHRemoteDesktopProgram {
    $places = @(@('SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp', 'InitialProgram', 45), @('SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd', 'StartupPrograms', 0))
    foreach ($place in $places) {
        foreach ($command in @(([string](Get-PHRegistryData -Hive HKLM -Path $place[0] -Name $place[1])) -split ',')) {
            if (-not $command.Trim()) { continue }
            $unusual = ''; $weight = $place[2]
            if ($weight -eq 0 -and $command.Trim() -notmatch '^rdpclip(\.exe)?$') { $weight = 45 }
            if ($weight -gt 0) { $unusual = 'This runs for everyone who connects with Remote Desktop.' }
            New-PHEntry -Category RemoteDesktop -Name $place[1] -Location "HKLM\$($place[0])" -Command $command.Trim() -User 'All users' -Unusual $unusual -Weight $weight
        }
    }
    foreach ($scope in @(Get-PHScope)) {
        $path = "$($scope.Prefix)SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
        $command = [string](Get-PHRegistryData -Hive $scope.Hive -Path $path -Name 'InitialProgram')
        if ($command) { New-PHEntry -Category RemoteDesktop -Name 'InitialProgram policy' -Location "$($scope.Hive)\$path" -Command $command -User $scope.User -ProfilePath $scope.Folder -Unusual 'This runs when someone connects with Remote Desktop.' -Weight 45 }
    }
}

function Get-PHAppShim {
    $path = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB'
    foreach ($id in @(Get-PHRegistrySubKey -Hive HKLM -Path $path)) {
        if (-not $id) { continue }
        $file = [string](Get-PHRegistryData -Hive HKLM -Path "$path\$id" -Name 'DatabasePath')
        $name = [string](Get-PHRegistryData -Hive HKLM -Path "$path\$id" -Name 'DatabaseDescription')
        if (-not $name) { $name = $id }
        if ($file) { New-PHEntry -Category AppShim -Name $name -Location "HKLM\$path\$id" -Command $file -User 'All users' -Unusual 'A custom compatibility fix is installed. It can change how a program runs or load a DLL into it.' -Weight 30 -Dll }
    }
}

function Get-PHModifyButton {
    # Malware can hide behind the Modify button in the list of installed programs. Normal installers are skipped.
    $path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    foreach ($scope in @(Get-PHScope)) {
        foreach ($view in 64, 32) {
            if ($scope.Hive -eq 'HKU' -and $view -eq 32) { continue }
            foreach ($id in @(Get-PHRegistrySubKey -Hive $scope.Hive -Path "$($scope.Prefix)$path" -View $view)) {
                if (-not $id) { continue }
                $command = [string](Get-PHRegistryData -Hive $scope.Hive -Path "$($scope.Prefix)$path\$id" -Name 'ModifyPath' -View $view)
                if (-not $command -or $command -match '(?i)^"?(?:[^"]*\\)?msiexec(\.exe)?\b' -or $command -match '(?i)^"?(?:[A-Z]:\\Program Files|%ProgramFiles|[A-Z]:\\ProgramData\\Package Cache\\)') { continue }
                $name = [string](Get-PHRegistryData -Hive $scope.Hive -Path "$($scope.Prefix)$path\$id" -Name 'DisplayName' -View $view)
                if (-not $name) { $name = $id }
                New-PHEntry -Category ModifyButton -Name $name -Location "$($scope.Hive)\$($scope.Prefix)$path\$id" -Command $command -User $scope.User -ProfilePath $scope.Folder
            }
        }
    }
}
