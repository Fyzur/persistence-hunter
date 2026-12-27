# Runs every collector against a simulated Windows PC, so these tests work on any system.
# Pester needs the module once to list the tests and again to run them.
BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../src/PersistenceHunter.psd1') -Force }
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../src/PersistenceHunter.psd1') -Force
    $script:savedRoot = $env:SystemRoot
    $env:SystemRoot = 'C:\Windows'
}
AfterAll { $env:SystemRoot = $script:savedRoot; Remove-Module PersistenceHunter -Force }

InModuleScope PersistenceHunter {
    Describe 'Collectors' {
        BeforeAll {
            $sid = 'S-1-5-21-1-2-3-1001'
            $entra = 'S-1-12-1-11-22-33-44'
            $nt = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
            $ccs = 'HKLM\SYSTEM\CurrentControlSet'
            $run = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
            $script:reg = @{
                "$nt\ProfileList\$sid"                                 = @{ ProfileImagePath = 'C:\Users\sam' }
                "$nt\ProfileList\$entra"                               = @{ ProfileImagePath = 'C:\Users\alex' }
                "HKLM\$run"                                            = @{ Good = 'C:\Program Files\Good\good.exe' }
                "HKLM\$run|32"                                         = @{ Old32 = 'C:\Old\old.exe' }
                "HKU\$sid\$run"                                        = @{ Chat = '%LOCALAPPDATA%\Chat\chat.exe --hidden' }
                "HKU\$entra\$run"                                      = @{ EntraApp = 'C:\App\a.exe' }
                "$nt\Winlogon"                                         = @{ Shell = 'explorer.exe'; Userinit = 'C:\Windows\system32\userinit.exe,C:\bad\x.exe,' }
                "HKU\$sid\Environment"                                 = @{ UserInitMprLogonScript = 'C:\bad\logon.bat' }
                "HKU\$sid\Control Panel\Desktop"                       = @{ 'SCRNSAVE.EXE' = 'C:\bad\s.scr' }
                "HKU\$sid\SOFTWARE\Microsoft\Command Processor"        = @{ AutoRun = 'C:\bad\auto.cmd' }
                'HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{A}' = @{ StubPath = 'C:\bad\stub.exe' }
                "$ccs\Services\AutoSvc"                                = @{ Type = 16; Start = 2; ImagePath = 'C:\Program Files\Svc\svc.exe'; ObjectName = 'LocalSystem'; DisplayName = 'Auto Service' }
                "$ccs\Services\ManualSvc"                              = @{ Type = 16; Start = 3; ImagePath = 'C:\m.exe' }
                "$ccs\Services\Hosted"                                 = @{ Type = 32; Start = 2; ImagePath = '%SystemRoot%\System32\svchost.exe -k netsvcs' }
                "$ccs\Services\Hosted\Parameters"                      = @{ ServiceDll = 'C:\bad\hosted.dll' }
                "$ccs\Services\Recover"                                = @{ Type = 16; Start = 3; ImagePath = 'C:\r.exe'; FailureCommand = 'C:\bad\fail.exe' }
                "$ccs\Services\Drv"                                    = @{ Type = 1; Start = 1 }
                "$ccs\Services\NoType"                                 = @{ Start = 2 }
                "$ccs\Control\Session Manager"                         = @{ BootExecute = @('autocheck autochk *', 'evilnative') }
                "$ccs\Control\Session Manager\AppCertDlls"             = @{ X = 'C:\bad\cert.dll' }
                "$ccs\Control\Lsa"                                     = @{ 'Authentication Packages' = @('msv1_0'); 'Notification Packages' = @('scecli', 'evilpw'); 'Security Packages' = @('""') }
                "$ccs\Control\Print\Monitors\Local Port"               = @{ Driver = 'localspl.dll' }
                "$ccs\Services\W32Time\TimeProviders\NtpClient"        = @{ DllName = 'C:\Windows\System32\w32time.dll' }
                "$nt\Image File Execution Options\sethc.exe"           = @{ Debugger = 'cmd.exe' }
                "$nt\Image File Execution Options\notepad.exe"         = @{ Debugger = 'C:\bad\n.exe'; UseLargePages = 1 }
                "$nt\SilentProcessExit\calc.exe"                       = @{ MonitorProcess = 'C:\bad\m.exe' }
                "$nt\Windows"                                          = @{ AppInit_DLLs = 'C:\bad\i.dll'; LoadAppInit_DLLs = 1 }
                'HKLM\SOFTWARE\Microsoft\NetSh'                        = @{ evil = 'C:\bad\netsh.dll' }
                "HKU\${sid}_Classes\CLSID\{C1}\InprocServer32"         = @{ '' = 'C:\bad\com.dll' }
                'HKLM\SOFTWARE\Classes\CLSID\{C1}\InprocServer32'      = @{ '' = 'C:\Windows\System32\real.dll' }
                "HKU\${sid}_Classes\CLSID\{C2}\InprocServer32"         = @{ '' = 'C:\only\user.dll' }
                'HKLM\SOFTWARE\Classes\CLSID\{T1}\InprocServer32'      = @{ '' = 'C:\Windows\System32\taskcom.dll' }
                "$nt\Schedule\TaskCache\Tree\Folder\Visible"           = @{ Id = '{1}'; SD = 'x' }
                "$nt\Schedule\TaskCache\Tree\Folder\Ghost"             = @{ Id = '{2}' }
                "HKU\S-1-5-18\$run"                                    = @{ Sys = 'C:\sys.exe' }
                "HKU\.DEFAULT\$run"                                    = @{ Skip = 'C:\skip.exe' }
            }
            function Find-Key($Hive, $Path, $View) {
                $full = "$Hive\$Path"
                if ($View -eq 32) { return $script:reg.Keys | Where-Object { $_ -eq "$full|32" } }
                return $script:reg.Keys | Where-Object { $_ -eq $full }
            }
            Mock Get-PHRegistryValue {
                $key = Find-Key $Hive $Path $View
                if ($key) { foreach ($n in $script:reg[$key].Keys) { [pscustomobject]@{ Name = $n; Value = $script:reg[$key][$n] } } }
            }
            Mock Get-PHRegistrySubKey {
                if ($View -eq 32) { return }
                $prefix = "$Hive\"
                if ($Path) { $prefix = "$Hive\$Path\" }
                $script:reg.Keys | Where-Object { $_ -notlike '*|32' -and $_.StartsWith($prefix, 'OrdinalIgnoreCase') } | ForEach-Object { ($_.Substring($prefix.Length) -split '\\')[0] } | Sort-Object -Unique
            }
            Mock Get-PHFileState { 'Missing' }
        }

        It 'finds users, including Entra ID accounts, and skips .DEFAULT' {
            @(Get-PHUserHive | ForEach-Object Name | Sort-Object) -join ',' | Should -Be 'alex,sam,SYSTEM'
        }
        It 'reads run keys for the machine, 32-bit programs and every user' {
            $names = @(Get-PHRunKey | ForEach-Object Name)
            foreach ($n in 'Good', 'Old32', 'Chat', 'EntraApp', 'Sys') { $names | Should -Contain $n }
            $names | Should -Not -Contain 'Skip'
        }
        It 'uses the owner profile for a user entry' {
            $entry = Get-PHRunKey | Where-Object Name -EQ 'Chat'
            (Resolve-PHCommand -Command $entry.Command -ProfilePath $entry.ProfilePath).Expanded | Should -Be 'C:\Users\sam\AppData\Local\Chat\chat.exe --hidden'
        }
        It 'accepts default Winlogon values and flags an added program' {
            $found = @(Get-PHWinlogon)
            $found.Count | Should -Be 3
            @($found | Where-Object Unusual).Command | Should -Be 'C:\bad\x.exe'
        }
        It 'finds logon scripts, screensavers and AutoRun' {
            @(Get-PHUserTrigger | ForEach-Object Category | Sort-Object) -join ',' | Should -Be 'CmdAutoRun,LogonScript,Screensaver'
        }
        It 'finds Active Setup commands' { @(Get-PHActiveSetup)[0].Command | Should -Be 'C:\bad\stub.exe' }
        It 'reads automatic services, hosted DLLs, recovery commands and drivers' {
            $found = @(Get-PHService)
            ($found | Where-Object Name -EQ 'Hosted').Command | Should -Be 'C:\bad\hosted.dll'
            ($found | Where-Object Name -EQ 'Recover').Category | Should -Be 'ServiceRecovery'
            ($found | Where-Object Name -EQ 'Drv').Command | Should -Be '\SystemRoot\System32\drivers\Drv.sys'
            $found.Name | Should -Contain 'AutoSvc'
            $found.Name | Should -Not -Contain 'ManualSvc'
        }
        It 'flags only non-default boot commands and LSA packages' {
            $found = @(Get-PHBootAndLsa)
            @($found | Where-Object Unusual | ForEach-Object Command | Sort-Object) -join ',' | Should -Be 'evilnative,evilpw'
            $found.Category | Should -Contain 'PrintMonitor'
            $found.Category | Should -Contain 'TimeProvider'
        }
        It 'finds launch hijacks and rates lock screen ones highest' {
            $found = @(Get-PHAppHijack)
            ($found | Where-Object Name -Like 'sethc.exe*').Weight | Should -Be 80
            ($found | Where-Object Name -Like 'notepad.exe*').Weight | Should -Be 45
            foreach ($c in 'AppInit', 'AppCert', 'NetshHelper') { $found.Category | Should -Contain $c }
            $found.Name | Should -Contain 'calc.exe > MonitorProcess'
        }
        It 'recognises cmd.exe renamed to an accessibility tool' {
            Mock Get-PHFileState { 'Present' } -ParameterFilter { $Path -like '*\sethc.exe' }
            Mock Get-PHCachedFact { [pscustomobject]@{ OriginalName = 'Cmd.Exe.MUI' } }
            (Get-PHAppHijack | Where-Object Category -EQ 'Accessibility').Weight | Should -Be 90
        }
        It 'reports COM overrides only when they replace a system component' {
            @(Get-PHComOverride | ForEach-Object Name) -join ',' | Should -Be '{C1}'
        }
        It 'finds a task hidden by removing its security descriptor' {
            @(Get-PHHiddenTask | ForEach-Object Name) -join ',' | Should -Be 'Ghost'
        }
        It 'reads scheduled tasks with several actions and COM handlers' {
            Mock Get-PHScheduledTask {
                [pscustomobject]@{
                    TaskName = 'T'; TaskPath = '\'; State = 'Disabled'; Author = 'me'
                    Principal = [pscustomobject]@{ UserId = 'SYSTEM'; GroupId = ''; RunLevel = 'Highest' }
                    Actions = @([pscustomobject]@{ Execute = 'C:\My Tools\t.exe'; Arguments = '-x' }, [pscustomobject]@{ ClassId = '{T1}'; Data = '' })
                }
            }
            $found = @(Get-PHTask)
            $found[0].Command | Should -Be '"C:\My Tools\t.exe" -x'
            $found[1].Command | Should -Be 'C:\Windows\System32\taskcom.dll'
            $found[0].Note | Should -Match 'Disabled'
        }
        It 'joins WMI consumers to their triggers' {
            Mock Get-PHWmiInstance {
                if ($Namespace -ne 'root\subscription') { return }
                switch ($ClassName) {
                    '__EventFilter' { [pscustomobject]@{ Name = 'F'; Query = 'SELECT 1' } }
                    '__FilterToConsumerBinding' { [pscustomobject]@{ Filter = [pscustomobject]@{ Name = 'F' }; Consumer = [pscustomobject]@{ Name = 'C' } } }
                    'CommandLineEventConsumer' { [pscustomobject]@{ Name = 'C'; CommandLineTemplate = 'C:\bad\w.exe'; ExecutablePath = '' } }
                    'ActiveScriptEventConsumer' { [pscustomobject]@{ Name = 'S'; ScriptFileName = ''; ScriptingEngine = 'VBScript'; ScriptText = 'x=1' } }
                }
            }
            $found = @(Get-PHWmiSubscription)
            $found[0].Note | Should -Be 'Trigger: SELECT 1'
            $found[1].Command | Should -Be '[inline VBScript] x=1'
            $found[1].Note | Should -Match 'inactive'
        }
        It 'reports BITS jobs only when they run a command' {
            Mock Test-PHIsAdmin { $true }
            Mock Get-PHBitsJob { [pscustomobject]@{ JobId = 1; DisplayName = 'A'; NotifyCmdLine = @('C:\bad\b.exe', '-x'); OwnerAccount = 'sam' }; [pscustomobject]@{ JobId = 2; DisplayName = 'B'; NotifyCmdLine = $null; OwnerAccount = 'sam' } }
            @(Get-PHBitsCommand | ForEach-Object Command) -join ';' | Should -Be 'C:\bad\b.exe -x'
        }
        It 'reads Startup folders and resolves shortcuts' {
            Mock Get-PHFolderFile { if ($Path -like 'C:\Users\sam\*') { "$Path\a.lnk"; "$Path\desktop.ini"; "$Path\b.vbs" } }
            Mock Get-PHShortcut { [pscustomobject]@{ Target = 'C:\x\y.exe'; Arguments = '-q' } }
            $found = @(Get-PHStartupFolder)
            $found.Count | Should -Be 2
            $found[0].Command | Should -Be '"C:\x\y.exe" -q'
        }
        It 'finds PowerShell profiles' {
            Mock Get-PHFileState { 'Present' } -ParameterFilter { $Path -eq 'C:\Users\sam\Documents\PowerShell\profile.ps1' }
            @(Get-PHPowerShellProfile).User | Should -Be 'sam'
        }
        It 'registers every collector and uses only known categories' {
            foreach ($c in $script:Collectors) { Get-Command $c.Function -ErrorAction Stop | Should -Not -BeNullOrEmpty }
            foreach ($c in $script:Categories.Values) { $c.Stage | Should -BeIn 'Boot', 'SignIn', 'Event', 'App'; $c.Technique | Should -Match '^T\d{4}(\.\d{3})?$'; $c.Check | Should -Not -BeNullOrEmpty }
        }
    }
}
