# The less common autostart places, checked against a simulated Windows PC.
BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../src/PersistenceHunter.psd1') -Force }
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../src/PersistenceHunter.psd1') -Force
    $script:savedRoot = $env:SystemRoot
    $env:SystemRoot = 'C:\Windows'
}
AfterAll { $env:SystemRoot = $script:savedRoot; Remove-Module PersistenceHunter -Force }

InModuleScope PersistenceHunter {
    Describe 'Rare collectors' {
        BeforeAll {
            $sid = 'S-1-5-21-1-2-3-1001'
            $nt = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
            $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'
            $ccs = 'HKLM\SYSTEM\CurrentControlSet'
            $dll = 'InprocServer32'
            $script:reg = @{
                "HKLM\$nt\ProfileList\$sid"                                    = @{ ProfileImagePath = 'C:\Users\sam' }
                "HKU\$sid\$nt\Windows"                                         = @{ Load = 'C:\bad\load.exe'; Run = ' ' }
                "HKU\$sid\$cv\Policies\System"                                 = @{ Shell = 'C:\bad\shell.exe' }
                "HKLM\$cv\Policies\System"                                     = @{ Shell = 'explorer.exe' }
                "HKLM\$nt\Winlogon"                                            = @{ mpnotify = 'C:\bad\mp.exe' }
                "$ccs\Control\BootVerificationProgram"                         = @{ ImagePath = 'C:\bad\boot.exe' }
                "$ccs\Control\NetworkProvider\Order"                           = @{ ProviderOrder = 'RDPNP,Spy' }
                "$ccs\Services\RDPNP\NetworkProvider"                          = @{ ProviderPath = '%SystemRoot%\System32\drprov.dll' }
                "$ccs\Services\Spy\NetworkProvider"                            = @{ ProviderPath = 'C:\bad\spy.dll' }
                "HKLM\$cv\Authentication\Credential Providers\{P}"             = @{ '' = 'My Provider' }
                "HKLM\SOFTWARE\Classes\CLSID\{P}\$dll"                         = @{ '' = 'C:\p.dll' }
                'HKLM\SOFTWARE\Microsoft\AMSI\Providers\{A}'                   = @{ '' = 'x' }
                "HKLM\SOFTWARE\Classes\CLSID\{A}\$dll"                         = @{ '' = 'C:\a.dll' }
                "HKLM\$nt\AeDebug"                                             = @{ Debugger = 'C:\dbg.exe -p %ld'; ProtectedDebugger = '-'; Auto = '1' }
                "$ccs\Control\Session Manager\Environment"                     = @{ DOTNET_STARTUP_HOOKS = 'C:\bad\hook.dll'; Path = 'C:\' }
                "HKU\$sid\Environment"                                         = @{ COR_PROFILER = '{X}'; COR_PROFILER_PATH = 'C:\bad\prof.dll' }
                "$ccs\Services\WinSock2\Parameters"                            = @{ AutodialDLL = 'rasadhlp.dll' }
                "$ccs\Services\DNS\Parameters"                                 = @{ ServerLevelPluginDll = 'C:\bad\dns.dll' }
                "$ccs\Control\ContentIndex\Language\Neutral"                   = @{ DLLOverridePath = 'C:\bad\nl.dll' }
                "HKLM\$nt\Winlogon\GPExtensions\{G}"                           = @{ '' = 'Policy'; DllName = 'gp.dll' }
                "$ccs\Control\Print\Environments\Windows x64"                  = @{ Directory = 'x64' }
                "$ccs\Control\Print\Environments\Windows x64\Print Processors\winprint" = @{ Driver = 'winprint.dll' }
                "HKLM\$cv\Group Policy\Scripts\Startup\0"                      = @{ FileSysPath = 'C:\GP\Machine' }
                "HKLM\$cv\Group Policy\Scripts\Startup\0\0"                    = @{ Script = 'go.ps1'; Parameters = '-x' }
                "HKU\$sid\SOFTWARE\Microsoft\Office Test\Special\Perf"         = @{ '' = 'C:\bad\office.dll' }
                "HKU\$sid\SOFTWARE\Microsoft\Office\Word\Addins\Tool.Add"      = @{ LoadBehavior = 3; Manifest = 'file:///C:/Apps/Tool/tool.vsto|vstolocal' }
                "HKLM\SOFTWARE\Microsoft\Office\Outlook\Addins\Com.Add"        = @{ LoadBehavior = 2 }
                'HKLM\SOFTWARE\Classes\Com.Add\CLSID'                          = @{ '' = '{O}' }
                "HKLM\SOFTWARE\Classes\CLSID\{O}\$dll"                         = @{ '' = 'C:\o.dll' }
                "HKU\$sid\SOFTWARE\Microsoft\Office\16.0\Outlook\WebView\Inbox" = @{ URL = 'https://bad.example/x' }
                'HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist' = @{ '1' = 'aaaa;https://clients2.google.com/service/update2/crx'; '2' = 'bbbb;https://bad.example/crx' }
                "HKU\$sid\SOFTWARE\Google\Chrome\Extensions\cccc"              = @{ path = 'C:\bad\e.crx' }
                "HKU\${sid}_Classes\mscfile\shell\open\command"                = @{ '' = 'C:\bad\m.exe' }
                "HKU\${sid}_Classes\batfile\shell\open\command"                = @{ '' = '"%1" %*' }
                'HKLM\SOFTWARE\Classes\exefile\shell\open\command'             = @{ '' = 'C:\bad\run.exe "%1" %*' }
                'HKLM\SOFTWARE\Classes\comfile\shell\open\command'             = @{ '' = '"%1" %*' }
                "HKLM\$nt\AppCompatFlags\TelemetryController\T"                = @{ Command = 'C:\bad\t.exe' }
                "HKLM\$cv\Explorer\MyComputer\CleanupPath"                     = @{ '' = '%SystemRoot%\System32\cleanmgr.exe /D %c' }
                "$ccs\Control\Terminal Server\Wds\rdpwd"                       = @{ StartupPrograms = 'rdpclip,C:\bad\r.exe' }
                "$ccs\Control\Terminal Server\WinStations\RDP-Tcp"             = @{ InitialProgram = '' }
                "HKLM\$nt\AppCompatFlags\InstalledSDB\{S}"                     = @{ DatabasePath = 'C:\s.sdb'; DatabaseDescription = 'Fix' }
                "HKU\$sid\$cv\Uninstall\Fake"                                  = @{ ModifyPath = 'C:\bad\mod.exe'; DisplayName = 'Fake App' }
                "HKLM\$cv\Uninstall\Real"                                      = @{ ModifyPath = 'MsiExec.exe /X{1}' }
                "HKLM\$cv\Uninstall\Real2"                                     = @{ ModifyPath = '"C:\Program Files\R\setup.exe" /m' }
                "$ccs\Services\Trig"                                           = @{ Type = 32; Start = 3; ImagePath = 'C:\trig.exe' }
                "$ccs\Services\Trig\TriggerInfo\0"                             = @{ Type = 1 }
                "$ccs\Services\Manual"                                         = @{ Type = 32; Start = 3; ImagePath = 'C:\manual.exe' }
                "HKU\$sid\Marker"                                              = @{ a = 1 }
            }
            Mock Get-PHRegistryValue {
                if ($View -eq 32) { return }
                $key = $script:reg.Keys | Where-Object { $_ -eq "$Hive\$Path" }
                if ($key) { foreach ($n in $script:reg[$key].Keys) { [pscustomobject]@{ Name = $n; Value = $script:reg[$key][$n] } } }
            }
            Mock Get-PHRegistrySubKey {
                if ($View -eq 32) { return }
                $prefix = "$Hive\"
                if ($Path) { $prefix = "$Hive\$Path\" }
                $script:reg.Keys | Where-Object { $_.StartsWith($prefix, 'OrdinalIgnoreCase') } | ForEach-Object { ($_.Substring($prefix.Length) -split '\\')[0] } | Sort-Object -Unique
            }
            Mock Get-PHFileState { 'Missing' }
            Mock Get-PHFolderFile { if ($Path -like '*\XLSTART') { "$Path\PERSONAL.XLSB"; "$Path\~`$PERSONAL.XLSB" } }
        }
        It 'finds old start values and ignores blank or default ones' {
            @(Get-PHOldStartValue | ForEach-Object Name | Sort-Object) -join ',' | Should -Be 'BootVerificationProgram,Load,mpnotify,Policy shell'
        }
        It 'flags network providers that do not ship with Windows' {
            $found = @(Get-PHSignInDll)
            $found.Count | Should -Be 3
            @($found | Where-Object Unusual).Command | Should -Be 'C:\bad\spy.dll'
        }
        It 'finds the file behind an AMSI provider' { @(Get-PHAmsiProvider).Command | Should -Be 'C:\a.dll' }
        It 'does not blame file types that cannot be signed' {
            Mock Get-PHFileState { 'Present' }
            Mock Get-PHCachedFact { [pscustomobject]@{ Signature = 'UnknownError'; Signer = ''; Sha256 = 'A'; Created = ''; Modified = ''; Company = ''; Description = ''; OriginalName = ''; Size = 1 } }
            (ConvertTo-PHFinding (New-PHEntry AppShim 'A' 'l' 'C:\Windows\AppPatch\x.sdb' -Unusual 'u' -Weight 30 -Dll)).Score | Should -Be 30
            (ConvertTo-PHFinding (New-PHEntry AppShim 'A' 'l' 'C:\Windows\AppPatch\x.dll' -Unusual 'u' -Weight 30 -Dll)).Score | Should -Be 55
        }
        It 'finds crash debuggers' { @(Get-PHCrashHandler).Command | Should -Be 'C:\dbg.exe -p %ld' }
        It 'finds .NET hooks and lists a profiler once' {
            @(Get-PHDotNetHook | ForEach-Object Command | Sort-Object) -join ',' | Should -Be 'C:\bad\hook.dll,C:\bad\prof.dll'
        }
        It 'flags only DLL hooks that Windows does not normally have' {
            $found = @(Get-PHDllHook)
            @($found | Where-Object Unusual | ForEach-Object Command | Sort-Object) -join ',' | Should -Be 'C:\bad\dns.dll,C:\bad\nl.dll'
            $found.Command | Should -Contain 'rasadhlp.dll'
            $found.Command | Should -Contain 'gp.dll'
        }
        It 'uses the folder where print processors live' { @(Get-PHPrintProcessor).Command | Should -Be 'C:\Windows\System32\spool\prtprocs\x64\winprint.dll' }
        It 'finds Group Policy scripts with their folder' { @(Get-PHPolicyScript).Command | Should -Be '"C:\GP\Machine\Scripts\Startup\go.ps1" -x' }
        It 'finds Office tricks, add-ins and startup files' {
            $found = @(Get-PHOffice)
            ($found | Where-Object Name -Like 'Office Test*').Weight | Should -Be 60
            ($found | Where-Object Name -Like '*Tool.Add').Command | Should -Be 'C:\Apps\Tool\tool.vsto'
            ($found | Where-Object Name -Like '*Com.Add').Command | Should -Be 'C:\o.dll'
            ($found | Where-Object Name -Like '*Com.Add').Note | Should -Match 'Not set to load'
            ($found | Where-Object Name -Like 'Outlook home*').Weight | Should -Be 50
            @($found | Where-Object Name -Like '*PERSONAL.XLSB').Count | Should -Be 1
        }
        It 'rates extensions from outside the store higher' {
            $found = @(Get-PHBrowserExtension)
            ($found | Where-Object Name -Like '*aaaa').Weight | Should -Be 15
            ($found | Where-Object Name -Like '*bbbb').Weight | Should -Be 45
            ($found | Where-Object Name -Like '*cccc').Command | Should -Be 'C:\bad\e.crx'
        }
        It 'lists only file types that were changed' {
            @(Get-PHFileTypeHijack | ForEach-Object Name | Sort-Object) -join ',' | Should -Be 'exefile,mscfile for one user'
        }
        It 'reads Windows maintenance commands' { @(Get-PHWindowsTool | ForEach-Object Name | Sort-Object) -join ',' | Should -Be 'CleanupPath,Telemetry: T' }
        It 'accepts rdpclip and flags anything beside it' {
            @(Get-PHRemoteDesktopProgram | Where-Object Unusual).Command | Should -Be 'C:\bad\r.exe'
        }
        It 'finds compatibility fixes' { @(Get-PHAppShim).Name | Should -Be 'Fix' }
        It 'skips normal installers behind the Modify button' { @(Get-PHModifyButton).Name | Should -Be 'Fake App' }
        It 'finds services started by an event but not plain manual ones' {
            $found = @(Get-PHService)
            ($found | Where-Object Name -EQ 'Trig').Category | Should -Be 'TriggerService'
            $found.Name | Should -Not -Contain 'Manual'
        }
        It 'gives every category steps for turning it off' {
            foreach ($c in $script:Categories.Values) { $c.Off | Should -Not -BeNullOrEmpty }
        }
        It 'warns when one file starts from two places' {
            $findings = @(
                ConvertTo-PHFinding (New-PHEntry RunKey 'A' 'l' 'C:\bad\x.exe')
                ConvertTo-PHFinding (New-PHEntry ScheduledTask 'B' 'l' 'C:\BAD\x.exe -q')
                ConvertTo-PHFinding (New-PHEntry RunKey 'C' 'l' 'C:\other\y.exe')
            )
            Set-PHRelated $findings
            $findings[0].Related | Should -Be 'Scheduled task: B'
            $findings[1].Related | Should -Be 'Run key: A'
            @($findings[2].Related).Count | Should -Be 0
        }
        It 'points out remote access tools' {
            (ConvertTo-PHFinding (New-PHEntry RunKey 'A' 'l' 'C:\Program Files (x86)\AnyDesk\AnyDesk.exe')).Reasons.Text -join ' ' | Should -Match 'remote access tool'
            (ConvertTo-PHFinding (New-PHEntry RunKey 'A' 'l' 'C:\Program Files\Ateralis\a.exe')).Reasons.Text -join ' ' | Should -Not -Match 'remote access tool'
        }
        It 'recognises <Text>' -TestCases @(
            @{ Text = 'conhost.exe --headless cmd /c x'; Reason = 'no visible window' }
            @{ Text = 'msiexec /q /i https://bad.example/a.msi'; Reason = 'Installs a package' }
        ) { param($Text, $Reason) (ConvertTo-PHFinding (New-PHEntry RunKey 'A' 'l' $Text)).Reasons.Text -join ' ' | Should -Match $Reason }
    }

    Describe 'Baselines from an older version' {
        It 'does not call a place new when the old version never looked there' {
            $file = Join-Path $TestDrive 'old.json'
            [IO.File]::WriteAllText($file, '{"Tool":"Persistence Hunter","Version":"0.1.1","Findings":[' + "`n]}`n")
            Mock Get-PHFileState { 'Missing' }
            $findings = @(ConvertTo-PHFinding (New-PHEntry RunKey 'A' 'l' 'C:\a.exe')) + @(ConvertTo-PHFinding (New-PHEntry Office 'B' 'l' 'C:\b.dll' -Dll))
            Compare-PHBaseline -Findings $findings -Path $file | Out-Null
            $findings[0].Change | Should -Be 'New'
            $findings[1].Change | Should -Be 'Not checked before'
        }
    }
}
