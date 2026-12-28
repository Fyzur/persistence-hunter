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
                'HKLM\SOFTWARE\Microsoft\AMSI\Providers\{NOFILE}'              = @{ '' = 'x' }
                "HKU\${sid}_Classes\CLSID\{SAME}\$dll"                       = @{ '' = 'C:\Users\sam\py.dll' }
                "HKLM\SOFTWARE\Classes\CLSID\{SAME}\$dll"                      = @{ '' = 'C:\Windows\py.dll' }
                "HKU\${sid}_Classes\CLSID\{OTHER}\$dll"                      = @{ '' = 'C:\Users\sam\evil.dll' }
                "HKLM\SOFTWARE\Classes\CLSID\{OTHER}\$dll"                     = @{ '' = 'C:\Windows\real.dll' }
                "$ccs\Services\Placeholder"                                   = @{ Type = 32; Start = 4; ImagePath = 'C:\p.exe'; FailureCommand = 'not used' }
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
                "HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers\Zip" = @{ '' = '{Z}' }
                "HKLM\SOFTWARE\Classes\CLSID\{Z}\$dll"                         = @{ '' = 'C:\z.dll' }
                'HKLM\SOFTWARE\Microsoft\Cryptography\Providers\Trust\FinalPolicy\{1}' = @{ '$DLL' = 'WINTRUST.DLL' }
                'HKLM\SOFTWARE\Microsoft\Cryptography\Providers\Trust\FinalPolicy\{2}' = @{ '$DLL' = 'C:\bad\sip.dll' }
                "HKLM\$nt\Winlogon\SpecialAccounts\UserList"                  = @{ ghost = 0; normal = 1 }
                "HKLM\$nt\MiniDumpAuxiliaryDlls"                               = @{ 'C:\bad\mini.dll' = 'x' }
                "HKLM\$cv\Explorer\VolumeCaches\Old Files"                    = @{ '' = '{Z}' }
                "$ccs\Services\BadDrv"                                        = @{ Type = 1; Start = 3; ImagePath = 'C:\d\bad.sys' }
                "$ccs\Services\GoodDrv"                                       = @{ Type = 1; Start = 3; ImagePath = 'C:\d\good.sys' }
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
        It 'finds the file behind an AMSI provider and never hides one without a file' {
            $found = @(Get-PHAmsiProvider)
            ($found | Where-Object Name -Like '{A}*').Command | Should -Be 'C:\a.dll'
            ($found | Where-Object Name -Like '{NOFILE}*').Unusual | Should -Match 'could not find its file'
        }
        It 'rates a different file higher than a newer copy of the same one' {
            $found = @(Get-PHComOverride)
            ($found | Where-Object Name -EQ '{SAME}').Weight | Should -Be 15
            ($found | Where-Object Name -EQ '{OTHER}').Weight | Should -Be 30
        }
        It 'ignores placeholder recovery commands' { @(Get-PHService | Where-Object Name -EQ 'Placeholder').Count | Should -Be 0 }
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
            $found.Command | Should -Contain 'C:\bad\mini.dll'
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
        It 'reads Windows maintenance commands' { @(Get-PHWindowsTool | ForEach-Object Name | Sort-Object) -join ',' | Should -Be 'CleanupPath,Disk cleanup: Old Files,Telemetry: T' }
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
        It 'finds right-click add-ons and flags an unusual signature check' {
            $found = @(Get-PHShellAddOn)
            ($found | Where-Object Category -EQ 'ShellAddOn').Command | Should -Be 'C:\z.dll'
            @($found | Where-Object Unusual).Command | Should -Be 'C:\bad\sip.dll'
        }
        It 'flags a planted DLL unless Microsoft signed it' {
            Mock Get-PHFileState { 'Present' } -ParameterFilter { $Path -like '*\wlbsctrl.dll' -or $Path -like '*\ualapi.dll' }
            Mock Get-PHCachedFact { [pscustomobject]@{ Signature = 'Valid'; Signer = 'CN=x, O=Microsoft Corporation, C=US' } } -ParameterFilter { $Path -like '*\ualapi.dll' }
            Mock Get-PHCachedFact { [pscustomobject]@{ Signature = 'NotSigned'; Signer = '' } } -ParameterFilter { $Path -like '*\wlbsctrl.dll' }
            @(Get-PHPlantedDll | ForEach-Object Name) -join ',' | Should -Be 'wlbsctrl.dll'
        }
        It 'lists only shortcuts that do something extra' {
            Mock Get-PHFolderFile { if ($Path -like 'C:\Users\sam\Desktop') { 'normal', 'chrome', 'word', 'site' | ForEach-Object { "$Path\$_.lnk" } } }
            Mock Get-PHShortcut {
                if ($Path -like '*chrome*') { [pscustomobject]@{ Target = 'C:\Program Files\Google\Chrome\Application\chrome.exe'; Arguments = '--load-extension=C:\bad' } }
                elseif ($Path -like '*word*') { [pscustomobject]@{ Target = 'C:\Windows\System32\cmd.exe'; Arguments = '/c C:\bad\x.bat' } }
                else { [pscustomobject]@{ Target = 'C:\Program Files\App\app.exe'; Arguments = '-open' } }
            }
            $found = @(Get-PHShortcutHijack)
            @($found | ForEach-Object Name | Sort-Object) -join ',' | Should -Be 'chrome.lnk,word.lnk'
            ($found | Where-Object Name -EQ 'chrome.lnk').Weight | Should -Be 50
        }
        It 'finds SSH keys and hidden accounts, without copying the keys' {
            Mock Get-PHFileState { 'Present' } -ParameterFilter { $Path -eq 'C:\Users\sam\.ssh\authorized_keys' }
            Mock Get-PHScriptText { "# note`nssh-ed25519 SECRETKEYTEXT me`n`nssh-rsa OTHER you`n" }
            $found = @(Get-PHWayBackIn)
            ($found | Where-Object Category -EQ 'RemoteKey').Note | Should -Be 'Keys in the file: 2'
            ($found | ConvertTo-Json -Depth 4) | Should -Not -Match 'SECRETKEYTEXT'
            ($found | Where-Object Category -EQ 'HiddenAccount').Name | Should -Be 'ghost'
        }
        It 'finds a known bad driver that starts on demand' {
            $script:bad = @([IO.File]::ReadAllLines((Join-Path $script:ModuleRoot 'data/drivers.txt')) | Where-Object { $_ -match '^[0-9a-f]{64} malicious ' })[0].Substring(0, 64)
            Mock Get-PHFileState { 'Present' } -ParameterFilter { $Path -like 'C:\d\*' }
            Mock Get-PHFileHashText { if ($Path -like '*bad.sys') { $script:bad.ToUpperInvariant() } else { '0' * 64 } }
            $found = @(Get-PHKnownBadDriver)
            @($found).Name | Should -Be 'BadDrv'
            Mock Get-PHCachedFact { [pscustomobject]@{ Signature = 'Valid'; Signer = 'CN=x, O=x'; Sha256 = $script:bad.ToUpperInvariant(); Created = ''; Modified = ''; Company = ''; Description = ''; OriginalName = ''; Size = 1 } }
            (ConvertTo-PHFinding $found[0]).Level | Should -Be 'High'
        }
        It 'has a well-formed driver list' {
            $lines = @([IO.File]::ReadAllLines((Join-Path $script:ModuleRoot 'data/drivers.txt')) | Where-Object { $_ -notmatch '^#' })
            $lines.Count | Should -BeGreaterThan 1000
            @($lines | Where-Object { $_ -notmatch '^[0-9a-f]{64} (malicious|vulnerable) [A-Za-z0-9._-]+$' }).Count | Should -Be 0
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

    Describe 'Trusted list' {
        BeforeAll {
            Mock Get-PHFileState { 'Missing' }
            $script:list = Join-Path $TestDrive 'trusted.json'
            $script:one = ConvertTo-PHFinding (New-PHEntry RunKey 'A' 'l' 'C:\a.exe')
            function Save-List($Command, $Sha = '') { [IO.File]::WriteAllText($script:list, (@{ Tool = 'Persistence Hunter trusted list'; Entries = @(@{ Id = $script:one.Id; Name = 'A'; Category = 'Run key'; Command = $Command; Sha256 = $Sha; Added = '2026-12-28' }) } | ConvertTo-Json -Depth 4)) }
        }
        BeforeEach { $script:one.Trusted = $false }
        It 'trusts an entry that is exactly the same and keeps its score' {
            Save-List 'C:\a.exe'
            @(Set-PHTrusted -Findings @($script:one) -List @(Read-PHTrustedList $script:list)).Count | Should -Be 0
            $script:one.Trusted | Should -BeTrue
            $script:one.Score | Should -BeGreaterThan 0
        }
        It 'stops trusting it when the <What> changes' -TestCases @(@{ What = 'command'; Command = 'C:\a.exe -evil'; Sha = '' }, @{ What = 'file'; Command = 'C:\a.exe'; Sha = 'FF' }) {
            param($Command, $Sha)
            Save-List $Command $Sha
            @(Set-PHTrusted -Findings @($script:one) -List @(Read-PHTrustedList $script:list)).Count | Should -Be 1
            $script:one.Trusted | Should -BeFalse
        }
        It 'refuses a file that is not a trusted list' {
            [IO.File]::WriteAllText($script:list, '{"a":1}')
            { Read-PHTrustedList $script:list } | Should -Throw
        }
    }
}
