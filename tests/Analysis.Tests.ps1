# Pester needs the module once to list the tests and again to run them.
BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../src/PersistenceHunter.psd1') -Force }
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../src/PersistenceHunter.psd1') -Force
    $script:savedRoot = $env:SystemRoot
    $env:SystemRoot = 'C:\Windows'
}
AfterAll { $env:SystemRoot = $script:savedRoot; Remove-Module PersistenceHunter -Force }

InModuleScope PersistenceHunter {
    Describe 'Finding the file behind a command' {
        BeforeAll {
            $script:present = @()
            Mock Get-PHFileState { if (Test-PHNetworkPath $Path) { 'Network' } elseif ($Path -in $script:present) { 'Present' } else { 'Missing' } }
        }
        It '<Command> runs <Target>' -TestCases @(
            @{ Command = '"C:\Program Files\A\a.exe" /q'; Target = 'C:\Program Files\A\a.exe'; Files = @() }
            @{ Command = 'C:\Program Files\A\a.exe /q'; Target = 'C:\Program Files\A\a.exe'; Files = @('C:\Program Files\A\a.exe') }
            @{ Command = 'C:\Program Files\Gone App\a.exe /q'; Target = 'C:\Program Files\Gone App\a.exe'; Files = @() }
            @{ Command = 'C:\Program Files\A\a'; Target = 'C:\Program Files\A\a.exe'; Files = @('C:\Program Files\A\a.exe') }
            @{ Command = '\SystemRoot\System32\drivers\x.sys'; Target = 'C:\Windows\System32\drivers\x.sys'; Files = @() }
            @{ Command = 'system32\drivers\x.sys'; Target = 'C:\Windows\System32\drivers\x.sys'; Files = @() }
            @{ Command = '\??\C:\d\x.sys'; Target = 'C:\d\x.sys'; Files = @() }
            @{ Command = 'rundll32.exe C:\bad\p.dll,Start'; Target = 'C:\bad\p.dll'; Files = @() }
            @{ Command = 'rundll32.exe "C:\my dir\p.dll",#1'; Target = 'C:\my dir\p.dll'; Files = @() }
            @{ Command = 'rundll32.exe shell.dll,Go'; Target = 'C:\Windows\System32\shell.dll'; Files = @('C:\Windows\System32\rundll32.exe', 'C:\Windows\System32\shell.dll') }
            @{ Command = 'regsvr32 /s C:\bad\r.dll'; Target = 'C:\bad\r.dll'; Files = @() }
            @{ Command = 'wscript.exe //B "C:\my dir\a.vbs"'; Target = 'C:\my dir\a.vbs'; Files = @() }
            @{ Command = 'powershell.exe -ExecutionPolicy Bypass -File "C:\s p\a.ps1" -x'; Target = 'C:\s p\a.ps1'; Files = @() }
            @{ Command = 'cmd.exe /c C:\bad\a.bat'; Target = 'C:\bad\a.bat'; Files = @() }
            @{ Command = 'cmd.exe /c start "" /min C:\bad\a.exe'; Target = 'C:\bad\a.exe'; Files = @() }
        ) {
            param($Command, $Target, $Files)
            $script:present = $Files
            (Resolve-PHCommand -Command $Command).Target | Should -Be $Target
        }
        It 'survives odd input: <Value>' -TestCases @(@{ Value = '' }, @{ Value = ' ' }, @{ Value = '"' }, @{ Value = '""' }, @{ Value = '%%%' }, @{ Value = '[*]' }, @{ Value = 'C:\' }, @{ Value = "a`0b`u{202E}" }, @{ Value = ('C:\' + ('a ' * 5000)) }) {
            param($Value)
            { ConvertTo-PHFinding (New-PHEntry RunKey 'x' 'y' $Value) } | Should -Not -Throw
        }
    }

    Describe 'Network safety' {
        It 'treats <Path> as a network path' -TestCases @(@{ Path = '\\srv\s\a.exe' }, @{ Path = '//srv/s/a.exe' }, @{ Path = '\\?\UNC\srv\s\a.exe' }, @{ Path = '\\.\pipe\x' }, @{ Path = '\/srv\s' }) { param($Path) Test-PHNetworkPath $Path | Should -BeTrue }
        It 'treats <Path> as local' -TestCases @(@{ Path = 'C:\a.exe' }, @{ Path = '\\?\C:\a.exe' }, @{ Path = 'a.exe' }) { param($Path) Test-PHNetworkPath $Path | Should -BeFalse }
        It 'never opens a file on a network share' {
            Mock Get-PHFileFact { throw 'touched' }
            Mock Get-PHScriptText { throw 'touched' }
            $finding = ConvertTo-PHFinding (New-PHEntry RunKey 'x' 'y' 'wscript.exe \\evil\share\a.vbs')
            $finding.FileState | Should -Be 'Network'
            $finding.Level | Should -Be 'Review'
        }
    }

    Describe 'Scoring' {
        BeforeAll {
            $script:fact = $null
            $microsoft = 'CN=Microsoft Windows, O=Microsoft Corporation, C=US'
            function Set-Fact($Signature, $Signer, $Age = 400) { $script:fact = [pscustomobject]@{ Signature = $Signature; Signer = $Signer; Sha256 = 'A' * 64; Created = [datetime]::UtcNow.AddDays(-$Age).ToString('o'); Modified = ''; Company = ''; Description = ''; OriginalName = ''; Size = 1 } }
            Mock Get-PHFileState { if (Test-PHNetworkPath $Path) { 'Network' } else { 'Present' } }
            Mock Get-PHCachedFact { $script:fact }
            Mock Get-PHScriptText { '' }
            function Get-Level($Command) { (ConvertTo-PHFinding (New-PHEntry RunKey 'n' 'l' $Command)).Level }
        }
        It 'passes signed Windows and third-party files' {
            Set-Fact Valid $microsoft; Get-Level 'C:\Windows\System32\a.exe' | Should -Be 'OK'
            Get-Level 'C:\Windows\System32\rundll32.exe C:\Windows\System32\b.dll,Go' | Should -Be 'OK'
            Set-Fact Valid 'CN=Acme, O=Acme'; Get-Level 'C:\Users\a\AppData\Local\Acme\a.exe' | Should -Be 'OK'
        }
        It 'asks for review of an unsigned program' { Set-Fact NotSigned ''; Get-Level 'C:\Tools\a.exe' | Should -Be 'Review' }
        It 'rates <Why> high' -TestCases @(
            @{ Why = 'an unsigned file in Temp'; Command = 'C:\Users\a\AppData\Local\Temp\a.exe'; Signature = 'NotSigned' }
            @{ Why = 'a tampered file'; Command = 'C:\Program Files\a.exe'; Signature = 'HashMismatch' }
            @{ Why = 'a fake svchost'; Command = 'C:\ProgramData\svchost.exe'; Signature = 'Valid' }
            @{ Why = 'a fake document'; Command = 'C:\Tools\invoice.pdf.exe'; Signature = 'NotSigned' }
            @{ Why = 'mshta with a remote script'; Command = ('msh' + 'ta.exe https://example.test/a'); Signature = 'Valid' }
        ) { param($Command, $Signature) Set-Fact $Signature 'CN=X, O=X'; Get-Level $Command | Should -Be 'High' }
        It 'does not trust a publisher that only looks like Microsoft' {
            Set-Fact Valid 'CN=x, O=Microsoft Corporation Ltd, C=US'
            (ConvertTo-PHFinding (New-PHEntry RunKey 'n' 'l' 'C:\Windows\System32\cmd.exe /k')).Score | Should -BeGreaterThan 0
        }
        It 'decodes encoded PowerShell and flags every spelling' {
            Set-Fact Valid $microsoft
            $code = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Write-Output "harmless test"'))
            foreach ($switch in '-e', '-ec', '-enc', '-EncodedCommand', '/enc') {
                $f = ConvertTo-PHFinding (New-PHEntry RunKey 'n' 'l' "powershell.exe -NoP $switch $code")
                $f.Decoded | Should -Be 'Write-Output "harmless test"'
                $f.Score | Should -BeGreaterOrEqual 45
            }
            (ConvertTo-PHFinding (New-PHEntry RunKey 'n' 'l' 'powershell.exe -ExecutionPolicy Bypass -File C:\Windows\x.ps1')).Decoded | Should -Be ''
        }
        It 'looks inside script files' {
            Set-Fact NotSigned ''
            Mock Get-PHScriptText { 'Invoke-Web' + 'Request x' }
            $f = ConvertTo-PHFinding (New-PHEntry PsProfile 'p' 'l' 'C:\Users\a\Documents\p.ps1')
            ($f.Reasons | ForEach-Object Text) -join ' ' | Should -Match 'Downloads something'
        }
        It 'gives a reason for every point and caps at 100' {
            Set-Fact NotSigned '' 1
            $f = ConvertTo-PHFinding (New-PHEntry RunKey 'n' 'l' 'C:\Windows\Temp\svchost.exe http://x' -Unusual 'odd' -Weight 50)
            $f.Score | Should -Be 100
            $f = ConvertTo-PHFinding (New-PHEntry RunKey 'n' 'l' 'C:\Tools\a.exe')
            ($f.Reasons | Measure-Object Points -Sum).Sum | Should -Be $f.Score
        }
    }
}
