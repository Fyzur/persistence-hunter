# Pester needs the module once to list the tests and again to run them.
BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../src/PersistenceHunter.psd1') -Force }
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../src/PersistenceHunter.psd1') -Force
    $script:out = Join-Path ([IO.Path]::GetTempPath()) ('ph-' + [guid]::NewGuid())
    $script:savedRoot = $env:SystemRoot
}
AfterAll { if (Test-Path $script:out) { Remove-Item $script:out -Recurse -Force }; Remove-Module PersistenceHunter -Force }

Describe 'Reports' {
    BeforeAll {
        $script:findings = Invoke-PersistenceHunt -Demo -NoOpen -PassThru -OutputFolder $script:out -Format Html, Json, Csv, Ndjson 6>$null
        $script:json = (Get-ChildItem $script:out -Filter *.json).FullName
    }
    It 'writes all four formats' { @(Get-ChildItem $script:out).Count | Should -Be 4 }
    It 'writes readable JSON and one JSON object per line' {
        (Get-Content $script:json -Raw | ConvertFrom-Json).Findings.Count | Should -Be $script:findings.Count
        $lines = @(Get-Content (Get-ChildItem $script:out -Filter *.ndjson).FullName)
        $lines.Count | Should -Be $script:findings.Count
        ($lines[0] | ConvertFrom-Json).Computer | Should -Be 'DEMO-PC'
    }
    It 'gives every finding a unique id' { @($script:findings.Id | Sort-Object -Unique).Count | Should -Be $script:findings.Count }
    It 'locks the page down with a policy that matches its own script and style' {
        $html = [IO.File]::ReadAllText((Get-ChildItem $script:out -Filter *.html).FullName)
        $html | Should -Match "default-src 'none'"
        $html | Should -Not -Match '\{\{'
        $html | Should -Not -Match "`r"
        $sha = [Security.Cryptography.SHA256]::Create()
        foreach ($tag in 'script', 'style') {
            $body = [regex]::Match($html, "<$tag>(.*?)</$tag>", 'Singleline').Groups[1].Value
            $html | Should -Match ([regex]::Escape('sha256-' + [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($body)))))
        }
    }
    It 'finds no change against its own baseline' {
        $again = Invoke-PersistenceHunt -Demo -NoOpen -PassThru -OutputFolder $script:out -Baseline $script:json -Format Json 6>$null
        @($again.Change | Sort-Object -Unique) -join ',' | Should -Be 'Same'
    }
}

InModuleScope PersistenceHunter {
    Describe 'Hostile data' {
        BeforeAll { $script:evil = '</script><script>alert(1)</script><img src=x onerror=alert(1)>&{{SCRIPT}}' }
        It 'cannot break out of the HTML report' {
            $finding = ConvertTo-PHFinding (New-PHEntry RunKey $script:evil $script:evil $script:evil -Note $script:evil)
            $html = ConvertTo-PHHtml ([pscustomobject]@{ Findings = @($finding) })
            ([regex]::Matches($html, '(?i)<script')).Count | Should -Be 2
            $html | Should -Not -Match '<img'
            $data = [regex]::Match($html, '(?s)id="data">(.*?)</script>').Groups[1].Value
            ($data | ConvertFrom-Json).Findings[0].Name | Should -Be $script:evil
        }
        It 'cannot run formulas from the CSV: <Text>' -TestCases @(@{ Text = '=cmd|x' }, @{ Text = '+1' }, @{ Text = '-1' }, @{ Text = '@SUM(1)' }) {
            param($Text)
            $row = ConvertTo-PHCsv @(ConvertTo-PHFinding (New-PHEntry RunKey $Text 'l' '')) | ConvertFrom-Csv
            $row.Name | Should -Be "'$Text"
        }
        It 'shortens huge values' { (ConvertTo-PHFinding (New-PHEntry RunKey 'n' 'l' ('a' * 50000))).Command.Length | Should -BeLessThan 4100 }
    }
    Describe 'Baseline' {
        BeforeAll {
            $script:file = Join-Path ([IO.Path]::GetTempPath()) ('ph-' + [guid]::NewGuid() + '.json')
            $a = ConvertTo-PHFinding (New-PHEntry RunKey 'a' 'l' 'one'); $b = ConvertTo-PHFinding (New-PHEntry RunKey 'b' 'l' 'one'); $c = ConvertTo-PHFinding (New-PHEntry RunKey 'c' 'l' 'one')
            ConvertTo-PHJson ([pscustomobject]@{ Tool = 'Persistence Hunter'; Findings = @($a, $b, $c) }) | Set-Content $script:file
        }
        AfterAll { Remove-Item $script:file -Force }
        It 'marks new, changed and removed entries' {
            $now = @((ConvertTo-PHFinding (New-PHEntry RunKey 'a' 'l' 'one')), (ConvertTo-PHFinding (New-PHEntry RunKey 'b' 'l' 'two')), (ConvertTo-PHFinding (New-PHEntry RunKey 'd' 'l' 'one')))
            $gone = @(Compare-PHBaseline -Findings $now -Path $script:file)
            $now.Change -join ',' | Should -Be 'Same,Changed,New'
            $gone.Name | Should -Be 'c'
        }
        It 'rejects files that are not its own reports' {
            Set-Content $script:file '{"a":1}'
            { Compare-PHBaseline -Findings @() -Path $script:file } | Should -Throw '*not a Persistence Hunter*'
        }
    }
    Describe 'Full scan flow' {
        BeforeAll {
            Mock Test-PHIsWindows { $true }
            Mock Test-PHIsAdmin { $false }
            Mock Invoke-Item { }
            $script:savedCollectors = $script:Collectors
            $script:Collectors = @(@{ Title = 'Works'; Function = 'Get-TestGood' }, @{ Title = 'Breaks'; Function = 'Get-TestBad' }, @{ Title = 'Denied'; Function = 'Get-TestDenied' })
            function script:Get-TestGood { New-PHEntry RunKey 'g' 'l' 'x.exe'; New-PHEntry RunKey 'g' 'l' 'x.exe' }
            function script:Get-TestBad { New-PHEntry RunKey 'partial' 'l' 'x.exe'; throw 'boom' }
            function script:Get-TestDenied { Add-PHDenied 'HKLM\Locked' }
            $script:dir = Join-Path ([IO.Path]::GetTempPath()) ('ph-' + [guid]::NewGuid())
            $script:result = Invoke-PersistenceHunt -PassThru -OutputFolder $script:dir 6>$null 3>$null
            $script:saved = Get-Content (Get-ChildItem $script:dir -Filter *.json).FullName -Raw | ConvertFrom-Json
        }
        AfterAll { $script:Collectors = $script:savedCollectors; Remove-Item $script:dir -Recurse -Force }
        It 'keeps going when one area fails, and keeps what it had read' { @($script:result.Name | Sort-Object) -join ',' | Should -Be 'g,g,partial' }
        It 'reports the gaps instead of hiding them' {
            ($script:saved.Coverage | ForEach-Object Status) -join ',' | Should -Be 'OK,Incomplete,Incomplete'
            $script:saved.Coverage[2].Message | Should -Match 'HKLM\\Locked'
        }
        It 'opens only its own report' { Should -Invoke Invoke-Item -Times 1 -Exactly -Scope Describe -ParameterFilter { $LiteralPath -like "$script:dir*.html" } }
    }
}
