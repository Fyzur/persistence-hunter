# Real scans on real Windows. The planting test adds harmless entries and removes them afterwards.
# It only runs when PH_ALLOW_PLANT=1, which the GitHub workflow sets on its throwaway machine.
BeforeDiscovery { $onWindows = [Environment]::OSVersion.Platform -eq 'Win32NT'; $canPlant = $onWindows -and $env:PH_ALLOW_PLANT -eq '1' }
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../src/PersistenceHunter.psd1') -Force
    $script:out = Join-Path ([IO.Path]::GetTempPath()) ('ph-' + [guid]::NewGuid())
}
AfterAll { if (Test-Path $script:out) { Remove-Item $script:out -Recurse -Force } }

Describe 'Real scan' -Skip:(-not $onWindows) {
    BeforeAll {
        $script:findings = @(Invoke-PersistenceHunt -NoOpen -PassThru -OutputFolder $script:out -Format Html, Json)
        $script:head = ((Get-Content (Get-ChildItem $script:out -Filter *.json).FullName -TotalCount 1) -replace ',"Findings":\[$', '}') | ConvertFrom-Json
    }
    It 'finds services, drivers and tasks' { foreach ($c in 'Service', 'Driver', 'ScheduledTask') { $script:findings.CategoryId | Should -Contain $c } }
    It 'sees the normal Winlogon values as normal' { @($script:findings | Where-Object { $_.CategoryId -eq 'Winlogon' -and $_.Level -eq 'OK' }).Count | Should -BeGreaterOrEqual 2 }
    It 'verifies Windows signatures' { @($script:findings | Where-Object { $_.Signature -eq 'Valid' -and $_.Publisher -match 'Microsoft' }).Count | Should -BeGreaterThan 50 }
    It 'does not drown the reader in false alarms' { @($script:findings | Where-Object Level -EQ 'High').Count | Should -BeLessThan ($script:findings.Count * 0.05) }
    It 'can compare against a real report' {
        $file = (Get-ChildItem $script:out -Filter *.json | Select-Object -First 1).FullName
        $again = @(Invoke-PersistenceHunt -NoOpen -PassThru -OutputFolder $script:out -Baseline $file -Format Json)
        @($again | Where-Object Change -EQ 'Same').Count | Should -BeGreaterThan ($again.Count * 0.95)
    }
    It 'shows what it rated above OK' { $script:findings | Where-Object Level -NE 'OK' | ForEach-Object { Write-Host "$($_.Level) $($_.Score) $($_.Category) | $($_.Name) | $($_.Target) | $(@($_.Reasons | ForEach-Object { $_.Text }) -join ' ')" } }
    It 'has no collector crash' {
        $script:head.Coverage | ForEach-Object { Write-Host "$($_.Status) $($_.Title) $($_.Count) $($_.Message)" }
        @($script:head.Coverage | Where-Object { $_.Status -ne 'OK' -and $_.Message -notmatch 'denied' }).Count | Should -Be 0
    }
}

Describe 'Planted entries' -Skip:(-not $canPlant) {
    BeforeAll {
        $script:run = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        $script:script = Join-Path $env:PUBLIC 'ph-test.vbs'
        Set-Content $script:script "' harmless test file"
        if (-not (Test-Path $script:run)) { New-Item $script:run -Force | Out-Null }
        Set-ItemProperty $script:run 'PH-Test-Run' "wscript.exe `"$script:script`""
        $action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument "`"$script:script`""
        Register-ScheduledTask -TaskName 'PH-Test-Task' -Action $action | Out-Null
        # Two rarer places. Office is not run and nobody signs in, so neither is ever used.
        $script:perf = 'HKCU:\SOFTWARE\Microsoft\Office Test\Special\Perf'
        New-Item $script:perf -Force -Value (Join-Path $env:PUBLIC 'ph-test.dll') | Out-Null
        $script:windowsKey = 'HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
        Set-ItemProperty $script:windowsKey 'Load' $script:script
        $script:planted = @(Invoke-PersistenceHunt -NoOpen -PassThru -OutputFolder $script:out -Format Json)
    }
    AfterAll {
        Remove-ItemProperty $script:run 'PH-Test-Run' -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName 'PH-Test-Task' -Confirm:$false -ErrorAction SilentlyContinue
        Remove-Item 'HKCU:\SOFTWARE\Microsoft\Office Test' -Recurse -Force -ErrorAction SilentlyContinue
        Remove-ItemProperty $script:windowsKey 'Load' -ErrorAction SilentlyContinue
        Remove-Item $script:script -Force -ErrorAction SilentlyContinue
    }
    It 'catches the planted <Name>' -TestCases @(@{ Name = 'PH-Test-Run' }, @{ Name = 'PH-Test-Task' }, @{ Name = 'Office Test (64-bit)' }, @{ Name = 'Load' }) {
        param($Name)
        $hit = $script:planted | Where-Object Name -EQ $Name
        $hit | Should -Not -BeNullOrEmpty
        $hit.Level | Should -Be 'High'
    }
    It 'links entries that start the same file' { @($script:planted | Where-Object Name -EQ 'PH-Test-Run').Related -join ' ' | Should -Match 'PH-Test-Task' }
}
