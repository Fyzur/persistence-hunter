# Reads the source code itself and fails if it gains abilities this tool must not have.
# If a change makes one of these fail, that change needs a careful human review, not a quick edit here.
BeforeDiscovery { $files = @(Get-ChildItem (Join-Path $PSScriptRoot '../src') -Recurse -Include *.ps1, *.psm1) + @(Get-Item (Join-Path $PSScriptRoot '../PersistenceHunter.ps1')) | ForEach-Object { @{ File = $_.FullName; Leaf = $_.Name } } }

Describe 'Safety limits: <Leaf>' -ForEach $files {
    BeforeAll {
        $tokens = $null; $errors = $null
        $script:tree = [Management.Automation.Language.Parser]::ParseFile($File, [ref]$tokens, [ref]$errors)
        $script:errors = $errors
        # Every outside command the tool may use. All of them only read, format or display.
        # Invoke-Item opens the finished report. Import-Module loads this module.
        $script:allowed = 'ConvertFrom-Json', 'ConvertTo-Csv', 'ConvertTo-Json', 'Export-ModuleMember', 'ForEach-Object', 'Get-AuthenticodeSignature',
        'Get-BitsTransfer', 'Get-ChildItem', 'Get-CimInstance', 'Get-FileHash', 'Get-ScheduledTask', 'Import-Module', 'Invoke-Item', 'Join-Path', 'New-Object',
        'Resolve-Path', 'Select-Object', 'Set-StrictMode', 'Sort-Object', 'Where-Object', 'Write-Host', 'Write-Progress', 'Write-Verbose', 'Write-Warning', 'Invoke-PersistenceHunt'
    }
    It 'parses without errors' { @($script:errors).Count | Should -Be 0 }
    It 'contains plain ASCII only, so nothing can be disguised' { [IO.File]::ReadAllText($File) | Should -Not -Match '[^\x00-\x7F]' }
    It 'calls only approved commands' {
        $calls = $script:tree.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true)
        foreach ($call in $calls) {
            $name = $call.GetCommandName()
            if ($null -eq $name) {
                # Dynamic calls: only these exact, reviewed forms.
                $call.CommandElements[0].Extent.Text | Should -BeIn '$collector.Function', '$add', '$read', '$file.FullName', "(Join-Path `$PSScriptRoot 'Invoke-PersistenceHunt.ps1')"
            }
            elseif ($name -notmatch '^[A-Za-z]+-PH[A-Z]') { $name | Should -BeIn $script:allowed }
        }
    }
    It 'creates only approved objects' {
        $calls = $script:tree.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'New-Object' }, $true)
        foreach ($call in $calls) {
            $call.Extent.Text | Should -Match '^New-Object (-ComObject WScript\.Shell$|Security\.Principal\.WindowsPrincipal|IO\.(DriveInfo|FileInfo|FileStream)|byte\[\]|System\.Collections\.(ArrayList|Generic\.Queue\[string\])|Text\.UTF8Encoding)'
        }
    }
    It 'uses only approved .NET types' {
        $types = $script:tree.FindAll({ param($n) $n -is [Management.Automation.Language.TypeExpressionAst] }, $true) | ForEach-Object { $_.TypeName.FullName } | Sort-Object -Unique
        foreach ($type in $types) {
            $type | Should -BeIn 'BitConverter', 'char', 'Convert', 'datetime', 'Diagnostics.FileVersionInfo', 'Environment', 'Globalization.CultureInfo', 'Globalization.DateTimeStyles', 'IO.Directory', 'IO.File',
            'IO.FileAccess', 'IO.FileAttributes', 'IO.FileMode', 'IO.FileShare', 'Math', 'Microsoft.Win32.RegistryHive', 'Microsoft.Win32.RegistryKey', 'Microsoft.Win32.RegistryValueOptions', 'Microsoft.Win32.RegistryView',
            'PlatformID', 'regex', 'Security.Cryptography.SHA256', 'Security.Principal.WindowsBuiltInRole', 'Security.Principal.WindowsIdentity', 'string', 'Text.Encoding'
        }
    }
    It 'never calls a method that writes, deletes, runs or downloads' {
        $calls = $script:tree.FindAll({ param($n) $n -is [Management.Automation.Language.InvokeMemberExpressionAst] }, $true)
        foreach ($call in $calls) {
            $method = $call.Member.Extent.Text
            $method | Should -Not -Match '^(SetValue|CreateSubKey|DeleteSubKey\w*|DeleteValue|Delete|Move|Copy|Save|Run|Exec|Start|Kill|Invoke\w*|DownloadString|DownloadFile|DownloadData|UploadString|Load\w*|WriteAll\w*|AppendAll\w*|SetAccessControl|SetEnvironmentVariable|NewScriptBlock)$'
            # The one place that writes is the report writer; the one folder created is the report folder.
            if ($method -eq 'Write') { (Split-Path $File -Leaf) | Should -Be 'Output.ps1' }
            if ($method -eq 'CreateDirectory') { (Split-Path $File -Leaf) | Should -Be 'Invoke-PersistenceHunt.ps1' }
        }
    }
    It 'opens registry keys read-only' {
        $calls = $script:tree.FindAll({ param($n) $n -is [Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Extent.Text -eq 'OpenSubKey' }, $true)
        foreach ($call in $calls) { $call.Arguments[1].Extent.Text | Should -Be '$false' }
    }
}

Describe 'Safety limits: report page' {
    BeforeAll { $script:js = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../src/report/report.js')) }
    It 'never inserts HTML, evaluates text or uses the network' {
        ($script:js -replace '(?m)^\s*//.*$', '') | Should -Not -Match 'innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\b|new Function|fetch\(|XMLHttpRequest|WebSocket|sendBeacon|import\('
    }
    It 'links only to MITRE and VirusTotal' {
        @([regex]::Matches($script:js, 'https?://[^/''"]+') | ForEach-Object Value | Sort-Object -Unique) -join ',' | Should -Be 'https://attack.mitre.org,https://www.virustotal.com'
    }
}
