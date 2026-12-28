function ConvertTo-PHJson {
    # Normal JSON, laid out with one finding per line. Windows PowerShell 5.1 can refuse to parse
    # JSON over about 2 MB in one go, so Read-PHReport reads it back line by line.
    param($Report)
    $head = $Report | Select-Object * -ExcludeProperty Findings | ConvertTo-Json -Depth 6 -Compress
    $lines = @($Report.Findings | ForEach-Object { $_ | ConvertTo-Json -Depth 5 -Compress })
    return $head.Substring(0, $head.Length - 1) + ',"Findings":[' + "`n" + ($lines -join ",`n") + "`n]}`n"
}

function Read-PHReport {
    param([string]$Path)
    if ((New-Object IO.FileInfo($Path)).Length -gt 100MB) { throw 'The baseline file is too large to be a Persistence Hunter report.' }
    $lines = @([IO.File]::ReadAllText($Path) -split "`r?`n")
    $wrong = 'The baseline is not a Persistence Hunter JSON report.'
    if (-not $lines[0].EndsWith(',"Findings":[')) { throw $wrong }
    try {
        $head = ($lines[0].Substring(0, $lines[0].Length - 13) + '}') | ConvertFrom-Json
        $findings = @(foreach ($line in $lines[1..($lines.Count - 1)]) { if ($line.StartsWith('{')) { $line.TrimEnd(',') | ConvertFrom-Json } })
    } catch { throw "$wrong $($_.Exception.Message)" }
    if (@($head.PSObject.Properties | ForEach-Object { $_.Name }) -notcontains 'Tool' -or $head.Tool -ne 'Persistence Hunter') { throw $wrong }
    return [pscustomobject]@{ Head = $head; Findings = $findings }
}

function Compare-PHBaseline {
    # Marks findings New, Changed or Same against an earlier JSON report. Returns the entries that disappeared.
    param([object[]]$Findings, [string]$Path)
    $old = Read-PHReport $Path
    $covered = $script:FirstCategories
    if (@($old.Head.PSObject.Properties | ForEach-Object { $_.Name }) -contains 'Checks') { $covered = @($old.Head.Checks) }
    $before = @{}
    foreach ($item in @($old.Findings)) { if ($null -ne $item) { $before[[string]$item.Id] = $item } }
    foreach ($finding in $Findings) {
        if (-not $before.ContainsKey($finding.Id)) {
            # Something the older version never looked for is not proof that it is new.
            $finding.Change = 'New'
            if ($finding.CategoryId -notin $covered) { $finding.Change = 'Not checked before' }
            continue
        }
        $previous = $before[$finding.Id]
        $finding.Change = 'Same'
        if ([string]$previous.Command -ne $finding.Command -or ($previous.Sha256 -and $finding.Sha256 -and [string]$previous.Sha256 -ne $finding.Sha256)) { $finding.Change = 'Changed' }
        $before.Remove($finding.Id)
    }
    return @($before.Values | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Category = [string]$_.Category; Location = [string]$_.Location } })
}

function Resolve-PHDuplicateId {
    # Two entries can share a location and name (for example two Userinit programs). Number them so ids stay unique.
    param([object[]]$Findings)
    $count = @{}
    foreach ($finding in $Findings) {
        if ($count.ContainsKey($finding.Id)) { $count[$finding.Id]++; $finding.Id = "$($finding.Id)-$($count[$finding.Id])" }
        else { $count[$finding.Id] = 1 }
    }
}

function Write-PHFile {
    # CreateNew refuses to replace an existing file.
    param([string]$Path, [string]$Text)
    $stream = New-Object IO.FileStream($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try {
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($Text)
        $stream.Write($bytes, 0, $bytes.Length)
    } finally { $stream.Dispose() }
}

function ConvertTo-PHSafeCell {
    # Spreadsheets run cells that start with these characters as formulas. A leading apostrophe stops that.
    param([string]$Text)
    if ($Text -match '^[=+\-@\t\r]') { return "'" + $Text }
    return $Text
}

function ConvertTo-PHCsv {
    param([object[]]$Findings)
    $rows = foreach ($finding in $Findings) {
        $row = [ordered]@{}
        foreach ($name in 'Level', 'Score', 'Change', 'Category', 'Technique', 'Name', 'User', 'Command', 'Decoded', 'Target', 'FileState', 'Trusted', 'Signature', 'Publisher', 'Sha256', 'Created', 'Location', 'Note') { $row[$name] = ConvertTo-PHSafeCell ([string]$finding.$name) }
        $row['Reasons'] = ConvertTo-PHSafeCell ((@($finding.Reasons) | ForEach-Object { $_.Text }) -join ' | ')
        [pscustomobject]$row
    }
    return (@($rows | ConvertTo-Csv -NoTypeInformation) -join "`r`n") + "`r`n"
}

function Get-PHContentHash {
    param([string]$Text)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return 'sha256-' + [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))) } finally { $sha.Dispose() }
}

function ConvertTo-PHHtml {
    # Scan data comes from places an attacker controls, so it is treated as hostile:
    #  - it is embedded as JSON with < > & escaped, and the page only ever inserts it as text
    #  - a content security policy blocks every script except ours, and all network access
    param($Report)
    $folder = Join-Path $script:ModuleRoot 'report'
    # Browsers hash scripts with LF line endings, so normalise in case git converted the files.
    $read = { param($name) ([IO.File]::ReadAllText((Join-Path $folder $name))).Replace("`r`n", "`n") }
    $page = & $read 'report.html'; $style = & $read 'report.css'; $code = & $read 'report.js'
    $json = ($Report | ConvertTo-Json -Depth 6 -Compress).Replace('&', '\u0026').Replace('<', '\u003c').Replace('>', '\u003e').Replace([string][char]0x2028, '\u2028').Replace([string][char]0x2029, '\u2029')
    $policy = "default-src 'none'; script-src '$(Get-PHContentHash $code)'; style-src '$(Get-PHContentHash $style)'; base-uri 'none'; form-action 'none'"
    # Data goes in last so nothing inside it can be mistaken for a placeholder.
    return $page.Replace('{{POLICY}}', $policy).Replace('{{STYLE}}', $style).Replace('{{SCRIPT}}', $code).Replace('{{DATA}}', $json)
}
