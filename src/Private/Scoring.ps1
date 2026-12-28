# Gives each entry a score and a plain-language reason for every point.
# High 60+, Review 30-59, Low 10-29, OK below 10.

# Bracketed letters, as in Download[S]tring, match normally. They stop antivirus products
# from mistaking this list of attack patterns for an attack.
$script:TextRules = @(
    @{ Id = 'encoded'; Points = 45; Reason = 'Runs a hidden (Base64-encoded) PowerShell command.'; Pattern = '(?:powershell|pwsh)\S*\s(?:.*\s)?[-/]e(?:c|n\w*)?\s+["'']?[A-Za-z0-9+/]{16,}' }
    @{ Id = 'hidden-window'; Points = 15; Reason = 'Hides its window.'; Pattern = '\s[-/]w(?:in\w*)?\s+(?:h\w*|1)\b' }
    @{ Id = 'download'; Points = 35; Reason = 'Downloads something from the internet.'; Pattern = 'Download[S]tring|Download[F]ile|Download[D]ata|Net\.Web[C]lient|Invoke-Web[R]equest|Invoke-Rest[M]ethod|\biw[r]\b|\bir[m]\b|Start-Bits[T]ransfer|cert[u]til.*url[c]ache|bits[a]dmin.*/tr[a]nsfer' }
    @{ Id = 'in-memory'; Points = 25; Reason = 'Builds and runs code in memory.'; Pattern = '\bIE[X]\b|Invoke-Ex[p]ression|FromBase64[S]tring|Reflection\.As[s]embly|Virtual[A]lloc' }
    @{ Id = 'tamper'; Points = 60; Reason = 'Tries to switch off Windows security checks.'; Pattern = 'Amsi[U]tils|amsiInit[F]ailed|Disable[R]ealtimeMonitoring|Add-MpPref[e]rence.*Exclu[s]ion' }
    @{ Id = 'script-proxy'; Points = 50; Reason = 'Uses a trusted Windows program to run remote or inline script.'; Pattern = 'ms[h]ta\S*\s+["'']?(?:https?|java[s]cript|vb[s]cript):|run[d]ll32\S*\s+["'']?java[s]cript:|reg[s]vr32.*(?:scr[o]bj|/i:https?)' }
    @{ Id = 'headless'; Points = 25; Reason = 'Starts a program with no visible window through a Windows tool.'; Pattern = 'con[h]ost\S*\s+--head[l]ess|pcal[u]a\S*\s+-a\b|forf[i]les\S*\s.*/c\b' }
    @{ Id = 'remote-installer'; Points = 45; Reason = 'Installs a package from the internet.'; Pattern = 'msi[e]xec\S*\s.*[/-](?:i|package)\s*["'']?https?:' }
    @{ Id = 'url'; Points = 15; Reason = 'Contains a web address.'; Pattern = 'https?://' }
)

$script:ProxyPrograms = '^(?i:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|msbuild|installutil|regasm|regsvcs|msiexec|forfiles|wmic)(\.exe)?$'
# Real products that attackers also install, because antivirus trusts them.
$script:RemoteAccess = '(?i)\\(?:AnyDesk|ScreenConnect|TeamViewer|RustDesk|Atera|AteraAgent|Splashtop|NetSupport|RemoteUtilities|MeshAgent|LogMeIn|UltraViewer|SimpleHelp|Ammyy|Supremo|Zoho Assist|Tactical ?RMM|Level RMM)(?:[ ._\\(-]|$)'
$script:ScriptExtension = '(?i)\.(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|sct|py)$'
$script:SystemNames = '^(?i:svchost|lsass|csrss|smss|wininit|winlogon|services|spoolsv|taskhostw|dwm|conhost|sihost|runtimebroker|searchindexer|ctfmon|dllhost|userinit|explorer)\.exe$'

function Get-PHCachedFact {
    param([string]$Path)
    $key = $Path.ToLowerInvariant()
    if (-not $script:SignatureCache.ContainsKey($key)) { $script:SignatureCache[$key] = Get-PHFileFact $Path }
    return $script:SignatureCache[$key]
}

function ConvertFrom-PHEncodedCommand {
    # Decodes a PowerShell -EncodedCommand value so the reader can see it. The result is only ever treated as text.
    param([string]$Command)
    if ($Command -notmatch '(?i)(?:powershell|pwsh)\S*\s(?:.*\s)?[-/]e(?:c|n\w*)?\s+["'']?([A-Za-z0-9+/]{16,}={0,2})') { return '' }
    try { return [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[1])) } catch { return '' }
}

function Limit-PHText {
    param([string]$Text, [int]$Length = 4000)
    if ($Text.Length -le $Length) { return $Text }
    return $Text.Substring(0, $Length) + ' [shortened]'
}

function Get-PHId {
    param([string]$Text)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return (([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text.ToLowerInvariant()))) -replace '-', '').Substring(0, 16)).ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function ConvertTo-PHFinding {
    param([Parameter(Mandatory = $true)]$Entry, [datetime]$Now = [datetime]::UtcNow)
    $category = $script:Categories[$Entry.Category]
    $resolved = Resolve-PHCommand -Command $Entry.Command -ProfilePath $Entry.ProfilePath -Dll:$Entry.Dll
    $reasons = New-Object System.Collections.ArrayList
    $add = { param($points, $text) [void]$reasons.Add([pscustomobject]@{ Points = $points; Text = $text }) }

    if ($Entry.Unusual) { & $add $Entry.Weight $Entry.Unusual }

    $target = $resolved.Target
    $isScript = $target -match $script:ScriptExtension
    $fact = $null
    $decoded = ConvertFrom-PHEncodedCommand $resolved.Expanded
    $text = $resolved.Expanded + "`n" + $decoded
    $windows = [regex]::Escape((Get-PHWindowsDirectory))

    if ($resolved.State -eq 'Present') {
        $fact = Get-PHCachedFact $target
        if ($isScript) { $text += "`n" + (Get-PHScriptText $target) }
    }
    $signed = $null -ne $fact -and $fact.Signature -eq 'Valid'
    $microsoft = $signed -and $fact.Signer -match '(?:^|,\s*)O=Microsoft Corporation(?:,|$)'
    $trustedWindowsFile = $microsoft -and $target -match "^(?i:$windows)\\" -and -not $isScript

    switch ($resolved.State) {
        'Missing' { & $add 15 'The file it points to does not exist. Often a leftover from an uninstalled program.' }
        'Network' { & $add 35 'Runs from another computer on the network. The file was not opened, to avoid contacting that computer.' }
        'Denied' { & $add 10 'Windows would not let the scan read this file. Run as administrator to check it.' }
    }
    # These file types cannot carry a signature, so a missing one says nothing.
    $unsignable = $Entry.Category -eq 'RemoteKey' -or $target -match '(?i)\.(sdb|xlsb|xlsx|xlsm|xlam|dotx?|dotm|docx?|docm)$'
    if ($null -ne $fact -and -not $unsignable) {
        switch ($fact.Signature) {
            'HashMismatch' { & $add 60 'The file was changed after it was signed.' }
            'NotTrusted' { & $add 60 'The signature is explicitly not trusted on this PC.' }
            'NotSigned' { if ($isScript) { & $add 15 'Runs an unsigned script.' } else { & $add 30 'The file has no digital signature.' } }
            'UnknownError' { if ($isScript) { & $add 15 'Runs an unsigned script.' } else { & $add 25 'The signature could not be verified.' } }
            'NotSupportedFileFormat' { if ($isScript) { & $add 15 'Runs an unsigned script.' } }
            'Incompatible' { & $add 25 'The signature could not be verified.' }
            'NotChecked' { & $add 10 'The signature could not be checked.' }
        }
        if (-not $signed -and $fact.Created) {
            $created = [datetime]::Parse($fact.Created, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
            $age = ($Now - $created.ToUniversalTime()).TotalDays
            if ($age -ge 0 -and $age -le 7) { & $add 10 'The file appeared in the last 7 days.' }
        }
    }

    if ($target -match '(?i)\\(?:Temp|Tmp|\$Recycle\.Bin|Downloads|PerfLogs)\\|\\Users\\Public\\|\\Windows\\(?:Tasks|Tracing|Debug)\\') {
        if ($signed) { & $add 15 'Runs from a folder meant for temporary or shared files.' } else { & $add 35 'Runs from a folder meant for temporary or shared files.' }
    }
    elseif (-not $signed -and $resolved.State -ne 'Missing' -and $target -match '(?i)\\(?:AppData|ProgramData)\\') { & $add 15 'Runs from a folder that does not need administrator rights to change.' }

    foreach ($path in @($resolved.Program, $target) | Select-Object -Unique) {
        if ($path -match '^[A-Za-z]:' -and (Get-PHLeaf $path) -match $script:SystemNames -and $path -notmatch "^(?i:$windows)\\(?:(?:System32|SysWOW64|WinSxS)\\|explorer\.exe$)") {
            & $add 60 "Uses the name of a Windows system program ($(Get-PHLeaf $path)) but sits in the wrong folder."
        }
    }
    if ($target -match '(?i)\.(pdf|docx?|xlsx?|jpe?g|png|txt|zip)\.(exe|scr|com|bat|cmd|js|vbs)$') { & $add 40 'The file name pretends to be a document.' }

    if ($null -ne $fact -and $target -match '(?i)\.sys$') {
        $known = Get-PHDriverVerdict $fact.Sha256
        if ($known.StartsWith('malicious')) { & $add 90 'This exact driver is on a public list of malicious drivers (loldrivers.io).' }
        elseif ($known) { & $add 35 'This exact driver has a known hole that attackers use to take over Windows (loldrivers.io). Update or remove the program it came with.' }
    }
    if ($target -match $script:RemoteAccess) { & $add 15 'This is a remote access tool. Someone else may be able to control this PC with it, so be sure you installed it.' }

    $scripted = $false
    foreach ($rule in $script:TextRules) {
        if ([regex]::IsMatch($text, $rule.Pattern, 'IgnoreCase,Singleline')) {
            & $add $rule.Points $rule.Reason
            if ($rule.Id -ne 'url') { $scripted = $true }
        }
    }
    if (-not $scripted -and -not $isScript -and (Get-PHLeaf $resolved.Program) -match $script:ProxyPrograms -and -not ($trustedWindowsFile -and $target -ne $resolved.Program)) {
        & $add 10 "Starts through $(Get-PHLeaf $resolved.Program), a Windows tool that can run other code."
    }

    $score = 0
    foreach ($reason in $reasons) { $score += $reason.Points }
    $score = [Math]::Min($score, 100)
    $level = 'OK'
    if ($score -ge 60) { $level = 'High' } elseif ($score -ge 30) { $level = 'Review' } elseif ($score -ge 10) { $level = 'Low' }

    $publisher = ''
    if ($null -ne $fact -and $fact.Signer -match '(?:^|,\s*)(?:O|CN)=(?:"([^"]+)"|([^,]+))') { $publisher = [string]$Matches[1] + [string]$Matches[2] }
    if ($null -ne $fact -and $fact.Signer -match '(?:^|,\s*)O=(?:"([^"]+)"|([^,]+))') { $publisher = [string]$Matches[1] + [string]$Matches[2] }
    $fileInfo = $fact
    if ($null -eq $fileInfo) { $fileInfo = [pscustomobject]@{ Signature = ''; Signer = ''; Sha256 = ''; Created = ''; Modified = ''; Company = ''; Description = ''; OriginalName = ''; Size = 0 } }

    return [pscustomobject][ordered]@{
        Id = Get-PHId "$($Entry.Category)|$($Entry.Location)|$($Entry.Name)|$($Entry.User)"
        Level = $level; Score = $score; Category = $category.Title; CategoryId = $Entry.Category; Stage = $category.Stage; Technique = $category.Technique
        Name = Limit-PHText $Entry.Name 300; Location = Limit-PHText $Entry.Location 1000; User = $Entry.User
        Command = Limit-PHText $Entry.Command; Decoded = Limit-PHText $decoded; Target = Limit-PHText $target 1000; FileState = $resolved.State
        Signature = $fileInfo.Signature; Publisher = $publisher; Company = $fileInfo.Company; Description = $fileInfo.Description
        Sha256 = $fileInfo.Sha256; Created = $fileInfo.Created; Modified = $fileInfo.Modified; Size = $fileInfo.Size
        Note = Limit-PHText $Entry.Note 1000; Check = $category.Check; Off = $category.Off
        Reasons = @($reasons | Sort-Object Points -Descending); Change = ''; Related = @(); Trusted = $false
    }
}

function Set-PHRelated {
    # Malware often starts itself from more than one place. Removing only one of them does not remove it.
    param([object[]]$Findings)
    $groups = @{}
    foreach ($finding in $Findings) {
        if (-not $finding.Target -or $finding.FileState -notin @('Present', 'Missing') -or $finding.Publisher -match '^Microsoft' -or (Get-PHLeaf $finding.Target) -match $script:ProxyPrograms) { continue }
        $key = $finding.Target.ToLowerInvariant()
        if ($finding.Sha256) { $key = $finding.Sha256 }
        if (-not $groups.ContainsKey($key)) { $groups[$key] = New-Object System.Collections.ArrayList }
        [void]$groups[$key].Add($finding)
    }
    foreach ($group in $groups.Values) {
        if ($group.Count -lt 2) { continue }
        foreach ($finding in $group) { $finding.Related = @($group | Where-Object { $_.Id -ne $finding.Id } | Select-Object -First 10 | ForEach-Object { "$($_.Category): $($_.Name)" }) }
    }
}
