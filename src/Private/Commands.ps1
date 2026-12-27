# Turns an autostart command line into the file that really runs.

function Get-PHLeaf { param([string]$Path) return @($Path -split '[\\/]')[-1] }

function Expand-PHPath {
    # Expands variables. For another user's entry, that user's profile is used instead of ours.
    param([string]$Text, [string]$ProfilePath)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $value = $Text
    if ($ProfilePath) {
        $map = @{
            '%USERPROFILE%' = $ProfilePath; '%APPDATA%' = "$ProfilePath\AppData\Roaming"
            '%LOCALAPPDATA%' = "$ProfilePath\AppData\Local"; '%TEMP%' = "$ProfilePath\AppData\Local\Temp"; '%TMP%' = "$ProfilePath\AppData\Local\Temp"
        }
        foreach ($name in $map.Keys) { $value = [regex]::Replace($value, [regex]::Escape($name), $map[$name].Replace('$', '$$'), 'IgnoreCase') }
    }
    $value = [Environment]::ExpandEnvironmentVariables($value).Trim()
    $windows = Get-PHWindowsDirectory
    $safe = $windows.Replace('$', '$$')
    $value = $value -replace '^("?)\\\?\?\\', '$1'
    $value = $value -replace '^("?)\\SystemRoot\\', ('${1}' + $safe + '\')
    $value = $value -replace '^("?)system32\\', ('${1}' + $safe + '\System32\')
    return $value
}

function Find-PHBareFile {
    # Looks up a name without a folder the way Windows would for common cases.
    param([string]$Name, [switch]$Dll)
    $windows = Get-PHWindowsDirectory
    $folders = @("$windows\System32", $windows, "$windows\System32\wbem", "$windows\System32\WindowsPowerShell\v1.0")
    $names = @($Name)
    if ($Dll) { $folders = @("$windows\System32", "$windows\SysWOW64"); if ($Name -notmatch '\.\w{2,4}$') { $names = @("$Name.dll", $Name) } }
    elseif ($Name -notmatch '\.\w{2,4}$') { $names = @("$Name.exe", "$Name.cmd", "$Name.bat") }
    foreach ($folder in $folders) {
        foreach ($candidate in $names) {
            if ((Get-PHFileState "$folder\$candidate") -in @('Present', 'Denied')) { return "$folder\$candidate" }
        }
    }
    return ''
}

function Split-PHCommand {
    # Separates the program from its arguments, including unquoted paths that contain spaces.
    param([string]$Text)
    $text = $Text.Trim()
    if ($text.StartsWith('"')) {
        $end = $text.IndexOf('"', 1)
        if ($end -gt 0) { return @($text.Substring(1, $end - 1), $text.Substring($end + 1).Trim()) }
        return @($text.Trim('"'), '')
    }
    if ($text -match '^([A-Za-z]:|\\\\)' -and $text.Contains(' ')) {
        $words = $text -split ' '
        # A real command never needs this many tries; the cap keeps a hostile value from slowing the scan.
        $limit = [Math]::Min($words.Count, 24)
        for ($i = 0; $i -lt $limit; $i++) {
            $candidate = ($words[0..$i] -join ' ')
            if (Test-PHNetworkPath $candidate) { break }
            $rest = ''
            if ($i + 1 -lt $words.Count) { $rest = ($words[($i + 1)..($words.Count - 1)] -join ' ').Trim() }
            if ((Get-PHFileState $candidate) -eq 'Present') { return @($candidate, $rest) }
            if ($candidate -notmatch '\.\w{2,4}$' -and (Get-PHFileState "$candidate.exe") -eq 'Present') { return @("$candidate.exe", $rest) }
        }
        if ($text -match '^(.+?\.(?:exe|com|bat|cmd|dll|sys|scr|vbs|vbe|js|jse|wsf|hta|ps1|msi|cpl))(?=[\s,]|$)(.*)$') { return @($Matches[1], $Matches[2].Trim()) }
    }
    $parts = $text -split '\s+', 2
    if ($parts.Count -gt 1) { return @($parts[0], $parts[1].Trim()) }
    return @($parts[0], '')
}

function Get-PHPayload {
    # For programs that only exist to run something else, returns that something else.
    param([string]$Program, [string]$Arguments)
    $quotedOrWord = '(?:"([^"]+)"|(\S+))'
    $found = ''
    switch -Regex ((Get-PHLeaf $Program) -replace '\.exe$', '') {
        '^rundll32$' { if ($Arguments -match '^\s*(?:/\S+\s+)*(?:"([^"]+)"|([^,]+?))\s*(?:,|\s+#|\s+\w+\s*$|$)') { $found = [string]$Matches[1] + [string]$Matches[2] } }
        '^regsvr32$' { if ($Arguments -match '(?:"([^"]+\.\w{2,4})"|(\S+\.(?:dll|ocx|sct)))\s*$') { $found = [string]$Matches[1] + [string]$Matches[2] } }
        '^(wscript|cscript|mshta)$' { if ($Arguments -match "^\s*(?://\S+\s+)*$quotedOrWord") { $found = [string]$Matches[1] + [string]$Matches[2] } }
        '^(powershell|pwsh)$' { if ($Arguments -match "(?:^|\s)-f(?:i|il|ile)?\s+$quotedOrWord") { $found = [string]$Matches[1] + [string]$Matches[2] } }
        '^cmd$' { if ($Arguments -match '/[ck]\s+(?:start\s+(?:""\s+)?(?:/\S+\s+)*)?"?(?:"([^"]+)"|([^"\s&|]+))') { $found = [string]$Matches[1] + [string]$Matches[2] } }
    }
    if ($found -match '^(?i:https?|javascript|vbscript|about):') { return '' }
    return $found.Trim()
}

function Resolve-PHCommand {
    param([string]$Command, [string]$ProfilePath, [switch]$Dll)
    $expanded = Expand-PHPath -Text $Command -ProfilePath $ProfilePath
    if (-not $expanded) { return [pscustomobject]@{ Expanded = ''; Program = ''; Arguments = ''; Target = ''; State = 'Unresolved' } }
    if ($Dll) { $program = $expanded.Trim('"'); $arguments = '' }
    else { $pieces = @(Split-PHCommand $expanded); $program = $pieces[0]; $arguments = $pieces[1] }

    if ($program -notmatch '[\\/]') {
        $located = Find-PHBareFile -Name $program -Dll:$Dll
        if ($located) { $program = $located }
    }
    $target = $program
    $payload = ''
    if (-not $Dll) { $payload = Get-PHPayload -Program $program -Arguments $arguments }
    if ($payload) {
        if ($payload -notmatch '[\\/]') {
            $isRundll = (Get-PHLeaf $program) -match '^(rundll32|regsvr32)'
            $located = Find-PHBareFile -Name $payload -Dll:$isRundll
            if ($located) { $target = $located }
            elseif ($payload -match '\.\w{2,4}$') { $target = $payload }
        } else { $target = $payload }
    }
    $state = 'Unresolved'
    if ($target -match '^([A-Za-z]:[\\/]|\\\\|//)') {
        $state = Get-PHFileState $target
        if ($state -eq 'Missing' -and $target -notmatch '\.\w{2,4}$' -and (Get-PHFileState "$target.exe") -eq 'Present') { $target = "$target.exe"; $state = 'Present' }
    }
    return [pscustomobject]@{ Expanded = $expanded; Program = $program; Arguments = $arguments; Target = $target; State = $state }
}
