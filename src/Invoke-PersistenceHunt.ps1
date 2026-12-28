function Invoke-PersistenceHunt {
    <#
    .SYNOPSIS
        Lists what starts automatically on this PC and flags what looks wrong.
    .DESCRIPTION
        Reads autostart locations, checks the files behind them and writes a report.
        It is read-only: it changes no settings, runs none of what it finds and sends nothing anywhere.
    .PARAMETER OutputFolder
        Where reports go. Defaults to a PersistenceHunter folder in your user folder,
        which OneDrive does not sync.
    .PARAMETER Format
        Html, Json, Csv, or Ndjson (one JSON object per line, for a SIEM). Html and Json by default.
    .PARAMETER Baseline
        A JSON report from an earlier scan. New and changed entries are marked.
    .PARAMETER TrustedList
        A list of entries you have already checked, saved from the report. If you leave this out,
        trusted.json in the output folder is used when it exists. Trusted entries are still in the report.
    .PARAMETER Demo
        Builds a report from made-up data instead of scanning.
    .PARAMETER NoOpen
        Does not open the HTML report when finished.
    .PARAMETER PassThru
        Returns the findings as objects.
    .EXAMPLE
        Invoke-PersistenceHunt
    .EXAMPLE
        Invoke-PersistenceHunt -Baseline .\clean.json -Format Html, Csv
    #>
    [CmdletBinding()]
    param(
        [string]$OutputFolder,
        [ValidateSet('Html', 'Json', 'Csv', 'Ndjson')][string[]]$Format = @('Html', 'Json'),
        [string]$Baseline,
        [string]$TrustedList,
        [switch]$Demo,
        [switch]$NoOpen,
        [switch]$PassThru
    )

    if (-not $Demo -and -not (Test-PHIsWindows)) { throw 'Persistence Hunter scans Windows. Use -Demo to try the report on this system.' }
    if (-not $OutputFolder) { $OutputFolder = Join-Path ([Environment]::GetFolderPath('UserProfile')) 'PersistenceHunter' }
    $OutputFolder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFolder)
    if ($Baseline) { $Baseline = (Resolve-Path -LiteralPath $Baseline -ErrorAction Stop).ProviderPath }

    if ($TrustedList) { $TrustedList = (Resolve-Path -LiteralPath $TrustedList -ErrorAction Stop).ProviderPath }
    elseif (-not $Demo -and (Get-PHFileState (Join-Path $OutputFolder 'trusted.json')) -eq 'Present') { $TrustedList = Join-Path $OutputFolder 'trusted.json' }
    $trust = @()
    if ($TrustedList) { $trust = @(Read-PHTrustedList $TrustedList); Write-Host "Using the trusted list $TrustedList" }

    $script:SignatureCache = @{}
    $started = [datetime]::UtcNow
    $coverage = New-Object System.Collections.ArrayList
    $findings = New-Object System.Collections.ArrayList
    $admin = $false

    if ($Demo) {
        foreach ($finding in @(Get-PHDemoFinding)) { [void]$findings.Add($finding) }
        [void]$coverage.Add([pscustomobject]@{ Title = 'Demo data'; Status = 'OK'; Count = $findings.Count; Message = '' })
        $computer = 'DEMO-PC'
    }
    else {
        $admin = Test-PHIsAdmin
        $computer = [Environment]::MachineName
        if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { Write-Warning 'This is 32-bit PowerShell on 64-bit Windows, so some files will look missing. Use the normal PowerShell instead.' }
        $entries = New-Object System.Collections.ArrayList
        $step = 0
        foreach ($collector in $script:Collectors) {
            Write-Progress -Activity 'Persistence Hunter' -Status "Reading: $($collector.Title)" -PercentComplete ([int](30 * $step / $script:Collectors.Count))
            $step++
            $status = 'OK'; $message = ''; $found = @()
            $script:DeniedPaths.Clear()
            try { & $collector.Function | ForEach-Object { $found += $_ } }
            catch {
                # Keep whatever was read before the failure, and say plainly that this area is incomplete.
                $status = 'Incomplete'; $message = $_.Exception.Message
            }
            if ($script:DeniedPaths.Count -gt 0) {
                $status = 'Incomplete'
                $message = "$message Windows denied access to $($script:DeniedPaths.Count) location(s), including $($script:DeniedPaths[0]).".Trim()
            }
            if ($status -ne 'OK' -and -not $admin) { $message += ' Running as administrator may fix this.' }
            foreach ($item in $found) { [void]$entries.Add($item) }
            [void]$coverage.Add([pscustomobject]@{ Title = $collector.Title; Status = $status; Count = @($found).Count; Message = $message })
        }
        $step = 0
        foreach ($entry in $entries) {
            if ($step % 10 -eq 0) { Write-Progress -Activity 'Persistence Hunter' -Status "Checking files: $step of $($entries.Count)" -PercentComplete (30 + [int](70 * $step / [Math]::Max($entries.Count, 1))) }
            $step++
            try { [void]$findings.Add((ConvertTo-PHFinding -Entry $entry)) }
            catch { [void]$coverage.Add([pscustomobject]@{ Title = "Entry: $($entry.Name)"; Status = 'Incomplete'; Count = 0; Message = $_.Exception.Message }) }
        }
        Write-Progress -Activity 'Persistence Hunter' -Completed
    }

    $findings = @($findings | Sort-Object @{ Expression = 'Score'; Descending = $true }, Category, Name)
    Resolve-PHDuplicateId $findings
    Set-PHRelated $findings
    $unmatched = @(Set-PHTrusted -Findings $findings -List $trust)
    $removed = @()
    if ($Baseline) { $removed = @(Compare-PHBaseline -Findings $findings -Path $Baseline) }

    $report = [pscustomobject][ordered]@{
        Tool = 'Persistence Hunter'; Version = $script:ToolVersion; Computer = $computer; Administrator = $admin; Demo = [bool]$Demo
        Started = $started.ToString('o'); Seconds = [Math]::Round(([datetime]::UtcNow - $started).TotalSeconds, 1)
        Checks = @($script:Categories.Keys | Sort-Object); Compared = [bool]$Baseline; Removed = @($removed); TrustedList = $TrustedList; TrustedOther = @($unmatched); Coverage = @($coverage); Findings = @($findings)
    }

    [void][IO.Directory]::CreateDirectory($OutputFolder)
    $stem = Join-Path $OutputFolder ("{0}-{1:yyyyMMdd-HHmmss-fff}" -f ($computer -replace '[^\w-]', '_'), $started.ToLocalTime())
    $html = ''
    foreach ($kind in $Format | Select-Object -Unique) {
        $path = "$stem.$($kind.ToLowerInvariant())"
        switch ($kind) {
            'Html' { Write-PHFile -Path $path -Text (ConvertTo-PHHtml $report); $html = $path }
            'Json' { Write-PHFile -Path $path -Text (ConvertTo-PHJson $report) }
            'Csv' { Write-PHFile -Path $path -Text (ConvertTo-PHCsv $findings) }
            'Ndjson' { Write-PHFile -Path $path -Text ((@($findings | ForEach-Object { $_ | Select-Object @{ n = 'Tool'; e = { 'Persistence Hunter' } }, @{ n = 'Computer'; e = { $computer } }, @{ n = 'Scanned'; e = { $report.Started } }, * | ConvertTo-Json -Depth 5 -Compress }) -join "`n") + "`n") }
        }
        Write-Host "Saved $path"
    }

    $count = @{ High = 0; Review = 0; Low = 0; OK = 0 }
    $hidden = @($findings | Where-Object { $_.Trusted }).Count
    foreach ($finding in $findings) { if (-not $finding.Trusted) { $count[$finding.Level]++ } }
    Write-Host ("{0} autostart entries: {1} high, {2} to review, {3} low, {4} OK." -f $findings.Count, $count.High, $count.Review, $count.Low, $count.OK)
    if ($hidden -gt 0) { Write-Host "$hidden more on your trusted list, not counted above." }
    $gaps = @($coverage | Where-Object { $_.Status -ne 'OK' })
    if ($gaps.Count -gt 0) { Write-Warning "$($gaps.Count) area(s) could not be fully read. The report lists them." }
    if (-not $Demo -and -not $admin) { Write-Warning 'Not running as administrator, so some areas may be hidden from the scan.' }

    if ($html -and -not $NoOpen) { Invoke-Item -LiteralPath $html }
    if ($PassThru) { return $findings }
}
