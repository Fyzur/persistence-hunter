# The trusted list: entries the person has checked. The report page makes the file; this only reads it.
# An entry stays trusted only while its command and its file are exactly the same.

function Get-PHTrustKey {
    param([string]$Id, [string]$Command, [string]$Sha256)
    return (($Id -replace '-\d+$', '') + "`n" + $Command + "`n" + $Sha256).ToLowerInvariant()
}

function Read-PHTrustedList {
    param([string]$Path)
    if ((New-Object IO.FileInfo($Path)).Length -gt 1MB) { throw 'The trusted list is too large to be a Persistence Hunter trusted list.' }
    $wrong = 'This is not a Persistence Hunter trusted list.'
    try { $list = [IO.File]::ReadAllText($Path) | ConvertFrom-Json } catch { throw $wrong }
    if ($null -eq $list -or @($list.PSObject.Properties | ForEach-Object { $_.Name }) -notcontains 'Tool' -or $list.Tool -ne 'Persistence Hunter trusted list') { throw $wrong }
    foreach ($item in @($list.Entries)) {
        if ($null -eq $item) { continue }
        [pscustomobject]@{ Id = [string]$item.Id; Name = [string]$item.Name; Category = [string]$item.Category; Command = [string]$item.Command; Sha256 = [string]$item.Sha256; Added = [string]$item.Added }
    }
}

function Set-PHTrusted {
    # Marks trusted findings. Returns list entries that matched nothing, so saving the list again does not lose them.
    param([object[]]$Findings, [object[]]$List)
    $trusted = @{}
    foreach ($item in $List) { $trusted[(Get-PHTrustKey $item.Id $item.Command $item.Sha256)] = $item }
    foreach ($finding in $Findings) {
        $key = Get-PHTrustKey $finding.Id $finding.Command $finding.Sha256
        if ($trusted.ContainsKey($key)) { $finding.Trusted = $true; $trusted[$key] = $null }
    }
    return @($trusted.Values | Where-Object { $null -ne $_ })
}
