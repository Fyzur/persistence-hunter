# Every read from the operating system goes through this file, so the rest of the
# code can be tested without Windows. Nothing here writes, deletes or starts anything.

# Places Windows refused to let us read. One locked key must not stop the rest of a scan,
# but it must not be hidden either, so each one is counted and shown in the report.
$script:DeniedPaths = New-Object System.Collections.ArrayList

function Add-PHDenied { param([string]$Path) if (-not $script:DeniedPaths.Contains($Path)) { [void]$script:DeniedPaths.Add($Path) } }

function Get-PHWindowsDirectory {
    if ($env:SystemRoot) { return $env:SystemRoot.TrimEnd('\') }
    return 'C:\Windows'
}

function Test-PHIsWindows { return ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) }

function Test-PHIsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Open-PHRegistryKey {
    # Opens a key read-only. Returns $null when it does not exist or access is denied (which is recorded).
    param([ValidateSet('HKLM', 'HKU')][string]$Hive, [string]$Path, [ValidateSet(32, 64)][int]$View = 64)
    $hiveId = [Microsoft.Win32.RegistryHive]::LocalMachine
    if ($Hive -eq 'HKU') { $hiveId = [Microsoft.Win32.RegistryHive]::Users }
    $viewId = [Microsoft.Win32.RegistryView]::Registry64
    if ($View -eq 32) { $viewId = [Microsoft.Win32.RegistryView]::Registry32 }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hiveId, $viewId)
    try { return $base.OpenSubKey($Path, $false) }
    catch [Security.SecurityException] { Add-PHDenied "$Hive\$Path"; return $null }
    catch [UnauthorizedAccessException] { Add-PHDenied "$Hive\$Path"; return $null }
    finally { $base.Dispose() }
}

function Get-PHRegistryValue {
    # Lists the values in a key as Name/Value objects. Environment variables are left unexpanded.
    param([string]$Hive, [string]$Path, [int]$View = 64)
    $key = Open-PHRegistryKey -Hive $Hive -Path $Path -View $View
    if ($null -eq $key) { return }
    try {
        foreach ($name in $key.GetValueNames()) {
            [pscustomobject]@{
                Name  = $name
                Value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            }
        }
    } finally { $key.Dispose() }
}

function Get-PHRegistrySubKey {
    param([string]$Hive, [string]$Path, [int]$View = 64)
    $key = $null
    if ($Path) { $key = Open-PHRegistryKey -Hive $Hive -Path $Path -View $View }
    else { $key = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::Users, [Microsoft.Win32.RegistryView]::Registry64) }
    if ($null -eq $key) { return }
    try { $key.GetSubKeyNames() } finally { $key.Dispose() }
}

function Get-PHRegistryData {
    # Reads one named value, or $null.
    param([string]$Hive, [string]$Path, [string]$Name, [int]$View = 64)
    foreach ($item in @(Get-PHRegistryValue -Hive $Hive -Path $Path -View $View)) {
        if ($null -ne $item -and $item.Name -eq $Name) { return $item.Value }
    }
    return $null
}

function Get-PHScheduledTask { Get-ScheduledTask -ErrorAction Stop }

function Get-PHWmiInstance {
    param([string]$Namespace, [string]$ClassName)
    try { Get-CimInstance -Namespace $Namespace -ClassName $ClassName -ErrorAction Stop }
    catch [Microsoft.Management.Infrastructure.CimException] {
        # A namespace without this consumer type simply has no such subscriptions.
        if ([string]$_.Exception.NativeErrorCode -notin @('InvalidClass', 'NotFound')) { throw }
    }
}

function Get-PHBitsJob {
    param([bool]$AllUsers)
    if ($AllUsers) { Get-BitsTransfer -AllUsers -ErrorAction Stop } else { Get-BitsTransfer -ErrorAction Stop }
}

function Get-PHFolderFile {
    param([string]$Path)
    if (Test-PHNetworkPath $Path) { return }
    try { [IO.Directory]::GetFiles($Path) }
    catch [IO.DirectoryNotFoundException] { return }
    catch [UnauthorizedAccessException] { Add-PHDenied $Path }
}

function Get-PHShortcut {
    # Loads a .lnk file and reads its target. It does not follow or launch it.
    param([string]$Path)
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($Path)
    return [pscustomobject]@{ Target = [string]$link.TargetPath; Arguments = [string]$link.Arguments }
}

function Test-PHNetworkPath {
    # Touching \\server\share would send the user's sign-in hash to that server, so such paths are never opened.
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return $false }
    $normal = $Path.Replace('/', '\')
    if ($normal -match '^\\\\[?.]\\[A-Za-z]:\\') { $normal = $normal.Substring(4) }
    if ($normal.StartsWith('\\')) { return $true }
    if ($normal -match '^([A-Za-z]):' -and (Get-PHDriveType $Matches[1]) -eq 'Network') { return $true }
    return $false
}

function Get-PHDriveType {
    param([string]$Letter)
    if (-not (Test-PHIsWindows)) { return 'Fixed' }
    return [string](New-Object IO.DriveInfo($Letter)).DriveType
}

function Get-PHFileState {
    # Present, Missing, Denied or Network.
    param([string]$Path)
    if (Test-PHNetworkPath $Path) { return 'Network' }
    try {
        $attributes = [IO.File]::GetAttributes($Path)
        if (($attributes -band [IO.FileAttributes]::Directory) -eq [IO.FileAttributes]::Directory) { return 'Missing' }
        return 'Present'
    }
    catch [UnauthorizedAccessException] { return 'Denied' }
    catch { return 'Missing' }
}

function Get-PHFileFact {
    # Signature, hash, dates and version details for one file.
    param([string]$Path)
    $fact = [ordered]@{
        Signature = 'NotChecked'; Signer = ''; Sha256 = ''; Created = ''; Modified = ''
        Company = ''; Description = ''; OriginalName = ''; Size = 0
    }
    try {
        $info = New-Object IO.FileInfo($Path)
        $fact.Created = $info.CreationTimeUtc.ToString('o')
        $fact.Modified = $info.LastWriteTimeUtc.ToString('o')
        $fact.Size = $info.Length
        $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
        $fact.Company = [string]$version.CompanyName
        $fact.Description = [string]$version.FileDescription
        $fact.OriginalName = [string]$version.OriginalFilename
    } catch { Write-Verbose "Could not read details of ${Path}: $($_.Exception.Message)" }
    try {
        $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $fact.Signature = [string]$signature.Status
        if ($null -ne $signature.SignerCertificate) { $fact.Signer = [string]$signature.SignerCertificate.Subject }
    } catch { Write-Verbose "Could not check the signature of ${Path}: $($_.Exception.Message)" }
    try { $fact.Sha256 = [string](Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash }
    catch { Write-Verbose "Could not hash ${Path}: $($_.Exception.Message)" }
    return [pscustomobject]$fact
}

function Get-PHFileHashText {
    param([string]$Path)
    try { return [string](Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { return '' }
}

function Get-PHDriverVerdict {
    # Looks a hash up in the driver list that ships with the tool. Returns for example 'vulnerable name.sys', or ''.
    param([string]$Sha256)
    if (-not $Sha256) { return '' }
    if ($null -eq $script:DriverList) {
        $script:DriverList = @{}
        foreach ($line in [IO.File]::ReadAllLines((Join-Path $script:ModuleRoot 'data/drivers.txt'))) {
            if ($line.Length -gt 66 -and -not $line.StartsWith('#')) { $script:DriverList[$line.Substring(0, 64)] = $line.Substring(65) }
        }
    }
    return [string]$script:DriverList[$Sha256.ToLowerInvariant()]
}

function Get-PHScriptText {
    # First 256 KB of a script, used only for pattern checks. The text itself is never put in the report.
    param([string]$Path)
    $stream = $null
    try {
        $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
        $stream = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
        $buffer = New-Object byte[] 262144
        $read = $stream.Read($buffer, 0, $buffer.Length)
        # Dropping NUL bytes makes UTF-16 scripts readable for matching purposes.
        return [Text.Encoding]::UTF8.GetString($buffer, 0, $read).Replace([string][char]0, '')
    } catch { return '' }
    finally { if ($null -ne $stream) { $stream.Dispose() } }
}
