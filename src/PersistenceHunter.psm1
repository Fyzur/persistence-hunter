Set-StrictMode -Version 2.0

$script:ModuleRoot = $PSScriptRoot
$script:ToolVersion = '0.1.1'
$script:SignatureCache = @{}
$script:DriverList = $null

foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'Private') -Filter '*.ps1' | Sort-Object Name)) {
    . $file.FullName
}
. (Join-Path $PSScriptRoot 'Invoke-PersistenceHunt.ps1')

Export-ModuleMember -Function 'Invoke-PersistenceHunt'
