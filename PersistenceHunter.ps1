<#
.SYNOPSIS
    Runs Persistence Hunter. See Get-Help .\PersistenceHunter.ps1 -Detailed.
.NOTES
    Created by Fyzur Rahman. https://github.com/Fyzur/persistence-hunter
.EXAMPLE
    .\PersistenceHunter.ps1
.EXAMPLE
    .\PersistenceHunter.ps1 -Demo
.EXAMPLE
    .\PersistenceHunter.ps1 -Baseline .\clean.json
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
Import-Module (Join-Path $PSScriptRoot 'src/PersistenceHunter.psd1') -Force
Invoke-PersistenceHunt @PSBoundParameters
