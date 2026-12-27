@{
    RootModule           = 'PersistenceHunter.psm1'
    ModuleVersion        = '0.1.0'
    GUID                 = '5b0b6b1e-4f0e-4c55-9a43-1d5f0a7c2e91'
    Author               = 'Fyzur Rahman'
    Copyright            = '(c) 2026 Fyzur Rahman and contributors. MIT License.'
    Description          = 'Read-only scanner that lists what starts automatically on Windows, flags what looks wrong and maps it to MITRE ATT&CK.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @('Invoke-PersistenceHunt')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{ PSData = @{ Tags = @('Security', 'DFIR', 'Persistence', 'ATTACK', 'Windows'); LicenseUri = 'https://opensource.org/license/mit'; ProjectUri = 'https://github.com/Fyzur/persistence-hunter' } }
}
