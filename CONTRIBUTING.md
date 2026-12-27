# Contributing

You can work on most of this without a Windows PC: `./PersistenceHunter.ps1 -Demo` runs anywhere PowerShell 7 does, and the collector tests use a simulated Windows system.

## Run the tests

```powershell
Install-Module Pester -MinimumVersion 5.6.1 -Scope CurrentUser
Install-Module PSScriptAnalyzer -Scope CurrentUser
Invoke-Pester ./tests
Invoke-ScriptAnalyzer ./src -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
```

On Windows this also does a real, read-only scan. The tests that add harmless entries to the system only run if you set `PH_ALLOW_PLANT=1`. GitHub does that for you on a throwaway machine.

## Where things are

| File | Job |
| --- | --- |
| `src/Private/System.ps1` | Every read from Windows |
| `src/Private/Collectors.ps1` | One function per group of autostart places |
| `src/Private/Commands.ps1` | Works out which file a command runs |
| `src/Private/Scoring.ps1` | Rules and points |
| `src/Private/Output.ps1` | HTML, JSON, CSV and baseline comparison |
| `src/report/` | The report page |

## Add a check

1. Add a row to `Categories.ps1`.
2. Write a `Get-PH...` collector that returns `New-PHEntry` objects, and register it in `$script:Collectors`.
3. Add a simulated entry and a test in `tests/Collectors.Tests.ps1`.
4. Add it to the table in the README.

## Ground rules

- **Stay read-only.** No changes to the system, no network access, no running what is found, no downloaded or compiled files.
- **Work in Windows PowerShell 5.1.** That rules out `?:`, `??` and `&&`.
- **No dependencies.** People should be able to read all of it.
- If `Safety.Tests.ps1` fails, change your code rather than the test. If the approved list really must grow, make that its own pull request and explain why.
- Never attach a real report to an issue. Use made-up paths and names.

## For maintainers

Turn on branch protection for `main`: require the Test workflow and one review. Give extra attention to pull requests that touch `tests/Safety.Tests.ps1`, `.github/` or `Start-PersistenceHunter.cmd`.
