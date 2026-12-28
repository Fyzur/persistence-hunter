# How it works

1. **Collect.** Read-only functions list entries from each autostart place. If one place cannot be read, the rest continue and the gap is shown in the report.
2. **Resolve.** Each command is traced to the file that really runs. For `rundll32.exe C:\x\a.dll,Start`, that is `a.dll`.
3. **Inspect.** The file's signature, hash, dates and version details are read. Files on network shares are never opened, because doing so could send your sign-in hash to another computer.
4. **Score.** Rules add points, each with a reason.
5. **Report.** Results are written as HTML, JSON, CSV or NDJSON.

## What is covered

| Type | ATT&CK | When it runs |
| --- | --- | --- |
| Boot execute | [T1547](https://attack.mitre.org/techniques/T1547/) | Windows starts |
| Driver | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Windows starts |
| LSA package | [T1547.005](https://attack.mitre.org/techniques/T1547/005/) | Windows starts |
| Planted system file | [T1574.001](https://attack.mitre.org/techniques/T1574/001/) | Windows starts |
| Print monitor | [T1547.010](https://attack.mitre.org/techniques/T1547/010/) | Windows starts |
| Print processor | [T1547.012](https://attack.mitre.org/techniques/T1547/012/) | Windows starts |
| Service | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Windows starts |
| System DLL hook | [T1574](https://attack.mitre.org/techniques/T1574/) | Windows starts |
| Time provider | [T1547.003](https://attack.mitre.org/techniques/T1547/003/) | Windows starts |
| Active Setup | [T1547.014](https://attack.mitre.org/techniques/T1547/014/) | You sign in |
| Group Policy script | [T1037](https://attack.mitre.org/techniques/T1037/) | You sign in |
| Hidden account | [T1564.002](https://attack.mitre.org/techniques/T1564/002/) | You sign in |
| Logon script | [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | You sign in |
| Remote Desktop program | [T1547](https://attack.mitre.org/techniques/T1547/) | You sign in |
| Run key | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | You sign in |
| Sign-in component | [T1556](https://attack.mitre.org/techniques/T1556/) | You sign in |
| Startup folder | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | You sign in |
| Winlogon | [T1547.004](https://attack.mitre.org/techniques/T1547/004/) | You sign in |
| BITS job | [T1197](https://attack.mitre.org/techniques/T1197/) | Schedule or event |
| Crash debugger | [T1546](https://attack.mitre.org/techniques/T1546/) | Schedule or event |
| SSH access key | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | Schedule or event |
| Scheduled task | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Schedule or event |
| Screensaver | [T1546.002](https://attack.mitre.org/techniques/T1546/002/) | Schedule or event |
| Service recovery command | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Schedule or event |
| Service started by an event | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Schedule or event |
| WMI subscription | [T1546.003](https://attack.mitre.org/techniques/T1546/003/) | Schedule or event |
| Windows maintenance command | [T1546](https://attack.mitre.org/techniques/T1546/) | Schedule or event |
| .NET hook | [T1574.012](https://attack.mitre.org/techniques/T1574/012/) | Another app opens |
| AMSI provider | [T1546](https://attack.mitre.org/techniques/T1546/) | Another app opens |
| Accessibility tool | [T1546.008](https://attack.mitre.org/techniques/T1546/008/) | Another app opens |
| AppCert DLL | [T1546.009](https://attack.mitre.org/techniques/T1546/009/) | Another app opens |
| AppInit DLL | [T1546.010](https://attack.mitre.org/techniques/T1546/010/) | Another app opens |
| Browser extension | [T1176.001](https://attack.mitre.org/techniques/T1176/001/) | Another app opens |
| COM override | [T1546.015](https://attack.mitre.org/techniques/T1546/015/) | Another app opens |
| Command Prompt AutoRun | [T1546](https://attack.mitre.org/techniques/T1546/) | Another app opens |
| Compatibility fix | [T1546.011](https://attack.mitre.org/techniques/T1546/011/) | Another app opens |
| File type hijack | [T1546.001](https://attack.mitre.org/techniques/T1546/001/) | Another app opens |
| Image File Execution Options | [T1546.012](https://attack.mitre.org/techniques/T1546/012/) | Another app opens |
| Modify button | [T1546](https://attack.mitre.org/techniques/T1546/) | Another app opens |
| Netsh helper DLL | [T1546.007](https://attack.mitre.org/techniques/T1546/007/) | Another app opens |
| Office add-in | [T1137](https://attack.mitre.org/techniques/T1137/) | Another app opens |
| PowerShell profile | [T1546.013](https://attack.mitre.org/techniques/T1546/013/) | Another app opens |
| Right-click menu add-on | [T1546.015](https://attack.mitre.org/techniques/T1546/015/) | Another app opens |
| Signature trust check | [T1553.003](https://attack.mitre.org/techniques/T1553/003/) | Another app opens |
| Tampered shortcut | [T1547.009](https://attack.mitre.org/techniques/T1547/009/) | Another app opens |

## Main scoring rules

| Warning sign | Points |
| --- | --- |
| Driver on the public list of malicious drivers | 90 |
| Windows system name in the wrong folder | 60 |
| File changed after it was signed | 60 |
| Tries to switch off Windows security checks | 60 |
| Trusted Windows program used to run remote or inline script | 50 |
| Installs a package from the internet | 45 |
| Hidden (Base64) PowerShell command | 45 |
| File name pretends to be a document | 40 |
| Driver with a known hole that attackers use | 35 |
| Downloads something | 35 |
| Runs from a network share | 35 |
| Unsigned file in a temporary or shared folder | 35 |
| No digital signature | 30 |
| Starts a program with no visible window through a Windows tool | 25 |
| File does not exist | 15 |
| Remote access tool | 15 |
| Unsigned file created in the last 7 days | 10 |

Some places add points by themselves because they are rarely used honestly. A program that replaces a lock screen tool gets 80, and a hidden scheduled task gets 70.

All rules are in [`Scoring.ps1`](../src/Private/Scoring.ps1), [`Collectors.ps1`](../src/Private/Collectors.ps1) and [`RareCollectors.ps1`](../src/Private/RareCollectors.ps1).

## The driver list

The tool carries a list of about 2,200 drivers that are known to be malicious or to have a hole attackers use, taken from [LOLDrivers](https://www.loldrivers.io/). It never goes online to check, so the list is only as new as the version you downloaded. The date is at the top of [`drivers.txt`](../src/data/drivers.txt).

## The trusted list

The report saves `trusted.json`, and the scan only reads it. An entry stays trusted only while its command and the hash of its file are exactly the same. Trusted entries keep their score and stay in every report behind a **Show trusted** tick box, because malware could add itself to the file.

## How it is tested

- Collectors run against a simulated Windows system.
- Scoring, command parsing and hostile input have their own tests.
- Safety tests read the source and reject anything that could write, run or connect.
- GitHub runs a real scan on Windows with both Windows PowerShell 5.1 and PowerShell 7, and checks that four harmless planted entries are caught.

To run the tests yourself:

```powershell
Install-Module Pester -MinimumVersion 5.6.1 -Scope CurrentUser
Invoke-Pester ./tests
```

This does a read-only scan. The test that plants entries stays off unless you set `PH_ALLOW_PLANT=1`.

## Credits

Many of the rarer places were first documented by other researchers. Thank you to:

- [persistence-info.github.io](https://persistence-info.github.io/) by Grzegorz Tworek and contributors
- [Hexacorn](https://www.hexacorn.com/) and the "Beyond good ol' Run key" series
- [SoK: Systematization, Detection, and Hunting of Windows Malware Persistence Techniques](https://conand.me/publications/vannielen-persistence-2026.pdf) (2026), for the Modify button trick
- [LOLDrivers](https://www.loldrivers.io/), whose driver list is included under the Apache License 2.0
- [MITRE ATT&CK](https://attack.mitre.org/) and [Sigma](https://sigmahq.io/)

[Autoruns](https://learn.microsoft.com/sysinternals/downloads/autoruns), [Trawler](https://github.com/joeavanzato/Trawler) and [PersistenceSniper](https://github.com/last-byte/PersistenceSniper) are good tools to compare results with.
