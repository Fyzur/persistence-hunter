<div align="center">

<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/logo-dark.svg">
    <img src="docs/logo/logo.svg" alt="Persistence Hunter" height="128">
  </picture>
</h1>

**See everything that starts by itself on a Windows PC, which parts look suspicious, and why.**

Created by [Fyzur Rahman](https://github.com/Fyzur)

[![Test](https://github.com/Fyzur/persistence-hunter/actions/workflows/test.yml/badge.svg)](https://github.com/Fyzur/persistence-hunter/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-4b2a4f.svg)](LICENSE)

[Download](#download) | [Use it](#use-it) | [What it checks](#what-it-checks) | [Is it safe?](#is-it-safe-to-run) | [User guide](docs/USER_GUIDE.md) | [How it works](docs/HOW_IT_WORKS.md)

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/report-dark.png">
  <img src="docs/report.png" alt="The report: level counts at the top, places on the left, entries on the right, and the reasons for the selected one below">
</picture>

*Demo data. Nothing in this picture is from a real PC.*

## What it is

When malware gets onto a computer, it usually wants to survive a restart. To do that it hides in one of the many places Windows uses to start programs automatically. Security teams call this **persistence**.

Persistence Hunter reads those places, checks the file behind every entry, and gives each one a score with a plain-language reason for every point. Each entry is mapped to [MITRE ATT&CK](https://attack.mitre.org/tactics/TA0003/), the shared catalog of attacker techniques.

It is for people who want to know what runs on their own PC, analysts taking a first look at a suspicious machine, and students learning how Windows persistence works.

## Why use it

| | |
| --- | --- |
| **Explains itself** | No mystery verdicts. Every point has a reason you can read. |
| **Looks widely** | 45 kinds of entry, from Run keys, services and scheduled tasks to password-stealing sign-in DLLs, Office tricks, tampered shortcuts and SSH keys. |
| **Knows bad drivers** | Checks drivers against more than 2,200 from the public [LOLDrivers](https://www.loldrivers.io/) list, without going online. |
| **Remembers what you trust** | Entries you have checked stay out of the way, and come back if the command or file changes. |
| **Shows how to turn it off** | Safe steps for every kind of entry. You do them by hand; the tool never does. |
| **Ready for your AI** | Copy a safe, ready-made prompt for one entry or all of them, with your name and PC name taken out. The tool itself never contacts an AI. |
| **Connects the dots** | Tells you when the same file starts from more than one place, so you do not remove only half of it. |
| **Writes Sigma rules** | Copy a rule from any flagged entry to look for it on other PCs, or use the [ready-made ones](sigma/README.md). |
| **Finds hidden tasks** | Spots scheduled tasks hidden from Task Scheduler, a trick used by the Tarrask malware. |
| **Decodes PowerShell** | Shows what hidden commands say, without running them. |
| **Compares scans** | Shows what is new, changed or gone since a clean scan. |
| **Changes nothing** | Read-only, with no network code, and tests that fail if that ever changes. |
| **Nothing to install** | Uses the PowerShell that comes with Windows. |
| **Works with other tools** | HTML, JSON, CSV and NDJSON output, ready for a SIEM such as Wazuh. |

## Download

> **Note:** this page describes the next version, 0.2.0. The newest release is still 0.1.1, which has fewer checks and the older look. To try the new one now, click **Code**, then **Download ZIP** at the top of this page.

You need Windows 10, Windows 11, or Windows Server 2016 or later.

**The easy way**

1. Open the [Releases page](https://github.com/Fyzur/persistence-hunter/releases) and click the `PersistenceHunter` ZIP under the newest version.
2. Right-click the ZIP and choose **Properties**. If there is an **Unblock** box, tick it and click **OK**.
3. Right-click the ZIP again and choose **Extract All**.

Each release also has a `SHA256SUMS.txt` file and a short command, so you can confirm your download was not changed.

**With Git**

```powershell
git clone https://github.com/Fyzur/persistence-hunter.git
cd persistence-hunter
```

## Use it

1. Open the extracted folder.
2. Right-click **Start-PersistenceHunter.cmd** and choose **Run as administrator**.
3. Wait for the scan. The report opens in your browser.
4. Start with the entries marked **High**, and read the **Why** tab.

Only scan computers you own or have permission to check.

Or from PowerShell:

```powershell
.\PersistenceHunter.ps1                          # scan and open the report
.\PersistenceHunter.ps1 -Demo                    # see the report with made-up data
.\PersistenceHunter.ps1 -Baseline .\clean.json   # show what changed since an earlier scan
```

The **[user guide](docs/USER_GUIDE.md)** has more examples, explains the report, and covers common problems.

## What the levels mean

| Level | Points | What to do |
| --- | --- | --- |
| High | 60 to 100 | Look at this first |
| Review | 30 to 59 | Check that you recognise it |
| Low | 10 to 29 | Minor oddity, often a leftover |
| OK | 0 to 9 | No warning signs found |

**High means "look here first", not "this is malware".** Small tools without a digital signature often land in Review.

## What it checks

| When it runs | Places |
| --- | --- |
| Windows starts | Services, drivers, boot commands, LSA packages, print monitors and processors, time providers, system DLL hooks, planted system files |
| You sign in | Run keys, Startup folders, Winlogon, Active Setup, logon and Group Policy scripts, sign-in and password DLLs, Remote Desktop programs, hidden accounts |
| Schedule or event | Scheduled tasks (including hidden ones), WMI subscriptions, BITS jobs, service recovery commands, services started by an event, crash debuggers, Windows maintenance commands, screensavers, SSH access keys |
| Another app opens | Image File Execution Options, AppInit and AppCert DLLs, COM overrides, PowerShell profiles, Netsh helpers, accessibility tools, Command Prompt AutoRun, Office add-ins and startup files, .NET hooks, file type hijacks, compatibility fixes, AMSI providers, browser extensions added from outside, Modify buttons of installed programs, tampered shortcuts, right-click menu add-ons, signature trust checks |

The full list with ATT&CK technique numbers is in [How it works](docs/HOW_IT_WORKS.md).

## Tested on real Windows

Every change runs 211 tests on a real Windows machine, with both Windows PowerShell 5.1 and PowerShell 7. That includes a full scan, and planting four harmless autostart entries to check that all are rated High.

On GitHub's clean Windows machine, this version checks 767 entries and rates 0 High, 7 Review, 12 Low and 748 OK.

## Is it safe to run?

- **Read-only.** It changes no settings and runs nothing it finds. All it creates is its own report folder and files.
- **No network code.** It never contacts a server, and never opens files on network shares. Windows itself may contact certificate servers while checking signatures. The MITRE and VirusTotal links in the report open only if you click them.
- **Enforced by tests.** [`tests/Safety.Tests.ps1`](tests/Safety.Tests.ps1) reads the source code and fails if it uses any command or .NET type outside a short approved list.
- **Hardened report.** Text found on the PC is treated as hostile. The page can run only its own script and cannot load anything.

The launcher uses `-ExecutionPolicy Bypass` for its own window only, because Windows blocks scripts by default. The scripts are not code-signed yet, so antivirus may be suspicious. Read the code before you allow it.

## What it cannot do

- It does not block or remove anything, and it does not watch in the background. Keep your antivirus on.
- It checks only the places listed above. Extensions you added inside a browser, DLLs swapped inside a program folder, and firmware are not covered.
- It sees users who are signed in, not every account on the PC.
- Malware with kernel access can lie to any tool on the same PC. In a serious incident, examine the disk from another machine.
- A signed file is not always harmless, and a clean report does not prove a PC is clean.

## Found a problem or have an idea?

**[Open a report](https://github.com/Fyzur/persistence-hunter/issues/new/choose)** and choose the type that fits. You need a free GitHub account. Issues are public, so remove personal details first.

For a security problem in the tool itself, follow [SECURITY.md](SECURITY.md) so it stays private.

The code is maintained only by the author, and pull requests are not accepted. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Author and license

Created and maintained by **Fyzur Rahman** ([@Fyzur](https://github.com/Fyzur)).

The logo is a pointer, a hunting dog that shows where something is and never touches it. This tool works the same way.

Released under the [MIT License](LICENSE). You can use, change and share it, as long as you keep the copyright notice.
