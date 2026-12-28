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

[Get started](#get-started) | [Read the report](#read-the-report) | [Do and do not](#do-and-do-not) | [What it checks](#what-it-checks) | [Is it safe?](#is-it-safe-to-run) | [User guide](docs/USER_GUIDE.md)

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/report-dark.png">
  <img src="docs/report.png" alt="The report: level counts at the top, places on the left, entries on the right, and the reasons for the selected one below">
</picture>

*Demo data. Nothing in this picture is from a real PC.*

## What it does

Malware usually wants to survive a restart, so it hides in one of the many places Windows uses to start programs by itself. Security teams call this **persistence**.

Persistence Hunter looks in those places and does four things:

1. **Finds** everything set to start by itself, across 45 kinds of entry.
2. **Scores** each one from 0 to 100, with a plain reason for every point.
3. **Explains** what to check and how to turn it off safely.
4. **Changes nothing.** You decide what to do, and you do it yourself.

It is for people who want to know what runs on their own PC, analysts taking a first look at a suspicious machine, and students learning how this works.

## Get started

You need Windows 10, Windows 11, or Windows Server 2016 or later. There is nothing to install.

**1. Download it.** Open the [Releases page](https://github.com/Fyzur/persistence-hunter/releases) and click the `PersistenceHunter` ZIP under the newest version.

**2. Unblock it.** Right-click the ZIP and choose **Properties**. If there is an **Unblock** box, tick it and click **OK**.

**3. Extract it.** Right-click the ZIP and choose **Extract All**.

**4. Run it.** Open the folder, right-click **Start-PersistenceHunter.cmd** and choose **Run as administrator**.

**5. Wait about a minute.** The report opens in your browser. It is also saved in a `PersistenceHunter` folder inside your user folder.

Each release has a `SHA256SUMS.txt` file and a short command, so you can confirm your download was not changed.

Want to look around first? Open PowerShell in the folder and run `.\PersistenceHunter.ps1 -Demo`. It shows a report with made-up data and scans nothing.

## Read the report

Start at the top. The four boxes show how many entries are at each level. Click a box to show or hide that level.

| Level | Points | What it means |
| --- | --- | --- |
| **High** | 60 to 100 | Look at this first |
| **Review** | 30 to 59 | Check that you recognise it |
| **Low** | 10 to 29 | Minor oddity, often a leftover |
| **OK** | 0 to 9 | No warning signs found |

> [!IMPORTANT]
> High means "look here first". It does not mean "this is malware". Small tools without a digital signature often land in Review.

Then click an entry. The tabs below it tell you the rest:

| Tab | What you get |
| --- | --- |
| **Why** | Every point, the reason for it, and what to check |
| **Command** | Exactly what runs, with hidden PowerShell decoded |
| **File** | Who signed it, when it appeared, its hash and the [MITRE ATT&CK](https://attack.mitre.org/tactics/TA0003/) technique |
| **Turn it off** | Safe steps for that kind of entry |
| **Ask AI** | A prompt you can copy into the AI you use |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/turn-off-dark.png">
  <img src="docs/images/turn-off.png" alt="The Turn it off tab, with steps to take first, what to do then, and what to do if it may be malware">
</picture>

## If something is flagged

1. **Do you know it?** Match the name and folder to a program you installed.
2. **Check who signed it.** A valid signature from a company you know is a good sign.
3. **Look it up.** Use the VirusTotal link, which looks up the hash and does not upload the file. Or copy the prompt from **Ask AI**.
4. **It is fine?** Click **Trust this entry**, then **Save trusted list**. Later scans keep it out of the way until its command or file changes. The [user guide](docs/USER_GUIDE.md#entries-you-trust) shows where to put the list.
5. **You do not want it?** Follow the **Turn it off** tab.
6. **It looks like malware?** Do not open the file. Disconnect the PC from the network and run a full Microsoft Defender scan, including the offline scan.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/ask-ai-dark.png">
  <img src="docs/images/ask-ai.png" alt="The Ask AI tab, with buttons to copy a prompt for one entry or for all flagged entries">
</picture>

The prompt has your user name, account id and PC name taken out. The tool never contacts an AI. You copy the text, you read it, and you decide whether to send it.

## Do and do not

| Do | Do not |
| --- | --- |
| Run it as administrator, or some places stay hidden | Delete something only because it scored high. Removing the wrong service or driver can stop Windows from starting |
| Create a restore point before you turn anything off | Open or run a flagged file to see what it does |
| Scan only computers you own or have permission to check | Scan a work PC without asking your security team |
| Keep your antivirus on | Treat a clean report as proof that a PC is clean |
| Read a report or an AI prompt before you share it | Post a full report in public. It has your PC name, user names and installed software |
| Check what an AI tells you before you act on it | Trust an entry you have not checked |

## More it can do

- **Compares scans.** Keep a report from a clean PC, and later see what is new, changed or gone.
- **Connects the dots.** Tells you when the same file starts from more than one place, so you do not remove only half of it.
- **Knows bad drivers.** Checks against more than 2,200 from the public [LOLDrivers](https://www.loldrivers.io/) list, without going online.
- **Finds hidden scheduled tasks**, a trick used by the Tarrask malware.
- **Writes Sigma rules.** Copy a detection rule from any flagged entry, or use the [ready-made ones](sigma/README.md).
- **Prints a short summary** for a ticket or a file.
- **Works with other tools.** HTML, JSON, CSV and NDJSON output, ready for a SIEM such as Wazuh.

<details>
<summary><b>PowerShell commands and options</b></summary>

```powershell
.\PersistenceHunter.ps1                          # scan and open the report
.\PersistenceHunter.ps1 -Demo                    # made-up data, scans nothing
.\PersistenceHunter.ps1 -Baseline .\clean.json   # show what changed since an earlier scan
.\PersistenceHunter.ps1 -Format Html, Csv        # get a spreadsheet as well
```

| Option | What it does |
| --- | --- |
| `-OutputFolder` | Where reports are saved |
| `-Format` | `Html`, `Json`, `Csv`, `Ndjson`. Html and Json by default |
| `-Baseline` | An earlier JSON report to compare with |
| `-TrustedList` | A trusted list kept somewhere else |
| `-Demo` | Uses made-up data and scans nothing |
| `-NoOpen` | Does not open the report |
| `-PassThru` | Returns the findings to PowerShell |

If Windows says scripts are disabled, use the `.cmd` file, or see [common problems](docs/USER_GUIDE.md#common-problems).

</details>

## What it checks

| When it runs | Examples |
| --- | --- |
| **Windows starts** | Services, drivers, boot commands, password-handling DLLs, planted system files |
| **You sign in** | Run keys, Startup folders, Winlogon, logon scripts, sign-in components, hidden accounts |
| **On a schedule or event** | Scheduled tasks, WMI subscriptions, BITS jobs, crash debuggers, SSH access keys |
| **Another app opens** | Program hijacks, Office add-ins, browser extensions added from outside, tampered shortcuts, file type hijacks |

<details>
<summary><b>All 45 kinds of entry</b></summary>

**Windows starts:** Boot execute, Driver, LSA package, Planted system file, Print monitor, Print processor, Service, System DLL hook, Time provider

**You sign in:** Active Setup, Group Policy script, Hidden account, Logon script, Remote Desktop program, Run key, Sign-in component, Startup folder, Winlogon

**On a schedule or event:** BITS job, Crash debugger, Scheduled task, Screensaver, Service recovery command, Service started by an event, SSH access key, Windows maintenance command, WMI subscription

**Another app opens:** .NET hook, Accessibility tool, AMSI provider, AppCert DLL, AppInit DLL, Browser extension, COM override, Command Prompt AutoRun, Compatibility fix, File type hijack, Image File Execution Options, Modify button, Netsh helper DLL, Office add-in, PowerShell profile, Right-click menu add-on, Signature trust check, Tampered shortcut

The ATT&CK technique for each one is in [How it works](docs/HOW_IT_WORKS.md).

</details>

## Is it safe to run?

- **Read-only.** It changes no settings and runs nothing it finds. All it creates is its own report folder and files.
- **No network code.** It never contacts a server and never opens files on network shares. Windows itself may contact certificate servers while checking signatures.
- **Enforced by tests.** [One set of tests](tests/Safety.Tests.ps1) reads the source code and fails if it uses anything outside a short approved list.
- **Hardened report.** Text found on the PC is treated as hostile. The page can run only its own script and cannot load anything.
- **Tested on real Windows.** Every change runs 211 tests there, with Windows PowerShell 5.1 and PowerShell 7. They include a full scan and four harmless planted entries that must be caught.

> [!WARNING]
> The scripts are not code-signed yet, so Windows or your antivirus may warn you. The launcher uses `-ExecutionPolicy Bypass` for its own window only. Read the code before you allow it.

## What it cannot do

- It does not block or remove anything, and it does not watch in the background.
- It does not cover extensions you added inside a browser, DLLs swapped inside a program folder, or firmware.
- It sees users who are signed in, not every account on the PC.
- Malware with kernel access can lie to any tool on the same PC. In a serious incident, examine the disk from another machine.
- A signed file is not always harmless.

## Help and ideas

- **Something wrong, or an idea?** [Open a report](https://github.com/Fyzur/persistence-hunter/issues/new/choose). Issues are public, so remove personal details first.
- **A security problem in the tool?** Follow [SECURITY.md](SECURITY.md) so it stays private.
- **More detail:** [User guide](docs/USER_GUIDE.md), [How it works](docs/HOW_IT_WORKS.md), [Roadmap](ROADMAP.md), [Changelog](CHANGELOG.md)

The code is maintained only by the author, and pull requests are not accepted. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Author and license

Created and maintained by **Fyzur Rahman** ([@Fyzur](https://github.com/Fyzur)).

The logo is a pointer, a hunting dog that shows where something is and never touches it. This tool works the same way.

Released under the [MIT License](LICENSE). You can use, change and share it, as long as you keep the copyright notice. The driver list comes from LOLDrivers under the [Apache License 2.0](src/data/LOLDRIVERS-LICENSE.txt).
