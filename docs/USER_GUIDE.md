# User guide

## Your first scan

1. Right-click **Start-PersistenceHunter.cmd** and choose **Run as administrator**. Windows asks for permission because some places can only be read by an administrator.
2. A window shows progress. When it finishes, the report opens in your browser.
3. Reports are saved in a `PersistenceHunter` folder inside your user folder, such as `C:\Users\you\PersistenceHunter`.

Want to look around first? `.\PersistenceHunter.ps1 -Demo` makes a report from made-up data.

## Reading the report

- **Left:** places things start from, grouped by when they run. Click one to filter.
- **Top:** how many entries are at each level. Click a level to show or hide it, or type in **Find** to search names, paths, publishers and hashes.
- **Middle:** the entries, with each score beside its level. Click a column heading to sort. The arrow keys move through the list.
- **Bottom:** the selected entry.
  - **Why** lists each warning sign and its points, and what to check next.
  - **Command** shows exactly what runs, with hidden PowerShell decoded.
  - **File** shows the signature, dates, hash and ATT&CK technique.
  - **Ask AI** has a ready-made prompt to copy into the AI you use. It takes out your user name, account id and PC name. Read it before you send it, and check the answer before you change anything. The tool itself never contacts an AI.
  - **Turn it off** gives safe steps for that kind of entry. The tool never changes anything itself.
- **Status bar:** click the areas link to see whether any place could not be read.

**Copy summary** copies the details for a ticket or a message. **Copy Sigma rule** makes a detection rule from the entry, so a security team can look for it on other PCs. Test the rule before relying on it.

**Print summary** makes a short page with the counts and the entries that need attention.

## Entries you trust

1. Select an entry you have checked and click **Trust this entry**. Do this only when you know what it is.
2. When you are done, click **Save trusted list**. Your browser saves `trusted.json`, usually in Downloads.
3. Move it to the `PersistenceHunter` folder in your user folder. Later scans use it by themselves.

If the command or the file of a trusted entry changes, it comes back. That includes normal updates, so a few will return now and then. Tick **Show trusted** to see everything on the list. If something is there that you did not add, treat it as a warning sign.

You can also keep the list somewhere else: `.\PersistenceHunter.ps1 -TrustedList D:\lists\trusted.json`

## Hiding Microsoft entries

Tick **Hide Microsoft-signed** to see only what other companies added. Remember that attackers can start their own code through Microsoft programs, so untick it before you finish.

## Working through a flagged entry

1. **Do you recognise it?** Match the name and folder to software you installed.
2. **Is it signed?** A valid signature from a company you know is a good sign. A broken one is a bad sign.
3. **Where does it live?** Programs belong in `Program Files` or `Windows`. Temp, Downloads and Public folders are unusual.
4. **Look up the hash.** The File tab has the SHA-256, and there is a VirusTotal link. Looking up a hash does not upload the file.
5. **Still suspicious?** Do not open or run the file. On a work PC, stop and tell your security team. On your own PC, disconnect from the internet and run a full scan with Microsoft Defender, including the offline scan.

Do not delete an entry just because it scored high. Removing the wrong service or driver can stop Windows from starting.

## Copy-and-paste examples

```powershell
# Scan and open the report
.\PersistenceHunter.ps1

# Scan without opening the browser, and choose where reports go
.\PersistenceHunter.ps1 -NoOpen -OutputFolder C:\Reports

# Get a spreadsheet as well
.\PersistenceHunter.ps1 -Format Html, Csv

# One JSON object per line, for Wazuh or another SIEM
.\PersistenceHunter.ps1 -Format Ndjson -NoOpen -OutputFolder C:\Reports

# Show only the High entries in the PowerShell window
.\PersistenceHunter.ps1 -NoOpen -PassThru | Where-Object Level -eq 'High' | Format-List Name, Command, Target
```

If Windows says scripts are disabled, start it this way. It affects this one run and changes no setting:

```powershell
powershell -ExecutionPolicy Bypass -File .\PersistenceHunter.ps1
```

## Spotting changes over time

1. Scan while the PC is in a state you trust, and keep the `.json` report. That is your baseline.
2. Later, scan again and compare:

```powershell
.\PersistenceHunter.ps1 -Baseline C:\Reports\clean.json
```

New and changed entries are marked, and you can filter to just those. The status bar lists entries that are gone.

## All the options

| Option | What it does |
| --- | --- |
| `-OutputFolder` | Where reports are saved |
| `-Format` | `Html`, `Json`, `Csv`, `Ndjson`. Html and Json by default |
| `-Baseline` | An earlier JSON report to compare with |
| `-TrustedList` | A trusted list kept somewhere else |
| `-Demo` | Uses made-up data and scans nothing |
| `-NoOpen` | Does not open the report |
| `-PassThru` | Returns the findings to PowerShell |

## Common problems

| Problem | Fix |
| --- | --- |
| "Windows protected your PC" | Delete the extracted folder, tick **Unblock** in the ZIP's Properties, and extract again |
| Antivirus flags it | Check which file and rule it names. Compare the file with this repository, then decide. Please [report it](https://github.com/Fyzur/persistence-hunter/issues/new/choose) with the detection name |
| "Running scripts is disabled" | Use the `.cmd` file, or the command shown above |
| Some areas were not fully read | Run it as administrator. A few keys stay locked even then, and the report names them |
| A program I trust is flagged | Click **Trust this entry**, then **Save trusted list**. If the rule looks wrong, [report it](https://github.com/Fyzur/persistence-hunter/issues/new/choose) |

## Privacy

Nothing is uploaded. Reports contain your PC name, user names and installed software, so remove personal details before you share one.
