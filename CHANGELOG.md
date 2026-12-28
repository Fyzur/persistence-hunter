# Changelog

## Unreleased

- A logo: a pointer, the hunting dog that shows where something is and never touches it
- The logo is in the report's title bar and the README
- A cleaner report: level counts at the top that also work as filters, the score beside every entry, and what to check next to the reasons
- A clearer README, with a dark picture for dark mode
- 21 more kinds of entry, 45 in total: tampered shortcuts, planted system files, SSH access keys, hidden accounts, right-click menu add-ons, signature trust checks, sign-in and password DLLs, Office add-ins and startup files, browser extensions added from outside, file type hijacks, Group Policy scripts, .NET hooks, AMSI providers, crash debuggers, compatibility fixes, print processors, Remote Desktop programs, system DLL hooks, Windows maintenance commands, services started by an event, and the Modify button of installed programs
- Also reads the old Load and Run values, policy shells, mpnotify and the boot verification program
- Checks drivers against more than 2,200 known bad ones from LOLDrivers, without going online
- A **trusted list**. Entries you have checked stay out of the way, and come back if the command or file changes
- **Print summary**, a short page for a ticket or a file
- An **Ask AI** tab with a ready-made prompt, with personal names taken out
- A **Turn it off** tab with safe steps for every kind of entry
- Warns when the same file starts from more than one place
- **Copy Sigma rule** for flagged entries, and 11 ready-made Sigma rules in the sigma folder
- Points out remote access tools, hidden-window tricks and installers that run from the internet
- **Hide Microsoft-signed** in the report
- Comparing with an older scan marks new kinds of entry as "Not checked before" instead of "New"

## 0.1.1 (2026-12-28)

An easier and safer download. The scanner itself works the same as 0.1.0.

- Each release now has its own ZIP, named after the version
- A SHA-256 checksum, so you can confirm your download was not changed
- Clearer download steps

This is still an early version, and the scripts are not signed yet. Windows or your antivirus may warn you about them.

## 0.1.0 (2026-12-27)

First release, by Fyzur Rahman.

- Checks 24 kinds of autostart entry and maps each to MITRE ATT&CK
- Scores entries with a reason for every point
- Interactive offline report, plus JSON, CSV and NDJSON
- Comparison with an earlier scan
- Demo mode
