# Changelog

## 0.2.0 (2026-12-28)

Checks almost twice as many places, tells you what to do about what it finds, and has a new look. It is still read-only, with no network code.

**Finds more**

- 45 kinds of entry, up from 24. New ones include tampered shortcuts, planted system files, sign-in and password DLLs, Office add-ins, browser extensions added from outside, file type hijacks, SSH access keys and hidden accounts
- Checks drivers against more than 2,200 known bad ones from the public LOLDrivers list, without going online
- Points out remote access tools, hidden-window tricks and installers that run from the internet
- Warns when the same file starts from more than one place

**Helps you act**

- **Turn it off** tab with safe steps for every kind of entry
- **Ask AI** tab with a ready-made prompt. Your user name, account id and PC name are taken out, and the tool never contacts an AI itself
- **Trusted list.** Entries you have checked stay out of the way, and come back if the command or file changes
- **Copy Sigma rule** for flagged entries, and 11 ready-made Sigma rules. These are experimental, so test them first
- **Print summary**, a short page for a ticket or a file

**Easier to read**

- New report design, with level counts at the top that also work as filters
- **Hide Microsoft-signed**, to see only what other companies added
- A logo: a pointer, the hunting dog that shows where something is and never touches it
- A new README with step-by-step instructions

**Coming from an older version?** You can keep your old JSON report as a baseline. Kinds of entry it never looked for are marked "Not checked before" instead of "New". The first scan takes longer than before, because it checks more files.

The scripts are not signed yet, so Windows or your antivirus may warn you about them.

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
