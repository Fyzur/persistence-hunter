# Roadmap

Ideas for future versions. No dates are promised, and the order may change. Have one to add? [Open an idea](https://github.com/Fyzur/persistence-hunter/issues/new/choose).

Everything here must keep the ground rules: read-only, no network code, nothing to install, and a reason for every point.

## Next: 0.2, less noise

- [ ] **Trusted list.** Save entries you have checked so later scans keep them out of the way. If the file or command changes, the entry comes back.
- [x] **"How to turn this off safely" for each type.** Written steps only. The tool still changes nothing.
- [ ] **One-page summary to print or attach to a ticket.** Counts, the flagged entries and the reasons.

## Then: 0.3, more places

- [x] **Browser extensions added by a policy or another program** in Chrome, Edge and Brave
- [ ] **All browser extensions**, including Firefox, with the permissions each one has (T1176)
- [x] **Office add-ins and startup templates** (T1137)
- [x] **Group Policy scripts** that run at startup and sign-in (T1037)
- [ ] **Services with weak spots**, such as files that any user can replace
- [x] **Print processors and Remote Desktop startup programs** (T1547.012, T1547)

## Later: 0.4, for security teams

- [x] **Sigma rules.** Ready-made ones, and one made from any finding
- [ ] **Known bad drivers.** Match drivers against the public LOLDrivers list, kept inside the tool so nothing is downloaded
- [ ] **Offline scans.** Read the disk of a PC that is switched off
- [ ] **Wazuh kit.** Ready-made rules and setup steps for the NDJSON output
- [ ] **Compare several PCs** and show what only one of them has
- [ ] **Practice mode.** Made-up cases to investigate, with answers, for people learning

## Before 1.0

- [ ] Sign the scripts, so Windows can show who published them
- [x] Publish releases with checksums, so people can confirm their download
- [ ] Test on Windows 10, Windows 11 and Windows Server

## Not planned

- Removing or blocking anything automatically. One wrong removal can stop Windows from starting.
- Uploading files or hashes anywhere.
