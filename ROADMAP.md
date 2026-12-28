# Roadmap

Ideas for future versions. No dates are promised, and the order may change. Have one to add? [Open an idea](https://github.com/Fyzur/persistence-hunter/issues/new/choose).

Everything here must keep the ground rules: read-only, no network code, nothing to install, and a reason for every point.

## Done in 0.2

- [x] Trusted list, turn-off steps for every type, and a one-page summary to print
- [x] Office add-ins, Group Policy scripts, print processors, Remote Desktop programs, and browser extensions added by a policy or another program
- [x] Known bad drivers, from the public LOLDrivers list
- [x] Sigma rules, ready-made and made from any finding
- [x] A ready-made prompt for your own AI

## Next: 0.3, deeper checks

- [ ] **All browser extensions**, including Firefox, with the permissions each one has (T1176)
- [ ] **Services with weak spots**, such as files that any user can replace

## Later: 0.4, for security teams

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
