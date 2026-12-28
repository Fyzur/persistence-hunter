#!/usr/bin/env python3
"""Rebuilds src/data/drivers.txt from a local copy of https://github.com/magicsword-io/LOLDrivers

Run by hand on a developer's machine, never by the tool:
    python3 .github/update-driver-list.py path/to/LOLDrivers YYYY-MM-DD
"""
import pathlib
import re
import sys

import yaml

source, date = pathlib.Path(sys.argv[1]), sys.argv[2]
found = {}
for path in sorted((source / "yaml").glob("*.y*ml")):
    entry = yaml.load(path.read_text(encoding="utf-8"), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    kind = "malicious" if "malicious" in str(entry.get("Category", "")).lower() else "vulnerable"
    name = re.sub(r"[^A-Za-z0-9._-]", "", str((entry.get("Tags") or [""])[0]))[:60] or "unnamed"
    for sample in entry.get("KnownVulnerableSamples") or []:
        digest = str(sample.get("SHA256") or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", digest) and found.get(digest, ("",))[0] != "malicious":
            found[digest] = (kind, name)
lines = [
    "# Drivers known to be malicious or to have a hole that attackers use. SHA-256, kind, name.",
    "# From LOLDrivers, https://www.loldrivers.io, Apache License 2.0. See LOLDRIVERS-LICENSE.txt. Reformatted.",
    "# List date: " + date,
]
lines += [f"{digest} {kind} {name}" for digest, (kind, name) in sorted(found.items())]
(pathlib.Path(__file__).resolve().parent.parent / "src/data/drivers.txt").write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
print(len(found), "drivers,", sum(kind == "malicious" for kind, _ in found.values()), "malicious")
