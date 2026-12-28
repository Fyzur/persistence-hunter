#!/usr/bin/env bash
# Builds out/ for a release: the ZIP, its checksum and the notes. Uses only committed files.
set -euo pipefail
version=$(sed -n "s/^ *ModuleVersion *= *'\([0-9.]*\)'.*/\1/p" src/PersistenceHunter.psd1)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "No valid ModuleVersion found"; exit 1; }
grep -q "ToolVersion = '$version'" src/PersistenceHunter.psm1 || { echo "ToolVersion does not match $version"; exit 1; }
rm -rf out && mkdir out
awk -v v="## $version " 'index($0" ",v)==1{on=1;next} /^## /{on=0} on' CHANGELOG.md > out/notes.md
grep -q '[^[:space:]]' out/notes.md || { echo "CHANGELOG.md has no notes for $version"; exit 1; }
cat >> out/notes.md <<EOF

**Download:** get \`PersistenceHunter-$version.zip\` below. Before extracting, right-click it, choose Properties and tick Unblock if you see it.

To check your download, run this and compare it with \`SHA256SUMS.txt\`:

\`\`\`powershell
Get-FileHash .\\PersistenceHunter-$version.zip
\`\`\`
EOF
git archive --format=zip --prefix="PersistenceHunter-$version/" -o "out/PersistenceHunter-$version.zip" HEAD
(cd out && sha256sum "PersistenceHunter-$version.zip" > SHA256SUMS.txt)
[ -z "${GITHUB_OUTPUT:-}" ] || echo "version=$version" >> "$GITHUB_OUTPUT"
echo "Built version $version"
