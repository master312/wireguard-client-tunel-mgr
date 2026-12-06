#!/usr/bin/env bash
# Build the release: dist/lab-tunnel-manager-<version>.zip and its .sha256.
# Runs the quick checks first and refuses to build if any of them fails.
#   ./package.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

# What goes into the release: the program, the page, the scripts and the README. No tests.
FILES=(lab_tunnel_manager.py install.sh upgrade.sh uninstall.sh common.sh README.md web/index.html web/app.js web/style.css)
EXECUTABLE=(lab_tunnel_manager.py install.sh upgrade.sh uninstall.sh)

version=$(python3 -I lab_tunnel_manager.py version | awk '{print $NF}')
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Odd version: '$version'" >&2; exit 1; }
name="lab-tunnel-manager-$version"
zip="dist/$name.zip"

echo "Checking $name"
for f in "${FILES[@]}"; do [[ -f $f ]] || { echo "Missing $f" >&2; exit 1; }; done
for f in *.sh; do bash -n "$f"; done
python3 -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read(), sys.argv[1])' lab_tunnel_manager.py
python3 -B -m unittest discover -s tests -q 2>&1 | tail -1
echo "  ok"

mkdir -p dist
python3 -I - "$zip" "$name" "${FILES[*]}" "${EXECUTABLE[*]}" <<'EOF'
import os, sys, zipfile
zip_path, top, files, executable = sys.argv[1], sys.argv[2], sys.argv[3].split(), set(sys.argv[4].split())
with zipfile.ZipFile(zip_path + '.tmp', 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for f in files:
        info = zipfile.ZipInfo.from_file(f, f'{top}/{f}')
        info.external_attr = (0o100755 if f in executable else 0o100644) << 16  # unzip keeps these
        info.compress_type = zipfile.ZIP_DEFLATED
        with open(f, 'rb') as src:
            z.writestr(info, src.read())
os.replace(zip_path + '.tmp', zip_path)
EOF
(cd dist && sha256sum "$name.zip" > "$name.zip.sha256")

echo
echo "Built $zip ($(du -h "$zip" | cut -f1))"
cat "dist/$name.zip.sha256"
cat <<EOF

To install on the VM:
    scp $zip <vm>:
    ssh <vm>
    unzip $name.zip        # or: python3 -m zipfile -e $name.zip .
    sudo bash $name/install.sh
EOF
