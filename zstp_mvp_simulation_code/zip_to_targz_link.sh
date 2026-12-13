#!/usr/bin/env bash
# Convert a zip into a real .tar.gz and point a stable symlink at it.
#
# Usage:
#   ./zip_to_targz_link.sh <file.zip> [link_name.tar.gz]
#
# Example:
#   ./zip_to_targz_link.sh simulation_poc_20261205_1830.zip
#   -> creates simulation_poc_20261205_1830.tar.gz
#   -> simulation_poc.tar.gz -> simulation_poc_20261205_1830.tar.gz
#
# If link_name is omitted, the trailing _YYYYMMDD_HHMM timestamp is stripped
# from the zip name (simulation_poc_20261205_1830 -> simulation_poc.tar.gz).

set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "Usage: $0 <file.zip> [link_name.tar.gz]" >&2
    exit 1
fi

zip_path=$1
[[ -f "$zip_path" ]] || { echo "Error: '$zip_path' not found" >&2; exit 1; }

for cmd in unzip tar file; do
    command -v "$cmd" >/dev/null || { echo "Error: '$cmd' is not installed" >&2; exit 1; }
done

# Work in the zip's directory so the symlink target stays relative
dir=$(cd "$(dirname "$zip_path")" && pwd)
zip_name=$(basename "$zip_path")
base=${zip_name%.zip}
targz_name="${base}.tar.gz"

if [[ $# -eq 2 ]]; then
    link_name=$2
else
    link_name="$(sed -E 's/_[0-9]{8}_[0-9]{4,6}$//' <<<"$base").tar.gz"
fi

if [[ "$link_name" == "$targz_name" ]]; then
    echo "Error: link name would equal the archive name ($targz_name); pass a link name" >&2
    exit 1
fi

cd "$dir"

# Temporary extract dir, always cleaned up (even on error or Ctrl-C)
tmp_dir=$(mktemp -d "${dir}/tmp_sim.XXXXXX")
trap 'rm -rf "$tmp_dir" "${targz_name}.part" "${link_name}.new"' EXIT

echo "Extracting $zip_name ..."
unzip -q "$zip_name" -d "$tmp_dir"

echo "Creating $targz_name ..."
tar -czf "${targz_name}.part" -C "$tmp_dir" .
mv -f "${targz_name}.part" "$targz_name"

# Verify the archive is readable before pointing the link at it
tar -tzf "$targz_name" >/dev/null

# Atomic symlink swap: downloads never see a missing or half-updated link
#   GNU mv (Linux): -T   BSD mv (macOS): -h   (both: don't follow an existing link)
ln -sfn "$targz_name" "${link_name}.new"
if mv --version >/dev/null 2>&1; then
    mv -Tf "${link_name}.new" "$link_name"
else
    mv -fh "${link_name}.new" "$link_name"
fi

echo
ls -l "$link_name"
file -L "$link_name"
