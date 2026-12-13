#!/usr/bin/env bash
# Convert a zip into a real .tar.gz and make a stable-named COPY of it.
# (A copy, not a symlink, so it works on GitHub and anywhere else that
#  doesn't follow symlinks.)
#
# Usage:
#   ./zip_to_targz_link.sh <file.zip|file.tar.gz> [stable_name.tar.gz]
#
# Given a .tar.gz (or .tgz), conversion is skipped and only the copy is made.
#
# Example:
#   ./zip_to_targz_link.sh simulation_poc_20261205_1830.zip
#   -> creates simulation_poc_20261205_1830.tar.gz
#   -> copies it to simulation_poc.tar.gz
#
# If stable_name is omitted, the trailing _YYYYMMDD_HHMM timestamp is stripped
# from the zip name (simulation_poc_20261205_1830 -> simulation_poc.tar.gz).

set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "Usage: $0 <file.zip> [stable_name.tar.gz]" >&2
    exit 1
fi

zip_path=$1
[[ -f "$zip_path" ]] || { echo "Error: '$zip_path' not found" >&2; exit 1; }

for cmd in unzip tar file; do
    command -v "$cmd" >/dev/null || { echo "Error: '$cmd' is not installed" >&2; exit 1; }
done

dir=$(cd "$(dirname "$zip_path")" && pwd)
zip_name=$(basename "$zip_path")

case "$zip_name" in
    *.zip)    base=${zip_name%.zip};    need_convert=1 ;;
    *.tar.gz) base=${zip_name%.tar.gz}; need_convert=0 ;;
    *.tgz)    base=${zip_name%.tgz};    need_convert=0 ;;
    *) echo "Error: input must be .zip, .tar.gz or .tgz" >&2; exit 1 ;;
esac
targz_name="${base}.tar.gz"
[[ $need_convert -eq 0 && "$zip_name" == *.tgz ]] && targz_name=$zip_name

if [[ $# -eq 2 ]]; then
    stable_name=$2
else
    stable_name="$(sed -E 's/_[0-9]{8}_[0-9]{4,6}$//' <<<"$base").tar.gz"
fi

if [[ "$stable_name" == "$targz_name" ]]; then
    echo "Error: stable name would equal the archive name ($targz_name); pass a different name" >&2
    exit 1
fi

cd "$dir"

# Temporary extract dir, always cleaned up (even on error or Ctrl-C)
tmp_dir=$(mktemp -d "${dir}/tmp_sim.XXXXXX")
trap 'rm -rf "$tmp_dir" "${targz_name}.part" "${stable_name}.part"' EXIT

if [[ $need_convert -eq 1 ]]; then
    echo "Extracting $zip_name ..."
    unzip -q "$zip_name" -d "$tmp_dir"

    echo "Creating $targz_name ..."
    tar -czf "${targz_name}.part" -C "$tmp_dir" .
    mv -f "${targz_name}.part" "$targz_name"
else
    echo "$zip_name is already a tar.gz; skipping conversion"
fi

# Verify the archive is readable before publishing the copy
tar -tzf "$targz_name" >/dev/null

# If an old stable_name is a symlink (from the earlier version), remove it
# so cp writes a real file instead of following the link
[[ -L "$stable_name" ]] && rm -f "$stable_name"

# Copy under a temp name, then rename: readers never see a half-written file
echo "Copying to $stable_name ..."
cp -p "$targz_name" "${stable_name}.part"
mv -f "${stable_name}.part" "$stable_name"

echo
ls -l "$targz_name" "$stable_name"
file "$stable_name"
