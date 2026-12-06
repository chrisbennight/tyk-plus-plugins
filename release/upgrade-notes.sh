#!/usr/bin/env bash
# Prints the hand-written upgrade notes for a release tag, or nothing when
# there are none, and fails when the notes belong to another version.
#
#   release/upgrade-notes.sh vX.Y.Z[-rc.N] [notes file]
#
# The notes file (release/UPGRADING.md by default) is either blank or starts
# with the line "## Upgrading to vX.Y.Z" for the version it describes. A
# release candidate uses the notes of the version it is a candidate for. Notes
# for any other version stop the release, so notes written for an earlier
# release are never published again by mistake: empty the file, or rewrite it
# for the new version, before tagging.
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: $0 vX.Y.Z[-rc.N] [notes file]" >&2
  exit 2
fi
tag=$1
file=${2:-"$(dirname "$0")/UPGRADING.md"}

if [[ ! "$tag" =~ ^(v[0-9]+\.[0-9]+\.[0-9]+)(-rc\.[0-9]+)?$ ]]; then
  echo "$tag is not vX.Y.Z or vX.Y.Z-rc.N" >&2
  exit 1
fi
version=${BASH_REMATCH[1]}

# A missing file is an error rather than "no notes", so deleting it by
# mistake cannot silently drop notes from a release.
if [ ! -f "$file" ]; then
  echo "$file does not exist; keep it, blank when a release has no upgrade notes" >&2
  exit 1
fi
# grep exits 1 when the file holds only blank lines, and 2 when it cannot
# read it; a file it cannot read must stop the release, not drop the notes.
status=0
grep -q -e '[^[:space:]]' -- "$file" || status=$?
if [ "$status" -eq 1 ]; then
  exit 0
elif [ "$status" -ne 0 ]; then
  echo "cannot read $file" >&2
  exit 1
fi

expected="## Upgrading to $version"
first=$(head -n 1 -- "$file")
# A file saved with Windows line endings is still accepted.
first=${first%$'\r'}
if [ "$first" != "$expected" ]; then
  echo "$file holds notes that do not name $version: its first line must be \"$expected\", but is \"$first\". Rewrite the notes for $version, or empty the file if this release has none." >&2
  exit 1
fi
cat -- "$file"
