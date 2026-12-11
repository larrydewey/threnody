#!/bin/sh
# release.yml's version job: the tag must match the workspace version, and
# the Android versionCode and F-Droid changelog must be there for it.
# Prints "version=… code=… prerelease=…" for eval.
set -eu
cd /work
tag="${GNEIST_TAG:?not a tag pipeline}"
version="${tag#v}"
crate=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
if [ "${version%%-*}" != "$crate" ]; then
    echo "error: tag $tag does not match the workspace version $crate" >&2; exit 1
fi
IFS=. read -r major minor patch <<EOV
$crate
EOV
# Android version codes must grow with each release.
code=$(( major * 1000000 + minor * 1000 + patch ))
# F-Droid's update checker reads the literal, and its listing wants a
# changelog for each versionCode (rc tags share the release's).
grep -q "^ *versionCode = $code\$" apps/android/app/build.gradle.kts \
    || { echo "error: app/build.gradle.kts versionCode is not $code" >&2; exit 1; }
changelog="fastlane/metadata/android/en-US/changelogs/$code.txt"
test -s "$changelog" || { echo "error: no Android changelog $changelog" >&2; exit 1; }
[ "$(wc -m < "$changelog")" -le 500 ] \
    || { echo "error: $changelog is over F-Droid's 500 characters" >&2; exit 1; }
case "$version" in *-*) pre=true ;; *) pre=false ;; esac
echo "version=$version code=$code prerelease=$pre"
