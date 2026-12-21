#!/bin/sh
# Debian packages unpacked for the user running this, with no root and no
# change to the system, for a GitHub Actions job's later steps to run:
#
#     tools/apt-unpack.sh DIR PACKAGE...
#
# apt resolves the PACKAGEs against what the system has installed
# (/var/lib/dpkg/status), from the system's sources (/etc/apt, readable by
# every user), with package lists, caches and downloads of its own in DIR
# and no lock of the system's taken (`Debug::NoLocking`: it installs
# nothing). Each package it would install that is not installed already is
# unpacked into DIR/root (`dpkg-deb -x`: files only, no maintainer script
# run). Its programs' directories go on the later steps' PATH
# ($GITHUB_PATH), and the directories holding its shared libraries on
# their LD_LIBRARY_PATH ($GITHUB_ENV).
set -eu
if [ $# -lt 2 ]; then
    echo "usage: tools/apt-unpack.sh DIR PACKAGE..." >&2
    exit 2
fi
: "${GITHUB_PATH:?apt-unpack.sh: runs in a GitHub Actions step (GITHUB_PATH unset)}"
: "${GITHUB_ENV:?apt-unpack.sh: runs in a GitHub Actions step (GITHUB_ENV unset)}"
mkdir -p "$1"
dir=$(cd "$1" && pwd)
shift
mkdir -p "$dir/lists/partial" "$dir/cache/archives/partial" "$dir/root"
user=$(id -un)

# apt-get with its state and cache in DIR. Its downloads run as this user:
# apt hands them to its sandbox user only when run as root, and the
# sandbox user named is this one, so nothing is handed over or chowned.
apt_here() {
    apt-get -q -o Dir::State::Lists="$dir/lists" -o Dir::Cache="$dir/cache" \
        -o Debug::NoLocking=1 -o APT::Sandbox::User="$user" "$@"
}

apt_here update
# What installing them takes, downloaded only, into DIR/cache/archives.
apt_here install -y --download-only --no-install-recommends "$@"

for deb in "$dir"/cache/archives/*.deb; do
    [ -e "$deb" ] || continue
    pkg=$(dpkg-deb -f "$deb" Package)
    arch=$(dpkg-deb -f "$deb" Architecture)
    [ "$arch" = all ] || pkg=$pkg:$arch
    # A newer version of an installed package (apt upgrades one a package
    # needs) stays out: the system's copy is what every program loads.
    if [ "$(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null)" = "install ok installed" ]; then
        echo "apt-unpack.sh: $pkg installed already, $(dpkg-deb -f "$deb" Version) not unpacked"
        continue
    fi
    echo "apt-unpack.sh: unpacking $(basename "$deb")"
    dpkg-deb -x "$deb" "$dir/root"
done

for bin in usr/local/bin usr/bin bin usr/sbin sbin; do
    if [ -d "$dir/root/$bin" ]; then
        echo "$dir/root/$bin" >> "$GITHUB_PATH"
    fi
done
libs=$(find "$dir/root" \( -type f -o -type l \) -name 'lib*.so*' -exec dirname {} \; |
    sort -u | paste -sd: -)
if [ -n "$libs" ]; then
    echo "LD_LIBRARY_PATH=$libs${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" >> "$GITHUB_ENV"
fi
echo "apt-unpack.sh: in $dir/root:"
find "$dir/root" -path '*/bin/*' \( -type f -o -type l \) | sort
