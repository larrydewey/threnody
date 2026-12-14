#!/bin/sh
# Installs ci.yml's Linux build dependencies (D-Bus for BlueZ, GTK 4,
# libadwaita, GStreamer, PC/SC) and clang 21 from apt.llvm.org (threnody-media
# links libwebrtc, whose hermetic libc++ needs clang 21+; Debian 13 has 19).
# Extra Debian packages may be given as arguments.
#
# The job container has no capabilities, so apt keeps its lists and cache in
# directories root owns (not _apt's) and does not drop to the _apt user.
# dbus-x11 provides the session bus: otherwise apt picks dbus-user-session,
# which pulls in systemd, whose setup fails without capabilities.
set -eu
curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key > /etc/apt/trusted.gpg.d/apt.llvm.org.asc
echo "deb http://apt.llvm.org/trixie/ llvm-toolchain-trixie-21 main" > /etc/apt/sources.list.d/llvm-21.list
mkdir -p /tmp/apt/lists/partial /tmp/apt/cache/archives/partial
aptget() {
    DEBIAN_FRONTEND=noninteractive apt-get -q -o APT::Sandbox::User=root \
        -o Dir::State::Lists=/tmp/apt/lists -o Dir::Cache=/tmp/apt/cache "$@"
}
aptget update
aptget install -y --no-install-recommends \
    libdbus-1-dev pkg-config libgtk-4-dev libadwaita-1-dev libgstreamer1.0-dev \
    libgstreamer-plugins-base1.0-dev libpcsclite-dev dbus-x11 clang-21 "$@"
