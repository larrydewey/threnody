#!/bin/sh
# release.yml's cli job for one Linux target. aarch64 is cross-compiled
# here (GitHub built it on an arm64 runner; Gneist has none).
set -eu
cd /work
target="$1"
version="${GNEIST_TAG#v}"
mkdir -p /tmp/apt/lists/partial /tmp/apt/cache/archives/partial
aptget() {
    DEBIAN_FRONTEND=noninteractive apt-get -q -o APT::Sandbox::User=root \
        -o Dir::State::Lists=/tmp/apt/lists -o Dir::Cache=/tmp/apt/cache "$@"
}
. .gneist/env.sh
case "$target" in
x86_64-unknown-linux-gnu)
    aptget update
    aptget install -y --no-install-recommends libdbus-1-dev pkg-config
    ;;
aarch64-unknown-linux-gnu)
    dpkg --add-architecture arm64
    aptget update
    aptget install -y --no-install-recommends pkg-config gcc-aarch64-linux-gnu libc6-dev-arm64-cross libdbus-1-dev:arm64
    rustup target add "$target"
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
    export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
    export PKG_CONFIG_ALLOW_CROSS=1
    export PKG_CONFIG_LIBDIR_aarch64_unknown_linux_gnu=/usr/lib/aarch64-linux-gnu/pkgconfig:/usr/share/pkgconfig
    ;;
*) echo "unsupported target $target" >&2; exit 2 ;;
esac
cargo build --release --locked -p threnody-cli --target "$target"
name="threnody-$version-$target"
mkdir -p "dist/$name"
cp "target/$target/release/threnody" README.md LICENSE-APACHE LICENSE-MIT "dist/$name/"
cd dist
tar czf "$name.tar.gz" "$name"
rm -rf "$name"
