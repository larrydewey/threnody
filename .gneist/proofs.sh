#!/bin/sh
# proofs.yml: installs Maude and Tamarin from their release binaries (and
# Graphviz), then proves every model with proofs/check.sh.
set -eu
cd /work
TAMARIN=1.12.0
# Debian's and Ubuntu's Maude is one Tamarin doesn't support.
MAUDE=3.5.1
mkdir -p /tmp/apt/lists/partial /tmp/apt/cache/archives/partial
DEBIAN_FRONTEND=noninteractive apt-get -q -o APT::Sandbox::User=root \
    -o Dir::State::Lists=/tmp/apt/lists -o Dir::Cache=/tmp/apt/cache update
DEBIAN_FRONTEND=noninteractive apt-get -q -o APT::Sandbox::User=root \
    -o Dir::State::Lists=/tmp/apt/lists -o Dir::Cache=/tmp/apt/cache \
    install -y --no-install-recommends graphviz
t=/tmp/tools
mkdir -p "$t/maude" "$t/tamarin"
curl -fsSL -o "$t/maude.zip" \
    "https://github.com/maude-lang/Maude/releases/download/Maude$MAUDE/Maude-$MAUDE-linux-x86_64.zip"
unzip -q "$t/maude.zip" -d "$t/maude"
maude_dir=$(dirname "$(find "$t/maude" -name maude -type f | head -1)")
chmod +x "$maude_dir/maude"
curl -fsSL "https://github.com/tamarin-prover/tamarin-prover/releases/download/$TAMARIN/tamarin-prover-$TAMARIN-linux64-ubuntu.tar.gz" \
    | tar -xz --no-same-owner -C "$t/tamarin"
bin=$(dirname "$(find "$t/tamarin" -name tamarin-prover -type f | head -1)")
export PATH="$maude_dir:$bin:$PATH" MAUDE_LIB="$maude_dir"
# Tamarin prints Unicode (∀): without a UTF-8 locale it fails on output.
export LANG=C.UTF-8
# Cap Tamarin's heap below the job's ~5 GB: uncapped, devices.spthy grows
# past it and is killed; capped, it proves in about 10 minutes.
export GHCRTS=-M4400m
maude --version
tamarin-prover --version
proofs/check.sh
