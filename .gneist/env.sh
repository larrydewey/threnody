# Sourced by the pipeline's cargo steps (". .gneist/env.sh"): the settings
# the GitHub workflows put in env: and $GITHUB_ENV. RUSTFLAGS="-D warnings"
# (ci.yml only) is set by each CI step itself.
export CARGO_HOME=/work/.cargo-home
export PATH="$CARGO_HOME/bin:/usr/local/cargo/bin:$PATH"
export CARGO_TERM_COLOR=always CARGO_INCREMENTAL=0
# libwebrtc's hermetic libc++ needs clang 21 (installed by linux-deps.sh).
if command -v clang-21 >/dev/null 2>&1; then
    export CC=clang-21 CXX=clang++-21
fi
# The Android jobs install rustup here (their image has no Rust).
if [ -d /work/.rustup ]; then
    export RUSTUP_HOME=/work/.rustup
fi
export GRADLE_USER_HOME=/work/.gradle
