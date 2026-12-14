#!/bin/sh
# What setup-java, setup-android and rust-toolchain did for the Android
# jobs. The image has JDK 21 and the SDK; this adds the SDK packages the
# workflows name and stable Rust with the Android targets.
set -eu
yes | sdkmanager --licenses >/dev/null 2>&1 || true
sdkmanager --install "platforms;android-37.0" "build-tools;36.0.0" "ndk;28.2.13676358" > /tmp/sdkmanager.log \
    || { tail -c 2000 /tmp/sdkmanager.log; exit 1; }
test -d "$ANDROID_HOME/ndk/28.2.13676358"
# One JVM for Gradle and the Kotlin compiler, without a lingering daemon:
# a job has about 5 GB, and a Gradle daemon died here alongside Kotlin's.
mkdir -p /work/.gradle /work/.rustup
printf '%s\n' org.gradle.daemon=false kotlin.compiler.execution.strategy=in-process \
    > /work/.gradle/gradle.properties
. /work/.gneist/env.sh
curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y --no-modify-path \
    --profile minimal --default-toolchain stable --target aarch64-linux-android,x86_64-linux-android
cargo --version
