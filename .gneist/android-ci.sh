#!/bin/sh
# ci.yml's android job.
#   android-ci.sh build    the app for the phone and emulator ABIs
#   android-ci.sh nocalls  the F-Droid build, checked for anything only calls need
set -eu
cd /work
. .gneist/env.sh
export RUSTFLAGS='-D warnings'
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358"
apk=apps/android/app/build/outputs/apk/debug/app-debug.apk
# Only the ABIs libthrenody_ffi.so was built for, not every one JNA ships.
check_abis() {
    libs=$(unzip -Z1 "$apk" 'lib/*' | cut -d/ -f2 | sort -u | tr '\n' ' ')
    [ "$libs" = "$1" ] || { echo "error: unexpected ABIs: $libs" >&2; exit 1; }
}
case "$1" in
build)
    apps/android/build.sh --emulator
    check_abis "arm64-v8a x86_64 "
    # Kept for the artifact: the F-Droid build overwrites app-debug.apk.
    mkdir -p dist
    cp "$apk" dist/threnody-android-debug.apk
    ;;
nocalls)
    # Nothing in the no-calls Android tree may pull in WebRTC.
    out=/tmp/nocalls
    mkdir -p "$out"
    cargo tree --locked -p threnody-ffi --features boringtun --target aarch64-linux-android \
        -e normal,build > "$out/tree.txt"
    if grep -i 'webrtc\|livekit' "$out/tree.txt"; then
        echo "error: WebRTC in the no-calls dependency tree" >&2; exit 1
    fi
    apps/android/build.sh --no-calls
    check_abis "arm64-v8a "
    unzip -q -o "$apk" 'lib/*' 'classes*.dex' -d "$out/apk"
    # WebRTC links statically into libthrenody_ffi.so (no separate .so to
    # look for), so check its JNI symbols and the jar's classes instead.
    test -s "$out/apk/lib/arm64-v8a/libthrenody_ffi.so"
    if grep -aq 'Java_livekit_org_webrtc_' "$out/apk/lib/arm64-v8a/libthrenody_ffi.so"; then
        echo "error: WebRTC in the no-calls native library" >&2; exit 1
    fi
    if grep -aq 'Llivekit/org/webrtc/PeerConnectionFactory;' "$out"/apk/classes*.dex; then
        echo "error: libwebrtc.jar classes in the no-calls APK" >&2; exit 1
    fi
    # What only calls need stays out of its manifest.
    aapt2=$(ls -d "$ANDROID_HOME"/build-tools/*/ | sort -V | tail -1)aapt2
    "$aapt2" dump xmltree --file AndroidManifest.xml "$apk" > "$out/manifest.txt"
    for want in USE_FULL_SCREEN_INTENT FOREGROUND_SERVICE_MICROPHONE MANAGE_OWN_CALLS CallConnectionService; do
        if grep -q "$want" "$out/manifest.txt"; then
            echo "error: $want in the no-calls manifest" >&2; exit 1
        fi
    done
    ;;
*) echo "usage: $0 build|nocalls" >&2; exit 2 ;;
esac
