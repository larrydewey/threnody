#!/bin/sh
# release.yml's android job: the release APK (signed when the keystore
# secrets are set) and the native libraries with their Kotlin bindings.
set -eu
cd /work
eval "$(.gneist/version.sh)"
. .gneist/env.sh
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358"
export THRENODY_VERSION="$version" THRENODY_VERSION_CODE="$code"
# Secrets arrive one line only, so the keystore is stored base64-encoded.
if [ -n "${ANDROID_KEYSTORE_BASE64:-}" ]; then
    printf %s "$ANDROID_KEYSTORE_BASE64" | base64 -d > /tmp/release.keystore
    export THRENODY_KEYSTORE=/tmp/release.keystore
    export THRENODY_KEYSTORE_PASSWORD="${ANDROID_KEYSTORE_PASSWORD:-}"
    export THRENODY_KEY_ALIAS="${ANDROID_KEY_ALIAS:-}"
    export THRENODY_KEY_PASSWORD="${ANDROID_KEY_PASSWORD:-}"
else
    echo "warning: ANDROID_KEYSTORE_BASE64 is not set: publishing an unsigned APK" >&2
fi
# GIF search's key comes straight from the GIPHY_API_KEY secret, if set.
apps/android/build.sh --emulator --release
rm -f /tmp/release.keystore
mkdir -p dist
apk=$(find apps/android/app/build/outputs/apk/release -name 'app-release*.apk' | head -1)
case "$apk" in *unsigned*) suffix=-unsigned ;; *) suffix= ;; esac
cp "$apk" "dist/threnody-$version-android$suffix.apk"
# The native libraries and Kotlin bindings, for embedding in other apps.
(cd apps/android/app/src/main && zip -qr "/work/dist/threnody-ffi-$version-android.zip" jniLibs java/uniffi)
