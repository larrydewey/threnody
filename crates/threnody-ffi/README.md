# threnody-ffi

[UniFFI](https://mozilla.github.io/uniffi-rs/) bindings for embedding a Threnody node in apps: Kotlin (Android), Swift (iOS) and Python.

```sh
crates/threnody-ffi/bindings.sh [out-dir]  # build with `boringtun`, generate bindings into target/bindings, run the Python test
```

Features: `boringtun` (WireGuard tunnels through `threnody-tun`), `calls` (call audio and video through LiveKit's prebuilt WebRTC), `radio` (Bluetooth LE and Wi-Fi Direct through BlueZ and NetworkManager, Linux only) and `bindgen` (the `uniffi-bindgen` binary). None is on by default.

The API is **blocking**. Each node owns a Tokio runtime, so call it from a background thread or coroutine. The main calls:

| Call | Purpose |
|---|---|
| `ThrenodyNode.open(home, passphrase?, tunnel_port?)` | Opens a node, creating it on first use. The passphrase seals a new identity. With `tunnel_port`, the node offers WireGuard tunnels to mutually approved peers on that UDP port. |
| `identity_is_sealed(home)`, `change_passphrase(home, current?, new?)` | Before opening: check whether an identity is sealed, and seal, reseal or unseal it. For example, the Android app keeps a random passphrase under the Keystore. |
| `listen(addr)`, `invite_link(addr)`, `reset_invites()`, `connect(target)` | Reach peers. `invite_link` adds this device's other addresses and, with internet reachability on, a key that finds it in the DHT; `reset_invites` replaces that key. `connect` takes an invite link, handle, `host:port`, contact or fingerprint. |
| `set_handle(name?, version)`, `own_handle()`, `find_handle(handle)` | Handles (Appendix S): publish one, or find someone by theirs. |
| `send_text(peer, text)`, `send_reply`, `forward_text`, `edit_message`, `delete_messages`, `react`, `pin` | Sends to every device of the peer's account. Uses live sessions where possible, otherwise sealed for mailboxes. |
| `send_file(peer, name, data, location?, options)`, `record_received_file(…)` | Sends a file of at most `max_file_size()` bytes, reaching the peer first, and records it in history with where the app keeps it. `FileOptions` carries the caption, album, sensitive flag and clip. Record received files once they are saved. |
| `set_large_file_store`, `send_file_at`, `download_file`, `transfer_state` | Files too large for one message (Appendix U), offered and fetched in pieces. |
| `history(peer, n)`, `set_disappearing(peer, secs?)` | Stored messages (text or file entries, with `delivered` once acknowledged) and the disappearing-message timer. A `Delivered` event says when to reload. |
| `set_approval`, `set_name`, `contacts()`, `safety_number(peer)`, `mark_verified(peer)` | Manage trust. |
| `reconnect()` | Dials mutually approved contacts that aren't connected. Call it on start and when the network returns. |
| `create_group`, `groups()`, `invite_to_group`, `remove_from_group`, `send_group_text`, `group_history` | MLS groups (Appendix F). Invitations from mutually approved contacts are accepted automatically. Others arrive as `GroupInvited` and wait for `accept_group_invite` or `decline_group_invite`. `cancel_group_invite` withdraws one we sent; invitations also lapse after 7 days. |
| `start_call`, `answer_call`, `hangup_call`, `start_group_call`, `join_group_call` | Calls and group calls (Appendix Q). Signalling always works; audio and video need the `calls` feature (`calls_built_in()`). |
| `set_push_endpoint`, `wake_sync` | UnifiedPush wake-ups (Appendix R). `set_push_mailboxes` gives the endpoint only to chosen mailboxes, `set_push_ring` lets calls wake the device at once (a `CallWaking` event tells the caller), and `set_mailbox_hints` tells chosen contacts where to leave messages. |
| `export_backup`, `inspect_backup`, `stage_restore`, `apply_staged_restore` | Encrypted backups, and restoring one before the next `open`. |
| `qr_matrix(text)` | A QR code for an invite or link code, for the app to draw. |
| `classify_link(text)` | Whether text is exactly one invite, device link code or directory link, and which; for routing clicked, scanned and copied links. |
| `create_link_code(addr)`, `link_with(code)`, `devices()`, `remove_device` | Add a device to the account, and manage its devices. |
| `attach_link`, `ble_beacon`, `ble_heard` (with the advertiser's address), `ble_dial_skipped`, `offer_wifi_direct`, `nfc_reader` | Byte links the app bridges from its own radios (Appendix K, L) and NFC taps (Appendix T). On Linux, the `radio` feature drives Bluetooth LE and Wi-Fi Direct itself (`start_bluetooth`, `join_wifi_direct`). |
| `next_event(timeout_ms)` | Drains `NodeEvent`s: `Connected`, `Message`, `File`, `Delivered`, `ApprovalChanged`, `AccountChanged`, `GroupMessage`, `GroupInvited`, `CallIncoming`, `FileOffered`, … Group traffic is processed inside this call, so keep calling it. |
| `shutdown()` | Stops the node. |

The rest is grouped by module in `src/`: personas and profiles (`persona.rs`), relay directories, volunteering and credentials (`volunteer.rs`), scheduled messages (`schedule.rs`), chat folders (`folders.rs`), lists (`lists.rs`), cards (`cards.rs`), chat themes (`themes.rs`), media sealed at rest (`media.rs`), the app lock (`applock.rs`) and the presentation helpers the apps share (`present.rs`).

## Android

[`apps/android/build.sh`](../../apps/android/build.sh) builds the library for each ABI with the NDK's clang, with the `boringtun` and `calls` features (`--no-calls` leaves calls out), copies it to `app/src/main/jniLibs`, and generates the Kotlin bindings into `app/src/main/java`. The app depends on [JNA](https://github.com/java-native-access/jna), which UniFFI's Kotlin bindings use. With `calls`, `build.rs` links `android-jni.ld` and `android-jni.map` so WebRTC's `JNI_OnLoad` and the native methods of its `libwebrtc.jar` stay in the library and exported.

## iOS

[`apps/ios/build-xcframework.sh`](../../apps/ios/build-xcframework.sh) builds `libthrenody_ffi.a` for `aarch64-apple-ios`, `aarch64-apple-ios-sim` and `x86_64-apple-ios`, generates the Swift bindings and packages them as an XCFramework, with the default features only: neither `calls` nor `boringtun` is built for iOS yet.

The Kotlin and Swift bindings are generated from the same library as the Python ones, which are exercised by `crates/threnody-ffi/tests/python/test_chat.py`. The Kotlin bindings are used by the Android app in [`apps/android`](../../apps/android), the Swift ones by the iOS app in [`apps/ios`](../../apps/ios). The Linux app in [`apps/linux`](../../apps/linux) uses the Rust API directly, with the `boringtun` and `radio` features.
