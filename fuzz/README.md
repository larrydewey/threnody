# Fuzzing

Coverage-guided fuzz targets for every parser that sees untrusted bytes. They need nightly Rust and `cargo install cargo-fuzz`.

```sh
cargo +nightly fuzz run envelope
cargo +nightly fuzz run handshake_respond
cargo +nightly fuzz run handshake_finish
cargo +nightly fuzz run app_message
cargo +nightly fuzz run credential     # credential messages, presentations, relay tokens
cargo +nightly fuzz run directory      # directory messages, documents, descriptors, EXTEND cells
cargo +nightly fuzz run nfc_card       # NFC tap APDUs, card and reader sides (Appendix T)
cargo +nightly fuzz run media          # metadata removal from photos and videos (JPEG, PNG, WebP, GIF, MP4/MOV), video edits applied range by range, and edits for the input as the start of a far larger video
cargo +nightly fuzz run transfer       # offers, transfer messages and pieces of large files (Appendix U)
cargo +nightly fuzz run call           # call signalling (CallMsg, GroupCallMsg) and media packets, relayed or not (Appendix Q)
cargo +nightly fuzz run link_preview   # links found in message text, and link-preview cards checked against them (Appendix C)
```

`fuzz/` is its own Cargo workspace with its own committed `Cargo.lock`: the main `Cargo.lock` plus `libfuzzer-sys` and `arbitrary`. Keep it. zkryptium 0.7.1 is yanked on crates.io and cargo resolves a yanked version only from a lockfile, so without it no target builds. When the main lockfile changes a shared dependency, update this one to match.

`.github/workflows/fuzz.yml` runs every target for 300 seconds each on Mondays and on demand (`workflow_dispatch` takes the seconds per target). Its matrix lists the same targets as `fuzz/Cargo.toml`; add a new target to both.

On stable Rust, `crates/threnody-core/src/robustness.rs` runs a seeded mutation test over the same parsers as part of `cargo test`.
