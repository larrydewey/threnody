#![no_main]
//! Call signalling and media (Appendix Q): `CallMsg` from a contact,
//! `GroupCallMsg` from a group member, and media packets from anyone who
//! can reach the call's path, relayed or not.
use libfuzzer_sys::fuzz_target;
use threnody_core::call::{self, CallMsg, GroupCallMsg, MediaKeys};

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = CallMsg::decode(data) {
        // Anything we accept must re-encode and decode to the same value.
        let again = CallMsg::decode(&m.encode().unwrap()).unwrap();
        assert_eq!(m, again);
        assert_ne!(m.call(), 0);
    }
    if let Ok(m) = GroupCallMsg::decode(data) {
        let again = GroupCallMsg::decode(&m.encode().unwrap()).unwrap();
        assert_eq!(m, again);
    }
    let packet = match call::unwrap_relayed(data) {
        Some((_, inner)) => inner,
        None => data,
    };
    if let Some(id) = call::call_of(packet) {
        // A packet for some call is opened, or refused, without panicking:
        // never accepted, since it wasn't sealed under these keys.
        let mut keys = MediaKeys::new(id, &[1; 32], &[2; 32], false);
        assert!(keys.open(packet).is_err());
    }
    // What is sealed opens as it was, once.
    let mut caller = MediaKeys::new(7, &[1; 32], &[2; 32], true);
    let mut callee = MediaKeys::new(7, &[1; 32], &[2; 32], false);
    for (stream, payload) in data.chunks(call::MAX_PAYLOAD).enumerate() {
        let sealed = caller.seal(stream as u8, payload).unwrap();
        assert_eq!(callee.open(&sealed).unwrap(), (stream as u8, payload.to_vec()));
        assert!(callee.open(&sealed).is_err());
    }
});
