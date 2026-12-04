//! device-auth's own readers of a certificate, given any bytes as one, as
//! any device may send: none may panic, and they agree with each other.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let common_name = device_auth::subject_common_name(data);
    assert_eq!(device_auth::device_name(data), common_name);
    assert_eq!(
        device_auth::identity(data),
        common_name
            .as_deref()
            .and_then(device_auth::identity_of_name)
    );
    let _ = device_auth::validity(data);
    let _ = device_auth::subject_alt_uris(data);
    let _ = device_auth::scope(data);
});
