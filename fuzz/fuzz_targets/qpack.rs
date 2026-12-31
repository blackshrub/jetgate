//! The fields of one request over HTTP/3.
#![no_main]
use http::http3::qpack;
use jetgate_fuzz::in_lower_case;
use libfuzzer_sys::fuzz_target;

/// So large may the head of a request be.
const LIMIT: usize = 32 << 10;
/// These are never written, because a client has to refuse an answer that has them.
const ABOUT_CONNECTION: [&[u8]; 5] = [b"connection", b"keep-alive", b"proxy-connection", b"transfer-encoding", b"upgrade"];

fuzz_target!(|input: &[u8]| {
    let Ok(fields) = qpack::decode(input, LIMIT) else { return };
    assert!(fields.size() <= LIMIT);
    let mut written = Vec::new();
    qpack::encode(None, fields.iter(), &mut written);
    let read = qpack::decode(&written, LIMIT).expect("our own fields");
    let mut expected = in_lower_case(fields.iter());
    expected.retain(|(name, _)| !ABOUT_CONNECTION.contains(&&name[..]));
    assert_eq!(in_lower_case(read.iter()), expected);
});
