//! The blocks of fields that one client sends over HTTP/2. Each builds on those before.
#![no_main]
use http::http2::hpack::{Decoder, Encoder};
use jetgate_fuzz::{in_lower_case, pieces};
use libfuzzer_sys::fuzz_target;

/// So large may the head of a request be.
const LIMIT: usize = 32 << 10;

fuzz_target!(|input: &[u8]| {
    let (mut client, mut encoder, mut decoder) = (Decoder::default(), Encoder::default(), Decoder::default());
    for block in pieces(input).0 {
        // A mistake ends the connection.
        let Ok(fields) = client.decode(block, LIMIT) else { return };
        let Some(fields) = fields else { continue };
        assert!(fields.size() <= LIMIT);
        // The client may change the size of our table at any time, also twice before the next block.
        encoder.resize(16 * block.len());
        encoder.resize(64 * fields.len());
        // First they are spelled out, then they come from the table, then as a row that was there before.
        for _ in 0..3 {
            let mut written = Vec::new();
            encoder.start(&mut written);
            fields.iter().for_each(|(name, value)| encoder.field(name, value, &mut written));
            let read = decoder.decode(&written, LIMIT).expect("our own block").expect("not more than before");
            assert_eq!(in_lower_case(read.iter()), in_lower_case(fields.iter()));
        }
    }
});
