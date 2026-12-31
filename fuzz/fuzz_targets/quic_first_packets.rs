//! The first packets of clients with QUIC: datagrams as they come, and what is inside when their keys are right.
#![no_main]
use jetgate_fuzz::{
    pieces,
    quic_client::{
        raw::{INITIAL, PING, Raw, crypto},
        world::{Line, MS, World},
    },
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let addresses = [([10, 1, 0, 1], 5000).into(), ([10, 1, 0, 2], 5000).into()];
    let mut world = World::new(1, Line::default());
    let mut client = Raw::new(&world, addresses[0]);
    for piece in pieces(input).0 {
        let Some((&how, bytes)) = piece.split_first() else { continue };
        let bytes = &bytes[..bytes.len().min(1400)];
        world.is_retrying = how & 16 != 0;
        let datagram = match how % 4 {
            0 => bytes.to_vec(),
            1 => client.seal_long(INITIAL, bytes, 1200),
            // More packets behind a good one.
            2 => [&client.seal_long(INITIAL, PING, 1200), bytes].concat(),
            _ => {
                client.token = bytes[..bytes.len().min(200)].to_vec();
                let hello = crypto(0, &client.hello);
                client.seal_long(INITIAL, &hello, 1200)
            }
        };
        world.inject(addresses[usize::from(how & 4 != 0)], &datagram);
        world.run(MS * u32::from(how >> 5) * 10);
    }
    for (address, [sent, came]) in &world.traffic {
        assert!(sent <= &(3 * came), "{address} has sent {came} bytes and got {sent}");
    }
});
