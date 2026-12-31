//! Everything that a client with a whole connection over QUIC may write into its packets, also from an address that is not its own.
#![no_main]
use jetgate_fuzz::{
    pieces,
    quic_client::{
        raw::{DATA, Raw},
        world::{Line, MS, World},
    },
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let (home, forged) = (([10, 1, 0, 1], 5000).into(), ([10, 1, 0, 2], 5000).into());
    let mut world = World::new(1, Line::default());
    let mut client = Raw::connected(&mut world, home);
    world.served[0].iter_mut().for_each(|served| served.is_any_body = true);
    let mut has_changed = false;
    for piece in pieces(input).0 {
        let Some((&how, frames)) = piece.split_first() else { continue };
        if how == 0xff && !std::mem::replace(&mut has_changed, true) {
            client.change_keys();
        }
        let mut frames = frames[..frames.len().min(1000)].to_vec();
        if how & 1 != 0 {
            // In front, because a frame that is cut off ends the packet.
            frames.splice(..0, client.ack(DATA));
        }
        let datagram = client.seal(DATA, &frames);
        world.inject(if how & 6 == 6 { forged } else { home }, &datagram);
        world.run(MS * u32::from(how >> 3) * 2);
        // The client reads only what goes to the id that it began with, not to those that the input makes up.
        let id = client.id.clone();
        world.strangers.retain(|(_, datagram)| datagram[0] & 0x80 != 0 || datagram[1..].starts_with(&id));
        client.hear(&mut world);
    }
    let [sent, came] = world.traffic.get(&forged).copied().unwrap_or_default();
    assert!(sent <= 3 * came, "{sent} bytes went to somebody who may have sent {came}");
});
