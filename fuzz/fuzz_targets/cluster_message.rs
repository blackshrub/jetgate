//! What comes to the port where the servers of a cluster speak with each other.
#![no_main]
use cluster::{Cluster, LONGEST, Message};
use libfuzzer_sys::fuzz_target;

const KEY: &[u8] = &[b'k'; 32];
const NOW: u64 = 1_800_000_000_000;

fuzz_target!(|input: &[u8]| {
    let mut here = Cluster::new(KEY, 1, [1; 16], NOW).expect("a good key");
    let mut there = Cluster::new(KEY, 2, [2; 16], NOW).expect("a good key");
    assert!(there.open(input, NOW).is_none(), "nobody has sealed this");
    let Some(message) = message(input) else { return };
    // It may be too long for a datagram.
    let Ok(datagrams) = here.seal(&message, NOW) else { return };
    let mut heard = Vec::new();
    for datagram in &datagrams {
        assert!(datagram.len() <= LONGEST);
        let mut changed = datagram.clone();
        changed[5 * usize::from(input[input.len() - 1]) % datagram.len()] ^= input[0] | 1;
        assert!(there.open(&changed, NOW).is_none(), "a datagram that was changed on its way");
        heard.push(there.open(datagram, NOW).expect("our own datagram").1);
        assert!(there.open(datagram, NOW).is_none(), "the same datagram a second time");
    }
    if let [only] = &heard[..] {
        assert_eq!(*only, message);
    }
    assert_eq!(heard.iter().flat_map(keys).collect::<Vec<_>>(), keys(&message));
});

fn keys(message: &Message) -> Vec<(u64, u32)> {
    match message {
        Message::Used { keys, .. } | Message::Left { keys, .. } => keys.clone(),
        _ => Vec::new(),
    }
}

/// The first byte is the kind, the next eight are a number.
fn message(input: &[u8]) -> Option<Message> {
    let (&kind, rest) = input.split_first()?;
    let (number, rest) = rest.split_first_chunk()?;
    let number = u64::from_be_bytes(*number);
    let keys =
        || rest.as_chunks::<4>().0.chunks_exact(3).map(|key| (number ^ u64::from(u32::from_be_bytes(key[0])), u32::from_be_bytes(key[2])));
    Some(match kind % 8 {
        0 => Message::Used { counter: number, keys: keys().collect() },
        1 => Message::Left { counter: number, keys: keys().collect() },
        2 => Message::Proof { number, answer: String::from_utf8_lossy(rest).into_owned() },
        3 => Message::Purge { number, store: number.rotate_left(9), key: rest.to_vec(), is_beginning: kind & 8 != 0 },
        4 => Message::Heard { number },
        5 => Message::Alive { since_ms: number },
        6 => Message::Bye,
        _ => Message::Ask,
    })
}
