//! The first message of a visitor with TLS, from which the server reads the name of the site.
#![no_main]
use jetgate_fuzz::pieces;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;
use tls::{Rules, Site, Sites, Tls};

/// Without certificates each handshake ends right after the name was read, always in the same way.
static SITES: LazyLock<Tls> = LazyLock::new(|| {
    let site = Site { certificates: Vec::new(), rules: Rules::default() };
    Tls::new(Sites::new(vec![site.clone(), site], |name| is_second(name).then_some(1)).unwrap_or_else(|_| panic!("two plain sites")))
});

fn is_second(name: &str) -> bool {
    name.eq_ignore_ascii_case("two.test")
}

fuzz_target!(|input: &[u8]| {
    let (pieces, whole) = pieces(input);
    assert_eq!(greet(&[whole]), greet(&pieces));
});

/// The name, whether the handshake has failed, and what goes back.
fn greet(pieces: &[&[u8]]) -> (Option<String>, bool, Vec<u8>) {
    let mut connection = SITES.connection(None);
    let (mut input, mut plain, mut output, mut has_failed) = (Vec::new(), Vec::new(), Vec::new(), false);
    for piece in pieces {
        input.extend_from_slice(piece);
        let Ok(received) = connection.receive(&mut input, &mut plain, &mut output) else {
            has_failed = true;
            break;
        };
        assert!(!received.ready && plain.is_empty(), "a visitor came in without a certificate");
        input.drain(..received.used);
    }
    let name = connection.server_name().map(str::to_owned);
    assert_eq!(connection.site(), usize::from(name.as_deref().is_some_and(is_second)), "{name:?} is at the wrong site");
    (name, has_failed, output)
}
