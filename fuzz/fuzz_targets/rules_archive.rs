//! The signature and the archive of a rule update. The signature is read before anything is proven, so whoever controls the download
//! chooses every byte of it.
#![no_main]
use jetgate_fuzz::grown;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

// From outside of their crate only a download leads to them.
#[path = "../../crates/rules/src/archive.rs"]
mod archive;
#[path = "../../crates/rules/src/key.rs"]
mod key;
#[allow(dead_code)]
#[path = "../../crates/rules/src/signature.rs"]
mod signature;

const NOW: u64 = 1_800_000_000;
const FOLDER: &str = "coreruleset-4.32.0";
const OTHERS: [&str; 2] = ["crs-setup.conf.example", "LICENSE"];
static KEY: LazyLock<signature::Key> = LazyLock::new(signature::Key::of_the_project);

fuzz_target!(|input: &[u8]| {
    let Some((&kind, rest)) = input.split_first() else { return };
    match kind % 5 {
        0 => refused(&String::from_utf8_lossy(&grown(rest, 64 * 1024))),
        1 => refused(&armour(rest)),
        2 => unpack(rest),
        3 => unpack(&zipped(rest)),
        _ => unpack(&zipped(&release(rest))),
    }
});

/// Only the project can sign.
fn refused(armour: &str) {
    assert!(KEY.check(b"rules", armour, NOW).is_err(), "a signature that the project has not made");
}

/// All files that come out stand where the firewall looks for them, and nowhere else.
fn unpack(packed: &[u8]) {
    let Ok(files) = archive::unpack(packed, FOLDER, &OTHERS) else { return };
    assert!(files.iter().map(|(_, text)| text.len()).sum::<usize>() <= 50 << 20);
    for (name, _) in &files {
        let is_known = OTHERS.contains(&name.as_str());
        let is_rule = name.strip_prefix("rules/").is_some_and(|name| !name.contains(['/', '\0']) && name != "..");
        assert!(is_known || is_rule, "{name:?} is not in the folder of the rules");
    }
}

/// A release in short: how long a name is, the name, its kind, and the text up to a zero. The fuzzer would not find the heads by itself.
fn release(mut short: &[u8]) -> Vec<u8> {
    let mut plain = Vec::new();
    while let [length, rest @ ..] = short {
        let (name, rest) = rest.split_at(rest.len().min(usize::from(*length).min(100)));
        let (kind, rest) = rest.split_first().map_or((b'0', rest), |(kind, rest)| (*kind, rest));
        let (text, behind) = rest.split_at(rest.iter().position(|&byte| byte == 0).unwrap_or(rest.len()));
        let mut head = [0; 512];
        head[..name.len()].copy_from_slice(name);
        head[124..136].copy_from_slice(format!("{:011o}\0", text.len()).as_bytes());
        head[156] = kind;
        plain.extend(head);
        plain.extend(text);
        plain.resize(plain.len().next_multiple_of(512), 0);
        short = behind.get(1..).unwrap_or_default();
    }
    plain.resize(plain.len() + 1024, 0);
    plain
}

/// The text as gzip, in blocks that hold it as it is. The sum at the end is missing, and the reader of the archive does not ask for it.
fn zipped(text: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    for block in text.chunks(0xffff) {
        let length = block.len() as u16;
        out.push(0);
        out.extend(length.to_le_bytes());
        out.extend((!length).to_le_bytes());
        out.extend(block);
    }
    out.extend([1, 0, 0, 0xff, 0xff]);
    out
}

/// A packet as the text that OpenPGP makes of it, with the right checksum (RFC 4880, 6.1).
fn armour(packet: &[u8]) -> String {
    let step = |sum: u32, _| if sum & 0x80_0000 == 0 { sum << 1 } else { (sum << 1 ^ 0x186_4cfb) & 0xff_ffff };
    let sum = packet.iter().fold(0xb7_04ce, |sum, &byte| (0..8).fold(sum ^ u32::from(byte) << 16, step));
    let (packet, sum) = (certificates::base64(packet), certificates::base64(&sum.to_be_bytes()[1..]));
    format!("-----BEGIN PGP SIGNATURE-----\n\n{packet}\n={sum}\n-----END PGP SIGNATURE-----\n")
}
