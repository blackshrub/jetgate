//! Makes a release of the engine for the servers that renew it by themselves.
//!
//!     release keys KEYS        makes both keys in this folder. The public halves are in KEYS/own.pub, which belongs into crates/rules/src.
//!     release pack KEYS OUT GROUPS
//!                              packs crates/firewall/crs/engine.conf and engine.model, signs them and writes the files that a server asks for into
//!                              the folder OUT. The version is the one that engine.conf names. Only the first of the ten groups of servers hear of
//!                              it, as many as GROUPS says. To tell more of them, run it again: an archive that is there stays as it is.
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use compress::{Coding, Encoder, Then};
use rules::{Set, Version, own};
use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const FIRST: &str = "ed25519.pk8";
const SECOND: &str = "ml-dsa-87.pk8";

/// Writes a file that nobody else can read, and never over one that is there.
fn keep(file: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(file).expect("a new file for the key");
    file.write_all(bytes).unwrap();
}

fn make_keys(folder: &Path) {
    let (first, second) = (Ed25519KeyPair::generate().unwrap(), PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap());
    keep(&folder.join(FIRST), first.to_pkcs8v1().unwrap().as_ref());
    keep(&folder.join(SECOND), second.to_pkcs8v1().unwrap().as_ref());
    fs::write(folder.join("own.pub"), [first.public_key().as_ref(), second.public_key().as_ref()].concat()).unwrap();
}

/// Both signatures, one after the other.
fn sign(keys: &Path, file: &[u8]) -> Vec<u8> {
    let read = |name| fs::read(keys.join(name)).expect("the key");
    let first = Ed25519KeyPair::from_pkcs8(&read(FIRST)).unwrap();
    let second = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &read(SECOND)).unwrap();
    let mut both = first.sign(file).as_ref().to_vec();
    let from = both.len();
    both.resize(from + ML_DSA_87_SIGNING.signature_len(), 0);
    let length = second.sign(file, &mut both[from..]).unwrap();
    both.truncate(from + length);
    both
}

/// The files in a folder with this name, as tar and gzip make them.
fn pack(folder: &str, files: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (name, text) in files {
        let mut head = [0; 512];
        let mut put = |at: usize, field: &str| head[at..at + field.len()].copy_from_slice(field.as_bytes());
        put(0, &format!("{folder}/{name}"));
        put(100, "0000644");
        put(108, "0000000");
        put(116, "0000000");
        put(124, &format!("{:011o}", text.len()));
        put(136, "00000000000");
        put(148, "        ");
        put(156, "0");
        put(257, "ustar");
        put(263, "00");
        let sum: u32 = head.iter().map(|byte| u32::from(*byte)).sum();
        head[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        tar.extend(head);
        tar.extend(text);
        tar.resize(tar.len().next_multiple_of(512), 0);
    }
    tar.extend([0; 1024]);
    let (mut encoder, mut packed) = (Encoder::new(Coding::Gzip, 9), Vec::new());
    encoder.begin(None);
    encoder.add(&tar, Then::Nothing, &mut packed);
    packed
}

fn main() {
    let asked: Vec<String> = env::args().skip(1).collect();
    match asked.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["keys", keys] => make_keys(Path::new(keys)),
        ["pack", keys, out, groups] => {
            let groups: u8 = groups.parse().ok().filter(|groups| (1..=own::GROUPS).contains(groups)).expect("1 to 10 groups");
            let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../firewall/crs");
            let version = Version::of(&source.join(own::FILES[0])).expect("a line with the version in engine.conf");
            let folder = format!("jetgate-engine-{version}");
            let files = own::FILES.map(|name| (name, fs::read(source.join(name)).unwrap()));
            let packed = pack(&folder, &files);
            let signature = sign(Path::new(keys), &packed);
            own::Keys::of_the_project().check(&packed, &signature).expect("the keys whose public halves are in the program");
            let level = version.to_string().split('.').next().unwrap().to_owned();
            let out = Path::new(out).join(level);
            fs::create_dir_all(&out).unwrap();
            let archive = out.join(format!("{folder}.tar.gz"));
            if let Ok(there) = fs::read(&archive) {
                assert!(there == packed, "{folder} is out already, with other files. Give engine.conf a new version.");
            } else {
                fs::write(out.join(format!("{folder}.tar.gz.sig")), &signature).unwrap();
                fs::write(archive, &packed).unwrap();
            }
            // Last, and in one step, because servers look at any moment.
            for group in 0..groups {
                fs::write(out.join("newest.new"), format!("{version}\n")).unwrap();
                fs::rename(out.join("newest.new"), out.join(format!("newest-{group}"))).unwrap();
            }
            println!("{} {version}, {} bytes, for {groups} of {} groups", Set::Engine.name(), packed.len(), own::GROUPS);
        }
        _ => panic!("usage: release keys KEYS | pack KEYS OUT GROUPS"),
    }
}
