//! A server of the test has the releases, and a key of the test signs them. The upstream release can also be fetched before the tests run.
use aws_lc_rs::{
    rand::SystemRandom,
    rsa::KeySize,
    signature::{Ed25519KeyPair, KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair, RSA_PKCS1_SHA512, RsaKeyPair},
};
use certificates::Client;
use compress::{Coding, Encoder, Then};
use firewall::source::{self, owasp};
use rules::{
    Key, Set, Source, Version, own,
    state::State,
    update::{Loaded, Now, Updates, Wish},
};
use rustls::{ServerConfig, ServerConnection, StreamOwned, crypto::aws_lc_rs::default_provider, pki_types::PrivateKeyDer};
use std::{
    collections::HashMap,
    ffi::OsString,
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};

const NAME: &str = "coreruleset-4.99.1-minimal.tar.gz";
const SETUP: &str = "# OWASP CRS ver.4.99.1\nSecAction \"id:900990,phase:1,pass,nolog,setvar:tx.crs_setup_version=4991\"\n";
const RULE: &str = "SecRule ARGS \"@pmFromFile words.data\" \"id:942100,phase:2,deny,status:403\"\n";
const README: (&str, u8, &[u8]) = ("docs/README.md", b'0', b"Not needed.");
/// The second in which the signatures are made.
const MADE: u32 = 1_700_000_000;

struct Signer(RsaKeyPair);

impl Signer {
    fn new() -> Self {
        Self(RsaKeyPair::generate(KeySize::Rsa2048).unwrap())
    }

    fn key(&self) -> Key {
        // Here stands the modulus in the DER of a key of 2048 bits.
        Key::new(MADE, &self.0.public_key().as_ref()[9..265])
    }

    /// Signs as GnuPG does. The kind 0 is a file, and `more` are further parts that are signed.
    fn sign(&self, file: &[u8], kind: u8, more: &[u8]) -> String {
        let parts = [&[22, 33, 4][..], self.key().fingerprint(), &[5, 2], &MADE.to_be_bytes(), more].concat();
        let signed = [&[4, kind, 1, 10][..], &(parts.len() as u16).to_be_bytes(), &parts].concat();
        let message = [file, &signed, &[4, 0xff], &(signed.len() as u32).to_be_bytes()].concat();
        let mut value = vec![0; 256];
        self.0.sign(&RSA_PKCS1_SHA512, &SystemRandom::new(), &message, &mut value).unwrap();
        let value: Vec<u8> = value.into_iter().skip_while(|byte| *byte == 0).collect();
        let bits = (value.len() * 8) as u16;
        let body = [&signed[..], &[0, 0, 0, 0], &bits.to_be_bytes(), &value].concat();
        let packet = [&[0x89][..], &(body.len() as u16).to_be_bytes(), &body].concat();
        format!("-----BEGIN PGP SIGNATURE-----\nComment: a test\n\n{}\n=AAAA\n-----END PGP SIGNATURE-----\n", base64(&packet))
    }
}

fn base64(bytes: &[u8]) -> String {
    let signs = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let four = |three: &[u8]| {
        let number = (0..3).fold(0, |number, at| number << 8 | usize::from(*three.get(at).unwrap_or(&0)));
        (0..4).map(move |at| if at > three.len() { '=' } else { signs[number >> (18 - 6 * at) & 63] as char }).collect::<String>()
    };
    bytes.chunks(48).map(|line| line.chunks(3).map(four).collect::<String>() + "\n").collect()
}

/// A release with this rule and one more file.
fn release(version: &str, rule: &str, more: (&str, u8, &[u8])) -> Vec<u8> {
    let files = [
        ("", b'5', &b""[..]),
        ("LICENSE", b'0', b"Apache"),
        ("crs-setup.conf.example", b'0', SETUP.as_bytes()),
        ("rules/", b'5', b""),
        ("rules/REQUEST-942.conf", b'0', rule.as_bytes()),
        ("rules/words.data", b'0', b"attack\n"),
        more,
    ];
    pack(&format!("coreruleset-{version}"), &files)
}

/// The files with their kinds as a release in this folder.
fn pack(folder: &str, files: &[(&str, u8, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for &(name, kind, text) in files {
        let (mut head, name) = ([0; 512], format!("{folder}/{name}"));
        head[..name.len()].copy_from_slice(name.as_bytes());
        head[124..135].copy_from_slice(format!("{:011o}", text.len()).as_bytes());
        head[156] = kind;
        tar.extend(head);
        tar.extend(text);
        tar.resize(tar.len().next_multiple_of(512), 0);
    }
    tar.extend([0; 1024]);
    let (mut encoder, mut packed) = (Encoder::new(Coding::Gzip, 1), Vec::new());
    encoder.begin(None);
    encoder.add(&tar, Then::Nothing, &mut packed);
    packed
}

/// Serves the releases as the real server does, which leads from the address of a file to another one. The first part of a path is the
/// name of the case.
fn serve(files: HashMap<String, Vec<u8>>) -> (String, Client) {
    let made = rcgen::generate_simple_self_signed(["127.0.0.1".to_owned()]).unwrap();
    let (certificate, key) = (made.cert.der().clone(), PrivateKeyDer::try_from(made.signing_key.serialize_der()).unwrap());
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider())).with_safe_default_protocol_versions().unwrap();
    let config = Arc::new(config.with_no_client_auth().with_single_cert(vec![certificate.clone()], key).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("https://{}", listener.local_addr().unwrap());
    let client = Client::new(&[certificate], Arc::default()).unwrap();
    let here = address.clone();
    thread::spawn(move || {
        for socket in listener.incoming() {
            let mut stream = BufReader::new(StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), socket.unwrap()));
            let mut request = String::new();
            while stream.read_line(&mut request).is_ok_and(|length| length > 2) {}
            let path = request.split(' ').nth(1).unwrap_or_default();
            let moved = |there: String| (format!("302 Found\r\nLocation: {there}"), &[][..]);
            let (head, body) = match path.split('/').collect::<Vec<_>>()[..] {
                ["", version, "latest"] => moved(format!("{here}/tag/v{version}")),
                ["", "open", "download", ..] => moved(format!("http://127.0.0.1/{NAME}")),
                ["", case, "download", "v4.99.1", name] => moved(format!("{here}/{case}/{name}")),
                _ => files.get(path).map_or(("404 Not Found".to_owned(), &[][..]), |body| ("200 OK".to_owned(), &body[..])),
            };
            let stream = stream.get_mut();
            let _ = write!(stream, "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = stream.write_all(body).and_then(|()| stream.flush());
        }
    });
    (address, client)
}

fn folder(name: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("jetgate-rules-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    folder
}

fn version(text: &str) -> Version {
    text.parse().unwrap()
}

#[test]
fn only_a_newer_version_of_the_same_kind_is_taken() {
    let (address, client) = serve(HashMap::new());
    let newest = |there: &str, used: &str| {
        let source = Source::Owasp { releases: format!("{address}/{there}"), key: Key::of_the_project() };
        source.newest(&client, version(used))
    };
    assert_eq!(newest("4.99.1", "4.32.0"), Ok(Some(version("4.99.1"))));
    assert_eq!(newest("4.100.0", "4.99.1"), Ok(Some(version("4.100.0"))));
    for there in ["4.99.1", "3.100.0", "5.0.0"] {
        assert_eq!(newest(there, "4.99.1"), Ok(None), "{there}");
    }
    for there in ["4.99.0", "4.9.9"] {
        assert!(newest(there, "4.99.1").unwrap_err().contains("is older than 4.99.1"), "{there}");
    }
    assert!(newest("4.99", "4.32.0").unwrap_err().contains("no version"));
}

#[test]
fn a_release_is_taken_only_as_the_project_has_signed_it() {
    let (signer, other) = (Signer::new(), Signer::new());
    let right = release("4.99.1", RULE, README);
    let mut changed = right.clone();
    changed[40] ^= 1;
    let sign = |file: &[u8]| Some(signer.sign(file, 0, &[]));
    let mut files = HashMap::new();
    let mut add = |case: &str, file: Vec<u8>, signature: Option<String>| {
        signature.map(|signature| files.insert(format!("/{case}/{NAME}.asc"), signature.into_bytes()));
        files.insert(format!("/{case}/{NAME}"), file);
    };
    add("changed", changed, sign(&right));
    add("other", right.clone(), Some(other.sign(&right, 0, &[])));
    add("unsigned", right.clone(), None);
    add("right", right.clone(), sign(&right));
    add("long", vec![0; 10 << 20], None);
    let large = vec![0; 50 << 20];
    for (case, file) in [
        ("older", release("4.1.0", RULE, README)),
        ("link", release("4.99.1", RULE, ("rules/more.conf", b'2', b""))),
        ("outside", release("4.99.1", RULE, ("../more.conf", b'0', b""))),
        ("large", release("4.99.1", RULE, ("rules/more.data", b'0', &large))),
        ("wrong", release("4.99.1", "SecRule ARGS \"@nothing\" \"id:1\"\n", README)),
    ] {
        let signature = sign(&file);
        add(case, file, signature);
    }
    let (address, client) = serve(files);
    let fetch = |case: &str| {
        let source = Source::Owasp { releases: format!("{address}/{case}"), key: signer.key() };
        source.fetch(&client, version("4.99.1"))
    };
    for (case, message) in [
        ("changed", "was changed"),
        ("other", "another key"),
        ("unsigned", "no signature"),
        ("older", "\"coreruleset-4.1.0/\""),
        ("link", "a link"),
        ("outside", "leads out"),
        ("large", "50 MB"),
        ("long", "too large"),
        ("open", "https://"),
    ] {
        let error = fetch(case).err().unwrap_or_default();
        assert!(error.contains(message), "{case}: {error:?}");
    }

    let folder = folder("test");
    let messages = fetch("wrong").unwrap().store(&folder).unwrap_err();
    assert!(messages.iter().any(|message| message.contains("nothing")), "{messages:?}");
    assert!(!folder.exists());
    let start = fetch("right").unwrap().store(&folder).unwrap();
    assert_eq!(Version::of(&start), Some(version("4.99.1")));
    let mut names: Vec<_> = fs::read_dir(&folder).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    names.sort();
    assert_eq!(names, ["LICENSE", "crs-setup.conf.example", "jetgate.conf", "rules"]);
    fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn a_signature_can_expire_or_be_withdrawn() {
    let (signer, now) = (Signer::new(), u64::from(MADE));
    let key = signer.key();
    let for_a_minute = signer.sign(b"rules", 0, &[5, 3, 0, 0, 0, 60]);
    assert_eq!(key.check(b"rules", &for_a_minute, now + 59), Ok(()));
    assert!(key.check(b"rules", &for_a_minute, now + 60).unwrap_err().contains("expired"));
    assert!(key.check(b"rules", &signer.sign(b"rules", 0x30, &[]), now).unwrap_err().contains("withdrawn"));
    assert!(key.check(b"rules", "", now).unwrap_err().contains("cannot be read"));
    // One signature in 256 is a byte shorter, and only then does the text form end in a sign that fills it up.
    let mut signed = (0..10_000).map(|number| number.to_string()).map(|file| (signer.sign(file.as_bytes(), 0, &[]), file));
    let (short, file) = signed.find(|(signature, _)| signature.contains("=\n")).unwrap();
    assert_eq!(key.check(file.as_bytes(), &short, now), Ok(()));
}

#[test]
fn the_key_is_the_one_that_the_project_publishes() {
    let fingerprint: String = Key::of_the_project().fingerprint().iter().map(|byte| format!("{byte:02X}")).collect();
    assert_eq!(fingerprint, "36006F0E0BA167832158821138EEACA1AB8A6E72");
    let used = Version::of(&owasp()).unwrap();
    assert!(include_str!("../../firewall/crs/README.md").contains(&format!("Core Rule Set {used},")));
}

/// The rules in the program as a newer release, with a change to each file.
fn next(change: impl Fn(&str, &mut Vec<u8>)) -> Vec<u8> {
    let (start, setup) = (owasp(), "crs-setup.conf.example");
    let mut files = vec![(setup.to_owned(), source::read(&start.with_file_name(setup)).unwrap())];
    for path in source::list(&start.with_file_name("rules")).unwrap() {
        let (name, mut text) = (path.file_name().unwrap().to_str().unwrap(), source::read(&path).unwrap());
        change(name, &mut text);
        files.push((format!("rules/{name}"), text));
    }
    pack("coreruleset-4.99.1", &files.iter().map(|(name, text)| (&name[..], b'0', &text[..])).collect::<Vec<_>>())
}

/// The keys that sign releases of the engine: both methods.
struct Both(Ed25519KeyPair, PqdsaKeyPair);

impl Both {
    fn new() -> Self {
        Self(Ed25519KeyPair::generate().unwrap(), PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap())
    }

    fn keys(&self) -> own::Keys {
        own::Keys::new([self.0.public_key().as_ref(), self.1.public_key().as_ref()].concat())
    }

    fn sign(&self, file: &[u8]) -> [Vec<u8>; 2] {
        let mut second = vec![0; ML_DSA_87_SIGNING.signature_len()];
        let length = self.1.sign(file, &mut second).unwrap();
        second.truncate(length);
        [self.0.sign(file).as_ref().to_vec(), second]
    }
}

/// The engine in the program as a release with this version, with more rules at its end.
fn engine(version: &str, more: &str) -> Vec<u8> {
    let start = Set::Engine.built_in();
    let [rules, model] = own::FILES.map(|name| source::read(&start.with_file_name(name)).unwrap());
    let (word, rules) = ("# jetgate engine ver.", String::from_utf8(rules).unwrap());
    let used = Set::Engine.in_program().unwrap();
    let rules = rules.replacen(&format!("{word}{used}\n"), &format!("{word}{version}\n"), 1) + more;
    let folder = format!("jetgate-engine-{}", version.trim_end_matches(" urgent"));
    pack(&folder, &[("engine.conf", b'0', rules.as_bytes()), ("engine.model", b'0', &model)])
}

/// What our own server has for this case.
fn publish(files: &mut HashMap<String, Vec<u8>>, case: &str, version: &str, packed: Vec<u8>, signatures: &[u8]) {
    let file = format!("/{case}/1/jetgate-engine-{version}.tar.gz");
    files.insert(format!("/{case}/1/newest-3"), format!("{version}\n").into_bytes());
    files.insert(format!("{file}.sig"), signatures.to_vec());
    files.insert(file, packed);
}

#[test]
fn the_engine_is_taken_only_with_both_signatures() {
    let (ours, other) = (Both::new(), Both::new());
    let right = engine("1.0.1", "");
    let [first, second] = ours.sign(&right);
    let [other_first, other_second] = other.sign(&right);
    let older = engine("1.0.0", "");
    let mut changed = right.clone();
    changed[60] ^= 1;
    let mut files = HashMap::new();
    for (case, packed, signatures) in [
        ("right", right.clone(), [&first[..], &second].concat()),
        ("first", right.clone(), [&first[..], &other_second].concat()),
        ("second", right.clone(), [&other_first[..], &second].concat()),
        ("alone", right.clone(), first.clone()),
        ("short", right.clone(), first[..40].to_vec()),
        ("empty", right.clone(), Vec::new()),
        ("swapped", right, [&second[..], &first].concat()),
        ("changed", changed, [&first[..], &second].concat()),
        ("older", older.clone(), ours.sign(&older).concat()),
    ] {
        publish(&mut files, case, "1.0.1", packed, &signatures);
    }
    for (case, there) in [("same", "1.0.0"), ("next", "2.0.0"), ("strange", "<html>")] {
        files.insert(format!("/{case}/1/newest-3"), there.into());
    }
    let (address, client) = serve(files);
    let source = |case: &str| Source::Engine { folder: format!("{address}/{case}"), keys: ours.keys(), group: 3 };
    let (used, new) = (version("1.0.0"), version("1.0.1"));
    let newest = |case: &str| source(case).newest(&client, used);
    assert_eq!([newest("right"), newest("same"), newest("next")], [Ok(Some(new)), Ok(None), Ok(None)]);
    assert!(newest("strange").is_err() && newest("missing").is_err());
    // After a restart it may ask as a group that has not got the new version yet.
    assert_eq!(source("same").newest(&client, new), Ok(None));

    for case in ["first", "second", "alone", "short", "empty", "swapped", "changed"] {
        let error = source(case).fetch(&client, new).err().unwrap_or_default();
        assert!(error.contains("not from the project"), "{case}: {error:?}");
    }
    let error = source("older").fetch(&client, new).err().unwrap_or_default();
    assert!(error.contains("jetgate-engine-1.0.0/"), "{error:?}");
    // Without the private halves nobody can sign for the keys in the program.
    let theirs = Source::Engine { folder: format!("{address}/right"), keys: own::Keys::of_the_project(), group: 3 };
    assert!(theirs.fetch(&client, new).is_err());

    let folder = folder("engine");
    let start = source("right").fetch(&client, new).unwrap().store(&folder).unwrap();
    assert_eq!((Version::of(&start), &start), (Some(new), &folder.join("engine.conf")));
    assert!(own::FILES.iter().all(|name| folder.join(name).is_file()));
    fs::remove_dir_all(&folder).unwrap();
}

/// A server that looks after its rules. It starts at this second.
const START: u64 = 1_800_000_000;

struct Server {
    updates: Updates,
    said: Vec<String>,
}

impl Server {
    /// Without a release nobody answers where the releases should be.
    fn new(name: &str, release: Option<Vec<u8>>) -> Self {
        let signer = Signer::new();
        let (releases, client) = match release {
            None => ("https://127.0.0.1:1".to_owned(), Client::new(&[], Arc::default()).unwrap()),
            Some(packed) => {
                let (file, signature) = (format!("/4.99.1/{NAME}"), signer.sign(&packed, 0, &[]).into_bytes());
                let (address, client) = serve(HashMap::from([(format!("{file}.asc"), signature), (file, packed)]));
                (format!("{address}/4.99.1"), client)
            }
        };
        let source = Source::Owasp { releases, key: signer.key() };
        let updates = Updates { loaded: Loaded::default(), folder: folder(name), source, client, wait: 3600, quiet: 0, usual: None };
        Self { updates, said: Vec::new() }
    }

    /// The same for the engine, whose newest release is this one.
    fn with_engine(name: &str, version: &str, more: &str) -> Self {
        let (keys, packed, mut files) = (Both::new(), engine(version, more), HashMap::new());
        let signatures = keys.sign(&packed).concat();
        publish(&mut files, "new", version.trim_end_matches(" urgent"), packed, &signatures);
        let (address, client) = serve(files);
        let source = Source::Engine { folder: format!("{address}/new"), keys: keys.keys(), group: 3 };
        let loaded = Loaded { set: Set::Engine, ..Loaded::default() };
        Self { updates: Updates { loaded, folder: folder(name), source, client, wait: 60, quiet: 0, usual: None }, said: Vec::new() }
    }

    /// Looks so many hours after the start.
    fn look(&mut self, hours: u64, refused: u64) -> bool {
        self.look_after(hours * 3600, refused)
    }

    fn look_after(&mut self, since_start: u64, refused: u64) -> bool {
        self.updates.look(Now { since_1970: START + since_start, since_start }, refused, &mut |text| self.said.push(text))
    }

    fn state(&self) -> State {
        State::read(self.updates.loaded.set, &self.updates.folder, &mut Vec::new())
    }

    fn set(&mut self, state: &State) {
        state.write(&self.updates.folder).unwrap();
        self.updates.loaded.state = state.clone();
    }

    fn has(&self, version: &str) -> bool {
        self.updates.folder.join(version).exists()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.updates.folder);
    }
}

#[test]
fn new_rules_are_on_trial_until_both_agree_for_a_day() {
    let (mut server, new) = (Server::new("trial", Some(next(|_, _| ()))), Some(version("4.99.1")));
    assert!(!server.look(0, 0));
    assert!(!server.updates.folder.exists(), "it has asked as soon as it had started");
    assert!(server.look(1, 0), "{:?}", server.said);
    let state = server.state();
    assert_eq!((state.used, state.before, state.trial, state.asked), (new, None, Some(START + 3600), Some(START + 3600)));
    assert!(server.said[0].contains("4.99.1 are on trial"), "{:?}", server.said);
    // The server could not load them for more than a day, which does not count.
    assert!(server.look(30, 0));
    let state = server.state();
    assert_eq!(state.trial, Some(START + 30 * 3600));
    server.set(&state);
    for (hour, refused) in [(53, 2), (54, 1), (77, 0)] {
        assert!(!server.look(hour, refused), "{hour}");
    }
    assert!(server.look(78, 0));
    let state = server.state();
    assert_eq!((state.used, state.before, state.trial, state.disagreements), (new, None, None, 0));
    assert!(server.said[1].contains("refusing 3 requests"), "{:?}", server.said);
    server.set(&state);
    // There is nothing newer, and it is asked once a day.
    for (hour, asked) in [(79, 79), (102, 79), (103, 103)] {
        assert!(!server.look(hour, 0));
        assert_eq!(server.state().asked, Some(START + asked * 3600));
    }
    assert!(server.said.len() == 2 && server.has("4.99.1"), "{:?}", server.said);
}

// 1.99.1 is newer than the engine in the program, whatever its number is.
#[test]
fn an_urgent_engine_decides_after_minutes() {
    const MINUTE: u64 = 60;
    let (mut server, new) = (Server::with_engine("urgent", "1.99.1 urgent", ""), Some(version("1.99.1")));
    assert!(server.look_after(MINUTE, 0), "{:?}", server.said);
    let state = server.state();
    assert_eq!((state.used, state.trial, state.is_urgent), (new, Some(START + MINUTE), true));
    assert!(server.said[0].contains("The engine rules 1.99.1 are on trial") && server.said[0].contains("10 minutes"), "{:?}", server.said);
    server.set(&state);
    assert!(!server.look_after(6 * MINUTE, 1) && !server.look_after(15 * MINUTE, 0));
    assert!(server.look_after(16 * MINUTE, 0));
    let state = server.state();
    assert_eq!((state.used, state.trial, state.is_urgent), (new, None, false));
    server.set(&state);
    // Our own server is asked every 15 minutes.
    for (minute, asked) in [(17, 17), (31, 17), (32, 32)] {
        assert!(!server.look_after(minute * MINUTE, 0));
        assert_eq!(server.state().asked, Some(START + asked * MINUTE));
    }
}

/// Attackers use the hole already, so the trial of an earlier version, which can take a week, does not hold up the repair.
#[test]
fn only_an_urgent_engine_takes_the_place_of_one_on_trial() {
    for (name, newest, is_urgent) in [("overtakes", "1.99.2 urgent", true), ("waits", "1.99.2", false)] {
        let mut server = Server::with_engine(name, newest, "");
        let mut state = State { asked: Some(START), disagreements: 2, ..State::default() };
        (state.used, state.trial) = (Some(version("1.99.1")), Some(START));
        server.set(&state);
        let file = Set::Engine.file(&server.updates.folder, state.used);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        for name in own::FILES {
            fs::write(file.with_file_name(name), source::read(&Set::Engine.built_in().with_file_name(name)).unwrap()).unwrap();
        }
        assert!(!server.look_after(60, 0), "it has asked before its time");
        assert_eq!(server.look(1, 0), is_urgent, "{:?}", server.said);
        let (state, [earlier, new]) = (server.state(), ["1.99.1", "1.99.2"].map(version));
        // The rules that had the last word keep it.
        let expected = if is_urgent { (Some(new), None, Some(START + 3600), 0) } else { (Some(earlier), None, Some(START), 2) };
        assert_eq!((state.used, state.before, state.trial, state.disagreements), expected);
        assert_eq!((state.is_urgent, server.has("1.99.2"), server.said.len()), (is_urgent, is_urgent, is_urgent.into()));
        server.set(&state);
        if is_urgent {
            assert!(server.look_after(3600 + 600, 0));
            assert_eq!((server.state().used, server.state().trial), (Some(new), None));
        } else {
            assert!(!server.look(2, 0) && server.look(24, 0), "the trial has not ended after a day");
            server.set(&server.state());
            assert!(server.look(25, 0) && server.state().used == Some(new), "{:?}", server.said);
        }
    }
}

#[test]
fn a_usual_engine_is_on_trial_for_a_day_and_a_wrong_one_never() {
    let mut server = Server::with_engine("usual", "1.99.1", "");
    assert!(server.look(1, 0), "{:?}", server.said);
    let state = server.state();
    assert!(!state.is_urgent && server.said[0].contains("a day and at most a week"), "{:?}", server.said);
    server.set(&state);
    assert!(!server.look(24, 0) && server.look(25, 0));

    let more = "SecRule ARGS \"@contains O'Brien\" \"id:202999,phase:2,deny,status:403\"\n";
    let mut server = Server::with_engine("wrong", "1.99.1", more);
    assert!(!server.look(1, 0));
    assert!(server.said[0].contains("refuse a harmless request: GET /search"), "{:?}", server.said);
    assert_eq!(server.state().refused, [version("1.99.1")]);
}

#[test]
fn a_trial_outlives_the_server_and_takes_a_week_at_most() {
    let mut server = Server::new("restart", None);
    ["4.97.0", "4.98.0", "4.99.1"].iter().for_each(|name| fs::create_dir_all(server.updates.folder.join(name)).unwrap());
    let (used, before) = (Some(version("4.99.1")), Some(version("4.98.0")));
    server.set(&State { used, before, trial: Some(START), ..State::default() });
    for hour in (0..168).step_by(12) {
        assert!(!server.look(hour, 1), "{hour}");
        let state = server.state();
        server.updates.loaded.state = state;
    }
    assert!(server.look(168, 1));
    let state = server.state();
    assert_eq!((state.used, state.before, state.trial, state.asked), (used, before, None, None));
    assert!(server.said.len() == 1 && server.said[0].contains("refusing 15 requests"), "{:?}", server.said);
    assert!(server.has("4.99.1") && server.has("4.98.0") && !server.has("4.97.0"));
}

#[test]
fn rules_that_are_wrong_about_a_request_are_not_used() {
    let rule = b"\nSecRule ARGS \"@contains O'Brien\" \"id:942999,phase:2,deny,status:403\"\n";
    let is_sql = |name: &str| name.starts_with("REQUEST-942") && name.ends_with(".conf");
    let weak = next(|name, text| {
        if is_sql(name) {
            text.clear()
        }
    });
    let strict = next(|name, text| {
        if is_sql(name) {
            text.extend(rule)
        }
    });
    for (name, release, why) in
        [("weak", weak, "let an attack pass: GET /item"), ("strict", strict, "refuse a harmless request: GET /search")]
    {
        let mut server = Server::new(name, Some(release));
        // The second time it is not even fetched.
        assert!(!server.look(1, 0) && !server.look(25, 0));
        assert!(server.said.len() == 1 && server.said[0].contains(why), "{:?}", server.said);
        assert_eq!((server.state().used, server.state().refused), (None, vec![version("4.99.1")]));
        assert!(!server.has("4.99.1"));
    }
}

#[test]
fn rules_that_start_a_program_are_not_used() {
    let release = next(|name, text| {
        if name.starts_with("REQUEST-942") && name.ends_with(".conf") {
            text.extend(b"\nSecRule ARGS \"@inspectFile /bin/true\" \"id:942999,phase:2,deny\"\n");
        }
    });
    let mut server = Server::new("program", Some(release));
    assert!(!server.look(1, 0));
    assert!(server.said.len() == 1 && server.said[0].contains("@inspectFile /bin/true is not allowed"), "{:?}", server.said);
    assert_eq!((server.state().used, server.has("4.99.1"), server.has("4.99.1.new")), (None, false, false));
}

#[test]
fn rules_that_took_too_long_are_tried_again() {
    let (mut server, used) = (Server::new("slow", Some(next(|_, _| ()))), version("4.50.0"));
    // Next to rules that do nothing, all others are slow.
    let start = Set::Owasp.file(&server.updates.folder, Some(used));
    fs::create_dir_all(start.parent().unwrap()).unwrap();
    fs::write(&start, "SecRuleEngine On\n").unwrap();
    server.set(&State { used: Some(used), ..State::default() });
    assert_eq!([server.look(1, 0), server.look(25, 0)], [false; 2], "{:?}", server.said);
    assert!(server.said.len() == 2 && server.said.iter().all(|said| said.contains("not used yet")), "{:?}", server.said);
    assert_eq!((server.state().used, server.state().refused), (Some(used), vec![]));
}

#[test]
fn rules_that_the_server_cannot_load_are_not_used_again() {
    let (mut server, new) = (Server::new("failed", None), version("4.99.1"));
    server.set(&State { used: Some(new), trial: Some(START), ..State::default() });
    server.updates.loaded = Loaded { failed: Some(new), ..Loaded::default() };
    assert!(!server.look(0, 0));
    assert_eq!(server.state(), State { refused: vec![new], ..State::default() });
}

#[test]
fn it_is_said_once_a_week_that_nobody_answers() {
    let mut server = Server::new("away", None);
    let mut hours = Vec::new();
    for hour in 0..=170 {
        assert!(!server.look(hour, 0));
        hours.extend((server.said.len() > hours.len()).then_some(hour));
    }
    assert_eq!(hours, [1, 169], "{:?}", server.said);
}

#[test]
#[ignore = "needs the current signed release in CRS_RELEASE or access to github.com"]
fn the_newest_release_is_as_the_project_has_signed_it() {
    let mut project = Source::of(Set::Owasp);
    let client = if let Some(folder) = std::env::var_os("CRS_RELEASE") {
        // Keep the test offline. Only the source of the bytes changes, never the project's key.
        let folder = PathBuf::from(folder);
        let newest = version(fs::read_to_string(folder.join("version")).unwrap().trim());
        let files = ["", ".asc"].map(|suffix| {
            let name = format!("coreruleset-{newest}-minimal.tar.gz{suffix}");
            (format!("/{newest}/download/v{newest}/{name}"), fs::read(folder.join(name)).unwrap())
        });
        let (address, client) = serve(files.into());
        project = Source::Owasp { releases: format!("{address}/{newest}"), key: Key::of_the_project() };
        client
    } else {
        Client::new(&[], Arc::default()).unwrap()
    };
    let newest = project.newest(&client, version("4.0.0")).unwrap().unwrap();
    let start = project.fetch(&client, newest).unwrap().store(&folder("real")).unwrap();
    assert_eq!(Version::of(&start), Some(newest));
    let files = |start: &Path| -> Vec<(OsString, Vec<u8>)> {
        let files = source::list(&start.with_file_name("rules")).unwrap();
        files.iter().map(|file| (file.file_name().unwrap().to_owned(), source::read(file).unwrap())).collect()
    };
    let (new, ours) = (files(&start), files(&owasp()));
    println!("{newest}: {} files of rules, as those in the program: {}", new.len(), new == ours);
    assert!(Version::of(&owasp()) != Some(newest) || new == ours);
    fs::remove_dir_all(start.parent().unwrap()).unwrap();
}

#[test]
fn a_command_asks_at_once() {
    let mut server = Server::new("now", Some(next(|_, _| ())));
    let obey = |server: &mut Server, wish| {
        let now = Now { since_1970: START, since_start: 0 };
        server.updates.obey(wish, now, &mut |_| ())
    };
    // The project was asked today, and since then nobody is to ask it.
    server.set(&State { asked: Some(START), is_off: true, ..State::default() });
    assert!(!server.look(48, 0) && server.state().asked == Some(START), "{:?}", server.said);
    let said = obey(&mut server, Wish::Now).unwrap();
    assert!(said.contains("The OWASP rules 4.99.1 are on trial from now on"), "{said}");
    assert!(server.look(0, 0) && server.has("4.99.1"));
    // One trial comes after the other.
    let why = obey(&mut server, Wish::Now).unwrap_err();
    assert!(why.contains("4.99.1 are on trial. A newer version has to wait until that is over. To leave"), "{why}");
    let said = obey(&mut server, Wish::Back).unwrap();
    assert!(said.contains("in the program are in use again, and the version 4.99.1 is not taken any more"), "{said}");
    assert!(!server.has("4.99.1") && server.state().is_off);
    let said = obey(&mut server, Wish::Now).unwrap();
    assert_eq!(said, "There are no newer OWASP rules than those in use. These are not taken: 4.99.1.");
}

#[test]
fn a_command_hears_why_nothing_comes() {
    let mut server = Server::new("why", None);
    // The log says so only once a week.
    server.set(&State { said: Some(START), ..State::default() });
    let why = server.updates.obey(Wish::Now, Now { since_1970: START, since_start: 0 }, &mut |_| ()).unwrap_err();
    assert!(why.starts_with("New OWASP rules cannot be fetched, so those in use stay."), "{why}");
}
