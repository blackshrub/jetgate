//! The authority of this machine. It gives certificates for names that nobody else can vouch for, such as `shop.localhost` or `nas.lan`.
use crate::{
    der::{
        ADDRESS, AUTHORITY_KEY, BITS, BYTES, Certificate, DNS, IDENTIFIER, INTEGER, Key, LIST, alternative_names, common_name, element,
        extension, is_vouched, named, subject,
    },
    store::write,
    text::{from_pem, to_pem},
};
use aws_lc_rs::digest::{SHA256, digest};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{io::ErrorKind, ops::Range, path::Path};

const ROOT: &str = "root.pem";
const ROOT_KEY: &str = "root.key";
/// The one before, which is used again if it turns out that the clock was wrong.
const OLD_ROOT: &str = "old.pem";
const OLD_KEY: &str = "old.key";
/// How the name of each of them begins.
pub const NAMED: &str = "jetgate on ";

const OWN_KEY: &[u8] = &[0x55, 0x1d, 0x0e];
const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const BASIC: &[u8] = &[0x55, 0x1d, 0x13];
const CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
const PURPOSE: &[u8] = &[0x55, 0x1d, 0x25];
const SERVER: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

/// Everything the authority can vouch for: these names, and all below them.
const NAMES: [&str; 8] = ["localhost", "local", "internal", "test", "lan", "home", "corp", "home.arpa"];
/// The addresses of the machine itself and of private networks, each with its mask.
const NETS: [[[u8; 4]; 2]; 4] = [
    [[127, 0, 0, 0], [255, 0, 0, 0]],
    [[10, 0, 0, 0], [255, 0, 0, 0]],
    [[172, 16, 0, 0], [255, 240, 0, 0]],
    [[192, 168, 0, 0], [255, 255, 0, 0]],
];

const DAY: u64 = 86_400;
const TEN_YEARS: u64 = 3652 * DAY;
/// How long a certificate of a site is good. It is renewed after two thirds of that.
const LIFETIME: u64 = 90 * DAY;

/// The key that signs, and the certificate that devices have to trust once.
pub struct Authority {
    key: Key,
    root: Vec<u8>,
    /// It was made just now, so no device can trust it yet.
    pub is_new: bool,
    /// When it begins, if the clock stands before that.
    pub begins: Option<u64>,
}

/// Nothing if one of the files is missing.
fn read(folder: &Path, files: [&str; 2]) -> Result<Option<[String; 2]>, String> {
    let read = |name| match plain::named::read_to_string(&folder.join(name)) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{} cannot be read: {error}.", folder.join(name).display())),
    };
    let [first, second] = files.map(read);
    Ok(first?.zip(second?).map(Into::into))
}

/// The certificate of such an authority, for whoever is to trust it.
pub struct Root {
    /// What browsers and systems show in their lists.
    pub name: String,
    pub pem: String,
    pub until: u64,
    /// Its SHA-256, by which people compare it on two devices.
    pub print: [u8; 32],
}

impl Root {
    /// Nothing if it is not one of ours, which can vouch only for names of this machine and of private networks.
    pub fn read(text: &str) -> Option<Self> {
        let (name, der) = Self::named(text)?;
        // The limits may stand in a place where nobody else looks for them. So all of it has to be what `Authority::new` writes.
        let is_ours = !name.contains(char::is_control) && is_vouched(&der, &named(&name), about);
        let until = Certificate::read(&der)?.until;
        let print = digest(&SHA256, &der).as_ref().try_into().ok()?;
        is_ours.then(|| Self { name, pem: to_pem("CERTIFICATE", &der), until, print })
    }

    /// Whether it has a name like one of ours. That is enough to take it out of a list, and never to put it in.
    pub fn has_our_name(text: &str) -> bool {
        Self::named(text).is_some()
    }

    fn named(text: &str) -> Option<(String, Vec<u8>)> {
        let der = from_pem("CERTIFICATE", text)?.pop()?;
        let name = common_name(&subject(&der)?)?.to_owned();
        name.starts_with(NAMED.trim_end()).then_some((name, der))
    }
}

/// The certificate of a site.
pub struct Leaf {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub from: u64,
    pub until: u64,
    /// When the next one is due.
    pub renewal: u64,
}

/// A certificate with this is good for servers, and for nothing else.
fn for_servers() -> Vec<u8> {
    element(LIST, &[&element(IDENTIFIER, &[SERVER])])
}

/// Both `10.0.0.0/8` and the like, and the two of IPv6: `::1` and `fc00::/7`.
fn constraints() -> Vec<u8> {
    let names = NAMES.iter().map(|name| element(DNS, &[name.as_bytes()]));
    let nets = NETS.iter().map(|net| element(ADDRESS, &[&net.concat()]));
    let (mut own, mut private) = ([0; 32], [0; 32]);
    own[15] = 1;
    own[16..].fill(0xff);
    (private[0], private[16]) = (0xfc, 0xfe);
    let nets = nets.chain([own, private].map(|net| element(ADDRESS, &[&net])));
    let all: Vec<_> = names.chain(nets).map(|one| element(LIST, &[&one])).collect();
    extension(CONSTRAINTS, true, &element(LIST, &[&element(0xa0, &[&all.concat()])]))
}

/// What a certificate calls the key of its authority.
fn key_name(public: &[u8]) -> Vec<u8> {
    digest(&SHA256, public).as_ref()[..20].to_vec()
}

/// All that the certificate of an authority with this key says about what it is good for.
fn about(public: &[u8]) -> [Vec<u8>; 5] {
    [
        extension(BASIC, true, &element(LIST, &[&[0x01, 1, 0xff], &[INTEGER, 1, 0]])),
        extension(KEY_USAGE, true, &[BITS, 2, 2, 0x04]),
        // Devices trust it for years. A stolen key could sign nothing for mail, for programs or for people.
        extension(PURPOSE, false, &for_servers()),
        extension(OWN_KEY, false, &element(BYTES, &[&key_name(public)])),
        constraints(),
    ]
}

impl Authority {
    /// The one in this folder. The first time it is made there, and also once it has ended. A clock can be wrong today, or was when one
    /// of them was made, so the last two stay there and none that devices trust gets lost.
    pub fn open(folder: &Path, machine: &str, now: u64) -> Result<Self, String> {
        let Some(own) = read(folder, [ROOT_KEY, ROOT])? else { return Self::new(folder, machine, now) };
        let Some((time, authority)) = Self::from_files(&own) else {
            return Err(format!(
                "The two files in {} do not belong together, or one is broken. Delete this folder, and jetgate makes a new authority. Every device has to trust that one again.",
                folder.display()
            ));
        };
        if time.contains(&now) {
            return Ok(authority);
        }
        let aside = |[key, root]: [String; 2]| [(OLD_KEY, key), (OLD_ROOT, root)];
        if let Some(old) = read(folder, [OLD_KEY, OLD_ROOT])?
            && let Some((time, authority)) = Self::from_files(&old)
            && time.contains(&now)
        {
            let [key, root] = old;
            write(folder, &[[(ROOT_KEY, key), (ROOT, root)], aside(own)].concat())?;
            return Ok(authority);
        }
        if now < time.start {
            return Ok(Self { begins: Some(time.start), ..authority });
        }
        write(folder, &aside(own))?;
        Self::new(folder, machine, now)
    }

    /// From when until when it is good, and the authority. Nothing if the two files are not a pair.
    fn from_files([key, root]: &[String; 2]) -> Option<(Range<u64>, Self)> {
        let root = from_pem("CERTIFICATE", root)?.pop()?;
        let key = Key::open(from_pem("PRIVATE KEY", key)?.pop()?)?;
        let (about, public) = (Certificate::read(&root)?, key.public());
        let is_pair = subject(&root).is_some() && root.windows(public.len()).any(|part| part == public);
        is_pair.then_some((about.from..about.until, Self { key, root, is_new: false, begins: None }))
    }

    fn new(folder: &Path, machine: &str, now: u64) -> Result<Self, String> {
        let key = Key::new()?;
        // A common name has 64 signs at most.
        let machine: String = machine.chars().filter(|sign| !sign.is_control()).take(53).collect();
        let name = named(format!("{NAMED}{machine}").trim_end());
        let from = now.saturating_sub(DAY);
        let extensions = about(&key.public());
        let root = key.vouch([&name, &name], &key.public(), [from, from + TEN_YEARS], &extensions.each_ref().map(|one| &**one))?;
        write(folder, &[(ROOT_KEY, to_pem("PRIVATE KEY", &key.pkcs8)), (ROOT, to_pem("CERTIFICATE", &root))])?;
        Ok(Self { key, root, is_new: true, begins: None })
    }

    /// A certificate with a key of its own for these names and addresses.
    pub fn give(&self, names: &[String], now: u64) -> Result<Leaf, String> {
        let key = Key::new()?;
        let authority = element(LIST, &[&element(0x80, &[&key_name(&self.key.public())])]);
        let extensions = [
            extension(KEY_USAGE, true, &[BITS, 2, 7, 0x80]),
            extension(PURPOSE, false, &for_servers()),
            extension(AUTHORITY_KEY, false, &authority),
            alternative_names(names),
        ];
        let issuer = subject(&self.root).ok_or("The authority of this machine is broken.")?;
        let from = now.saturating_sub(DAY);
        let extensions = extensions.each_ref().map(|one| &**one);
        let leaf = self.key.vouch([&issuer, &named("jetgate")], &key.public(), [from, from + LIFETIME], &extensions)?;
        let renewal = Certificate::read(&leaf).ok_or("The new certificate is broken.")?.renewal();
        let key = PrivatePkcs8KeyDer::from(key.pkcs8).into();
        Ok(Leaf { chain: vec![leaf.into()], key, from, until: from + LIFETIME, renewal })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, os::unix::fs::PermissionsExt, path::PathBuf, process, process::Command};

    const NOW: u64 = 1_798_295_400;

    fn folder(name: &str) -> PathBuf {
        let folder = env::temp_dir().join(format!("jetgate-authority-{name}-{}", process::id()));
        let _ = fs::remove_dir_all(&folder);
        folder
    }

    fn names(text: &str) -> Vec<String> {
        text.split(' ').map(str::to_owned).collect()
    }

    /// Whether it succeeded and what it said, or nothing on a machine without `openssl`.
    fn openssl(arguments: &str, folder: &Path) -> Option<(bool, String)> {
        let output = Command::new("openssl").args(arguments.split(' ')).current_dir(folder).output().ok()?;
        // Versions before 3.2 write `CN = name`, and later ones `CN=name`.
        let said = String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).replace("CN = ", "CN=");
        Some((output.status.success(), said))
    }

    #[test]
    fn openssl_accepts_near_names_and_no_public_one() {
        let folder = folder("openssl");
        let authority = Authority::open(&folder, "atlas", NOW).unwrap();
        let verify = |given: &str| {
            let leaf = authority.give(&names(given), NOW).unwrap();
            fs::write(folder.join("leaf.pem"), to_pem("CERTIFICATE", &leaf.chain[0])).unwrap();
            openssl(&format!("verify -x509_strict -purpose sslserver -attime {NOW} -CAfile root.pem leaf.pem"), &folder)
        };
        let near = "localhost shop.localhost *.shop.localhost nas.local a.internal a.test nas.lan nas.home a.corp nas.home.arpa \
                    127.0.0.1 10.1.2.3 172.31.0.1 192.168.1.5 ::1 fd00::1";
        for near in near.split(' ').chain([near]) {
            let Some((is_good, said)) = verify(near) else { return };
            assert!(is_good, "{near}: {said}");
        }
        for far in "example.com lan.example.com notlocal arpa 8.8.8.8 172.32.0.1 192.169.0.1 2001:db8::1 ::2".split(' ') {
            for given in [far.to_owned(), format!("nas.lan {far}")] {
                let (is_good, said) = verify(&given).unwrap();
                assert!(!is_good && said.contains("permitted subtree violation"), "{given}: {said}");
            }
        }
        let (_, root) = openssl("x509 -in root.pem -noout -text", &folder).unwrap();
        for part in [
            "CN=jetgate on atlas",
            "CA:TRUE, pathlen:0",
            "Certificate Sign\n",
            "TLS Web Server Authentication",
            "Name Constraints: critical",
            "DNS:home.arpa",
            "IP:172.16.0.0/255.240.0.0",
        ] {
            assert!(root.contains(part), "{part} is missing in {root}");
        }
        let pem = fs::read_to_string(folder.join(ROOT)).unwrap();
        let known = Root::read(&pem).unwrap();
        assert_eq!((&*known.name, &known.pem, known.until), ("jetgate on atlas", &pem, NOW - DAY + TEN_YEARS));
        let (_, print) = openssl("x509 -in root.pem -noout -fingerprint -sha256", &folder).unwrap();
        let own: Vec<_> = known.print.iter().map(|byte| format!("{byte:02X}")).collect();
        assert!(print.trim_end().ends_with(&format!("={}", own.join(":"))), "{print}");
        verify("nas.lan 192.168.1.5");
        // Nobody is asked to trust anything else, such as the certificate of a site or an authority that can vouch for every name.
        assert!(Root::read(&fs::read_to_string(folder.join("leaf.pem")).unwrap()).is_none());
        openssl("req -x509 -newkey ed25519 -nodes -keyout any.key -out any.pem -subj /CN=jetgate_on_atlas", &folder).unwrap();
        assert!(Root::read(&fs::read_to_string(folder.join("any.pem")).unwrap()).is_none());
        let (_, leaf) = openssl("x509 -in leaf.pem -noout -text", &folder).unwrap();
        for part in
            ["Issuer: CN=jetgate on atlas", "DNS:nas.lan, IP Address:192.168.1.5", "TLS Web Server Authentication", "Digital Signature"]
        {
            assert!(leaf.contains(part), "{part} is missing in {leaf}");
        }
        fs::remove_dir_all(folder).unwrap();
    }

    /// An authority of somebody else that looks like one of ours, apart from this.
    fn forged(name: &[u8], change: impl FnOnce(&mut Vec<Vec<u8>>)) -> String {
        let key = Key::new().unwrap();
        let mut extensions = about(&key.public()).to_vec();
        change(&mut extensions);
        let extensions: Vec<_> = extensions.iter().map(|one| &**one).collect();
        to_pem("CERTIFICATE", &key.vouch([name, name], &key.public(), [NOW - DAY, NOW + DAY], &extensions).unwrap())
    }

    #[test]
    fn an_authority_is_ours_only_with_exactly_our_limits() {
        let ours = named("jetgate on nas");
        let good = forged(&ours, |_| ());
        assert_eq!(Root::read(&good).map(|root| root.name).as_deref(), Some("jetgate on nas"));
        let foreign = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8d, 0x1f, 0x01];
        let no_limits = extension(CONSTRAINTS, true, &element(LIST, &[]));
        let any_depth = extension(BASIC, true, &element(LIST, &[&[0x01, 1, 0xff]]));
        let signs_all = extension(PURPOSE, false, &element(LIST, &[&element(IDENTIFIER, &[&[0x55, 0x1d, 0x25, 0]])]));
        let all = [
            ("limits inside another extension", forged(&ours, |all| all[4] = extension(foreign, false, &constraints()))),
            ("limits in the name of the key", forged(&ours, |all| all[4] = extension(OWN_KEY, false, &constraints()))),
            ("no limits", forged(&ours, |all| _ = all.pop())),
            ("limits that nobody has to know", forged(&ours, |all| all[4] = extension(CONSTRAINTS, false, &constraints()))),
            ("empty limits first", forged(&ours, |all| all.insert(4, no_limits))),
            ("more authorities below it", forged(&ours, |all| all[0] = any_depth)),
            ("good for everything", forged(&ours, |all| all[2] = signs_all)),
            ("one more extension", forged(&ours, |all| all.push(extension(foreign, false, &[5, 0])))),
            ("another name", forged(&named("Office"), |_| ())),
            ("a name that changes the terminal", forged(&named("jetgate on \u{1b}[2J"), |_| ())),
            ("limits in a longer name", forged(&element(LIST, &[&ours[2..], &constraints()]), |all| _ = all.pop())),
        ];
        for (what, pem) in all {
            assert!(Root::read(&pem).is_none(), "{what}");
            // It can still be taken out of a list again.
            assert_eq!(Root::has_our_name(&pem), what != "another name", "{what}");
        }
        // Every other way to write the same down, and whatever stands behind it.
        let der = from_pem("CERTIFICATE", &good).unwrap().pop().unwrap();
        assert!(Root::read(&to_pem("CERTIFICATE", &[&*der, &[0]].concat())).is_none());
        // Only the number of the certificate and the signature, which nobody looks at in an authority, can be others.
        let signed = 8 + usize::from(u16::from_be_bytes([der[6], der[7]]));
        let is_free = |&at: &usize| {
            let mut wrong = der.clone();
            wrong[at] ^= 0x40;
            Root::read(&to_pem("CERTIFICATE", &wrong)).is_some()
        };
        let free: Vec<_> = (0..signed).filter(is_free).collect();
        assert_eq!(free, (15..31).collect::<Vec<_>>());
    }

    #[test]
    fn the_authority_stays_until_it_ends() {
        let folder = folder("stays");
        let first = Authority::open(&folder, &"m".repeat(64), NOW).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&folder), mode(&folder.join(ROOT_KEY))), (0o700, 0o600));
        // Another name of the machine changes nothing.
        let again = Authority::open(&folder, "other", NOW + 9 * 365 * DAY).unwrap();
        assert!(first.is_new && !again.is_new && first.root == again.root);
        let leaf = again.give(&names("nas.lan"), NOW).unwrap();
        assert_eq!((leaf.until - leaf.from, leaf.renewal - leaf.from), (90 * DAY, 60 * DAY));
        let next = Authority::open(&folder, "", NOW + TEN_YEARS).unwrap();
        assert!(next.is_new && next.root != first.root);
        // The key of another one is not used, and nothing is overwritten.
        fs::write(folder.join(ROOT_KEY), to_pem("PRIVATE KEY", &Key::new().unwrap().pkcs8)).unwrap();
        let kept = fs::read(folder.join(ROOT)).unwrap();
        let problem = Authority::open(&folder, "", NOW + TEN_YEARS).err().unwrap();
        assert!(problem.contains("do not belong together") && fs::read(folder.join(ROOT)).unwrap() == kept, "{problem}");
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_wrong_clock_loses_no_authority() {
        let folder = folder("clock");
        let open = |now| Authority::open(&folder, "nas", now).unwrap();
        // Made before the clock of the machine was set.
        assert!(open(60).is_new);
        let good = open(NOW);
        assert!(good.is_new && good.begins.is_none());
        let on_disk = || from_pem("CERTIFICATE", &fs::read_to_string(folder.join(ROOT)).unwrap()).unwrap().pop().unwrap();
        // Far behind, a little behind and far ahead: once the clock is right, the devices still trust it.
        for (wrong, begins, is_new) in [
            (60, None, false),
            (20 * 365 * DAY, Some(NOW - DAY), false),
            (NOW - 400 * DAY, Some(NOW - DAY), false),
            (NOW + 2 * TEN_YEARS, None, true),
            (NOW - 400 * DAY, Some(NOW - DAY), false),
        ] {
            let other = open(wrong);
            assert_eq!((other.begins, other.is_new), (begins, is_new), "{wrong}");
            assert!(other.root == on_disk() && (begins.is_none() || other.root == good.root), "{wrong}");
            let back = open(NOW + DAY);
            assert!(!back.is_new && back.begins.is_none() && back.root == good.root && good.root == on_disk(), "{wrong}");
        }
        fs::remove_dir_all(folder).unwrap();
    }
}
