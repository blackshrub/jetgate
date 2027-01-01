//! A small authority of our own, so that clients check certificates for real.
use super::Server;
use rustls::{
    ClientConfig, RootCertStore,
    crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs},
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    version::{TLS12, TLS13},
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::{SystemTime, UNIX_EPOCH},
};

const NAMES: [&str; 3] = ["site.test", "other.test", "visitor"];

/// Our own authority.
pub struct Authority {
    pub root: String,
    /// Those that sign for it, with their key.
    pub middle: (String, String),
    /// A chain and a key for each name.
    pub signed: Vec<(String, String)>,
}

/// Where it makes certificates. It is empty at first.
struct Desk(PathBuf);

const NEW: &str = "req -config conf -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256";

impl Desk {
    fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let name = format!("authority-{}-{}", std::process::id(), COUNT.fetch_add(1, Relaxed));
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("conf"), "[req]\ndistinguished_name=dn\n[dn]\n").unwrap();
        Self(folder)
    }

    fn openssl(&self, line: &str) {
        let result = Command::new("openssl").current_dir(&self.0).args(line.split(' ')).output().expect("openssl is needed for this test");
        assert!(result.status.success(), "openssl {line}: {}", String::from_utf8_lossy(&result.stderr));
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap()
    }

    /// A chain and a key for this name.
    fn sign(&self, name: &str) -> (String, String) {
        fs::write(self.0.join("names"), format!("subjectAltName=DNS:{name}\nbasicConstraints=critical,CA:FALSE\n")).unwrap();
        self.openssl(&format!("{NEW} -subj /CN={name} -keyout {name}.key -out {name}.csr"));
        self.openssl(&format!("x509 -req -in {name}.csr -CA middle -CAkey middle.key -CAcreateserial -days 30 -extfile names -out {name}"));
        (self.read(name) + &self.read("middle"), self.read(&format!("{name}.key")))
    }
}

impl Drop for Desk {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn authority() -> &'static Authority {
    static MADE: OnceLock<Authority> = OnceLock::new();
    MADE.get_or_init(|| {
        let desk = Desk::new();
        fs::write(desk.0.join("ca"), "basicConstraints=critical,CA:TRUE\n").unwrap();
        desk.openssl(&format!("{NEW} -x509 -days 30 -subj /CN=Root -addext basicConstraints=critical,CA:TRUE -keyout root.key -out root"));
        desk.openssl(&format!("{NEW} -subj /CN=Middle -keyout middle.key -out middle.csr"));
        desk.openssl("x509 -req -in middle.csr -CA root -CAkey root.key -CAcreateserial -days 30 -extfile ca -out middle");
        Authority {
            signed: NAMES.iter().map(|name| desk.sign(name)).collect(),
            root: desk.read("root"),
            middle: (desk.read("middle"), desk.read("middle.key")),
        }
    })
}

/// Another chain and key for a name that has one.
pub fn signed_again(name: &str) -> (String, String) {
    let desk = Desk::new();
    let (chain, key) = &authority().middle;
    fs::write(desk.0.join("middle"), chain).unwrap();
    fs::write(desk.0.join("middle.key"), key).unwrap();
    desk.sign(name)
}

/// The same with a certificate that is good from this day until that one, both counted from now.
pub fn signed_between(name: &str, from: i64, until: i64) -> (String, String) {
    signed_for(&[name], from * 86_400, until * 86_400)
}

/// The same for several names, with the times in seconds.
pub fn signed_for(names: &[&str], from: i64, until: i64) -> (String, String) {
    let name = names[0];
    let desk = Desk::new();
    let (chain, key) = &authority().middle;
    let settings = "[req]\ndistinguished_name=dn\n[dn]\n[ca]\ndefault_ca=own\n[own]\ndatabase=index\nnew_certs_dir=.\ncertificate=middle\n\
                    private_key=middle.key\nserial=serial\ndefault_md=sha256\npolicy=any\n[any]\ncommonName=supplied\n";
    let names = format!("subjectAltName=DNS:{}\nbasicConstraints=critical,CA:FALSE\n", names.join(",DNS:"));
    for (file, text) in
        [("middle", &**chain), ("middle.key", key), ("conf", settings), ("index", ""), ("serial", "01\n"), ("names", &names)]
    {
        fs::write(desk.0.join(file), text).unwrap();
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let time = |after: i64| {
        let time = Command::new("date").args(["-u", "-d", &format!("@{}", now + after), "+%Y%m%d%H%M%SZ"]).output().unwrap();
        String::from_utf8(time.stdout).unwrap().trim().to_owned()
    };
    desk.openssl(&format!("{NEW} -subj /CN={name} -keyout {name}.key -out {name}.csr"));
    let times = format!("-startdate {} -enddate {}", time(from), time(until));
    desk.openssl(&format!("ca -config conf -batch -notext -in {name}.csr -extfile names {times} -out {name}"));
    (desk.read(name) + chain, desk.read(&format!("{name}.key")))
}

/// The list of revoked certificates of the authority in the middle, with the first one of each of these names.
pub fn list_of_revoked(names: &[&str]) -> String {
    let desk = Desk::new();
    let (chain, key) = &authority().middle;
    let settings =
        "[ca]\ndefault_ca=own\n[own]\ndatabase=index\ncertificate=middle\nprivate_key=middle.key\ncrlnumber=number\ndefault_md=sha256\n";
    for (file, text) in [("middle", &**chain), ("middle.key", key), ("conf", settings), ("index", ""), ("number", "01\n")] {
        fs::write(desk.0.join(file), text).unwrap();
    }
    for name in names {
        let (certificate, _) = &authority().signed[NAMES.iter().position(|known| known == name).unwrap()];
        fs::write(desk.0.join(name), certificate).unwrap();
        desk.openssl(&format!("ca -config conf -revoke {name}"));
    }
    desk.openssl("ca -config conf -gencrl -crldays 30 -out list");
    desk.read("list")
}

/// A client that trusts our authority. It can have a certificate of its own.
pub fn client(is_old: bool, own: bool) -> Arc<ClientConfig> {
    client_with(aws_lc_rs::DEFAULT_KX_GROUPS, is_old, own)
}

/// The same with these groups for the key exchange.
pub fn client_with(groups: &[&'static dyn SupportedKxGroup], is_old: bool, own: bool) -> Arc<ClientConfig> {
    client_from(CryptoProvider { kx_groups: groups.to_vec(), ..aws_lc_rs::default_provider() }, is_old, own)
}

/// The same with all that a client may choose.
pub fn client_from(provider: CryptoProvider, is_old: bool, own: bool) -> Arc<ClientConfig> {
    client_showing(provider, is_old, own.then(|| &authority().signed[2]))
}

/// The same with this chain and key of its own.
pub fn client_showing(provider: CryptoProvider, is_old: bool, own: Option<&(String, String)>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(authority().root.as_bytes()).unwrap()).unwrap();
    let builder = ClientConfig::builder_with_provider(Arc::new(provider));
    let builder = builder.with_protocol_versions(&[if is_old { &TLS12 } else { &TLS13 }]).unwrap();
    let config = builder.with_root_certificates(roots);
    let Some((chain, key)) = own else { return Arc::new(config.with_no_client_auth()) };
    let chain = CertificateDer::pem_slice_iter(chain.as_bytes()).map(Result::unwrap).collect();
    Arc::new(config.with_client_auth_cert(chain, PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap()).unwrap())
}

/// The files for a server with two sites.
pub fn certificates() -> [(&'static str, &'static str); 5] {
    let authority = authority();
    let [a, b, _] = &authority.signed[..] else { unreachable!() };
    [("a.pem", &a.0), ("a.key", &a.1), ("b.pem", &b.0), ("b.key", &b.1), ("root.pem", &authority.root)]
}

/// A server with a certificate for each of its two sites.
pub fn two_sites(lines: &str, other: &str, files: &[(&str, &str)], has_ring: bool) -> Server {
    let listen = "listen 127.0.0.1:0 tls\n rules off";
    let config = format!(
        "site.test {{\n {listen}\n certificate a.pem a.key\n {lines}\n}}\nother.test {{\n {listen}\n certificate b.pem b.key\n {other}\n}}\n"
    );
    Server::begin(&config, &certificates().iter().chain(files).copied().collect::<Vec<_>>(), has_ring)
}
