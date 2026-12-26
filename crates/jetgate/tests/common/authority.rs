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
    path::Path,
    process::Command,
    sync::{Arc, OnceLock},
};

const NAMES: [&str; 3] = ["site.test", "other.test", "visitor"];

/// Our own authority.
pub struct Authority {
    pub root: String,
    /// A chain and a key for each name.
    pub signed: Vec<(String, String)>,
}

pub fn authority() -> &'static Authority {
    static MADE: OnceLock<Authority> = OnceLock::new();
    MADE.get_or_init(|| {
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("authority-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let openssl = |line: &str| {
            let result =
                Command::new("openssl").current_dir(&folder).args(line.split(' ')).output().expect("openssl is needed for this test");
            assert!(result.status.success(), "openssl {line}: {}", String::from_utf8_lossy(&result.stderr));
        };
        fs::write(folder.join("conf"), "[req]\ndistinguished_name=dn\n[dn]\n").unwrap();
        fs::write(folder.join("ca"), "basicConstraints=critical,CA:TRUE\n").unwrap();
        let new = "req -config conf -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256";
        openssl(&format!("{new} -x509 -days 30 -subj /CN=Root -addext basicConstraints=critical,CA:TRUE -keyout root.key -out root"));
        openssl(&format!("{new} -subj /CN=Middle -keyout middle.key -out middle.csr"));
        openssl("x509 -req -in middle.csr -CA root -CAkey root.key -CAcreateserial -days 30 -extfile ca -out middle");
        let read = |name: &str| fs::read_to_string(folder.join(name)).unwrap();
        let sign = |name: &&str| {
            fs::write(folder.join("names"), format!("subjectAltName=DNS:{name}\nbasicConstraints=critical,CA:FALSE\n")).unwrap();
            openssl(&format!("{new} -subj /CN={name} -keyout {name}.key -out {name}.csr"));
            openssl(&format!("x509 -req -in {name}.csr -CA middle -CAkey middle.key -CAcreateserial -days 30 -extfile names -out {name}"));
            (read(name) + &read("middle"), read(&format!("{name}.key")))
        };
        let made = Authority { signed: NAMES.iter().map(sign).collect(), root: read("root") };
        fs::remove_dir_all(folder).unwrap();
        made
    })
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
    let authority = authority();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(authority.root.as_bytes()).unwrap()).unwrap();
    let builder = ClientConfig::builder_with_provider(Arc::new(provider));
    let builder = builder.with_protocol_versions(&[if is_old { &TLS12 } else { &TLS13 }]).unwrap();
    let config = builder.with_root_certificates(roots);
    let (chain, key) = &authority.signed[2];
    let chain = CertificateDer::pem_slice_iter(chain.as_bytes()).map(Result::unwrap).collect();
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
    Arc::new(if own { config.with_client_auth_cert(chain, key).unwrap() } else { config.with_no_client_auth() })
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
