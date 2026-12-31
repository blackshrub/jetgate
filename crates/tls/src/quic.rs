//! The sites for HTTP/3. The certificates and their keys are the same as for TCP, only the handshake is the one of our own crate.
use crate::sites::{Find, Keys};
use crate::tickets::ForQuic;
use handshake::{Alert, Group, Hello, Identity, Key, Signer, Site, Sites};
use rustls::SignatureScheme;
use rustls::compress::{BROTLI_COMPRESSOR, CompressionLevel, ZLIB_COMPRESSOR};
use rustls::sign::{CertifiedKey, SigningKey};
use std::fmt;
use std::sync::Arc;

/// All that TLS 1.3 has for certificates: elliptic curves, RSA with the shortest hash first, and ML-DSA.
const SCHEMES: [u16; 10] = [0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0904, 0x0905, 0x0906];

/// Signs with the key that rustls has read, so that there is only one of it.
struct Shared(Arc<dyn SigningKey>);

impl Signer for Shared {
    fn sign(&self, scheme: u16, text: &[u8]) -> Option<Vec<u8>> {
        self.0.choose_scheme(&[scheme.into()])?.sign(text).ok()
    }
}

fn identity(key: &CertifiedKey) -> Option<Arc<Identity>> {
    let can = |scheme: &u16| key.key.choose_scheme(&[SignatureScheme::from(*scheme)]).is_some();
    let own = Key::of(Shared(key.key.clone()), SCHEMES.into_iter().filter(can).collect());
    let zlib = |text: &[u8]| ZLIB_COMPRESSOR.compress(text.to_vec(), CompressionLevel::Amortized).ok();
    let brotli = |text: &[u8]| BROTLI_COMPRESSOR.compress(text.to_vec(), CompressionLevel::Amortized).ok();
    Identity::new(&key.cert, own, &[(1, &zlib), (2, &brotli)]).map(Arc::new)
}

/// What visitors with HTTP/3 get from the site with these certificates, once for each: that one comes first, and the others follow.
pub(crate) fn sites(keys: &[Arc<CertifiedKey>], is_quantum_safe: bool) -> Vec<Arc<Site>> {
    let all: Vec<_> = keys.iter().map(|key| identity(key)).collect();
    let led_by = |first: usize| {
        let mut site = Site::new(all[first..].iter().chain(&all[..first]).flatten().cloned().collect(), b"h3");
        site.groups.retain(|group: &Group| !is_quantum_safe || group.is_quantum_safe());
        site.tickets = Some(Arc::new(ForQuic));
        Arc::new(site)
    };
    (0..all.len().max(1)).map(led_by).collect()
}

/// Those of all sites that HTTP/3 can serve, and whether a site only lets in visitors who are safe from quantum computers.
pub(crate) struct ByName {
    pub find: Arc<Find>,
    pub open: Vec<Option<(Arc<Keys>, bool)>>,
}

impl fmt::Debug for ByName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} sites", self.open.len())
    }
}

impl ByName {
    pub fn number(&self, name: Option<&str>) -> usize {
        name.and_then(|name| (self.find)(&name.to_ascii_lowercase())).unwrap_or(0)
    }
}

impl Sites for ByName {
    fn choose(&self, hello: &Hello) -> Result<Arc<Site>, Alert> {
        let open = self.open.get(self.number(hello.name)).and_then(Option::as_ref);
        open.and_then(|(keys, is_quantum_safe)| keys.for_quic(hello.name, *is_quantum_safe)).ok_or(Alert::UnrecognizedName)
    }
}
