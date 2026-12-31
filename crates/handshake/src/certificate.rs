//! Certificates with their keys, and the messages that show them: RFC 8446 section 4.4 and RFC 8879.
use crate::hello::Numbers;
use aws_lc_rs::{
    rand::SystemRandom,
    rsa,
    signature::{
        self, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, ML_DSA_44_SIGNING,
        ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair, RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512,
    },
};
use std::{borrow::Cow, fmt};

const CERTIFICATE: u8 = 11;
const COMPRESSED: u8 = 25;

enum Kind {
    Ecdsa(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    MlDsa(PqdsaKeyPair),
    Rsa(rsa::KeyPair),
    Other(Box<dyn Signer>),
}

/// Signs with a private key that somebody else keeps.
pub trait Signer: Send + Sync {
    fn sign(&self, scheme: u16, text: &[u8]) -> Option<Vec<u8>>;
}

/// A private key, with the number of its signature scheme. RSA has three.
pub struct Key {
    kind: Kind,
    schemes: Cow<'static, [u16]>,
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Key({:04x?})", self.schemes)
    }
}

impl Key {
    /// `schemes` are the numbers of those that it can sign with, the most wanted first.
    pub fn of(signer: impl Signer + 'static, schemes: Vec<u16>) -> Self {
        Self { kind: Kind::Other(Box::new(signer)), schemes: schemes.into() }
    }

    /// PKCS#8, or the older forms for elliptic curves and RSA. None when it is of another kind or damaged.
    pub fn from_der(der: &[u8]) -> Option<Self> {
        for (curve, schemes) in [(&ECDSA_P256_SHA256_ASN1_SIGNING, &[0x0403][..]), (&ECDSA_P384_SHA384_ASN1_SIGNING, &[0x0503])] {
            let key = EcdsaKeyPair::from_pkcs8(curve, der).or_else(|_| EcdsaKeyPair::from_private_key_der(curve, der));
            if let Ok(key) = key {
                return Some(Self { kind: Kind::Ecdsa(key), schemes: schemes.into() });
            }
        }
        if let Ok(key) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
            return Some(Self { kind: Kind::Ed25519(key), schemes: (&[0x0807]).into() });
        }
        let kinds = [(&ML_DSA_44_SIGNING, &[0x0904][..]), (&ML_DSA_65_SIGNING, &[0x0905]), (&ML_DSA_87_SIGNING, &[0x0906])];
        if let Some(key) = kinds.iter().find_map(|(kind, schemes)| {
            PqdsaKeyPair::from_pkcs8(kind, der).ok().map(|key| Self { kind: Kind::MlDsa(key), schemes: (*schemes).into() })
        }) {
            return Some(key);
        }
        let key = rsa::KeyPair::from_pkcs8(der).or_else(|_| rsa::KeyPair::from_der(der)).ok()?;
        Some(Self { kind: Kind::Rsa(key), schemes: (&[0x0804, 0x0805, 0x0806]).into() })
    }

    fn scheme(&self, theirs: Numbers) -> Option<u16> {
        self.schemes.iter().copied().find(|scheme| theirs.contains(*scheme))
    }

    fn sign(&self, scheme: u16, text: &[u8]) -> Option<Vec<u8>> {
        let random = SystemRandom::new();
        match &self.kind {
            Kind::Ecdsa(key) => Some(key.sign(&random, text).ok()?.as_ref().to_vec()),
            Kind::Ed25519(key) => Some(key.sign(text).as_ref().to_vec()),
            Kind::MlDsa(key) => {
                let mut signature = vec![0; key.algorithm().signature_len()];
                key.sign(text, &mut signature).ok()?;
                Some(signature)
            }
            Kind::Rsa(key) => {
                let padding: &dyn signature::RsaEncoding = match scheme {
                    0x0804 => &RSA_PSS_SHA256,
                    0x0805 => &RSA_PSS_SHA384,
                    _ => &RSA_PSS_SHA512,
                };
                let mut signature = vec![0; key.public_modulus_len()];
                key.sign(padding, &random, text, &mut signature).ok()?;
                Some(signature)
            }
            Kind::Other(signer) => signer.sign(scheme, text),
        }
    }
}

/// Makes a text shorter with the method of this number: 1 zlib, 2 brotli, 3 zstd.
pub type Compressor<'a> = (u16, &'a dyn Fn(&[u8]) -> Option<Vec<u8>>);

/// What a site shows, with its messages made in advance: they are the same for every client.
#[derive(Debug)]
pub struct Identity {
    key: Key,
    plain: Vec<u8>,
    /// The shortest first.
    compressed: Vec<(u16, Vec<u8>)>,
}

impl Identity {
    /// The certificate of the site comes first in the chain, in DER. None when the chain is empty or too long for a message.
    pub fn new(chain: &[impl AsRef<[u8]>], key: Key, compressors: &[Compressor]) -> Option<Self> {
        let mut body = vec![0; 4];
        for one in chain.iter().map(AsRef::as_ref) {
            body.extend_from_slice(&size(one.len())?);
            body.extend_from_slice(one);
            body.extend_from_slice(&[0; 2]);
        }
        let all = size(body.len() - 4).filter(|_| !chain.is_empty())?;
        body[1..4].copy_from_slice(&all);
        let message = |kind, start: &[u8], body: &[u8]| {
            let size = size(start.len() + body.len())?;
            Some([&[kind], &size[..], start, body].concat())
        };
        let mut compressed = Vec::new();
        for (number, compress) in compressors {
            let Some(short) = compress(&body).filter(|short| short.len() + 8 < body.len()) else { continue };
            let (method, before, after) = (number.to_be_bytes(), size(body.len())?, size(short.len())?);
            compressed.push((*number, message(COMPRESSED, &[&method[..], &before, &after].concat(), &short)?));
        }
        compressed.sort_by_key(|(_, message)| message.len());
        Some(Self { key, plain: message(CERTIFICATE, &[], &body)?, compressed })
    }

    /// RSA and ML-DSA take many times as long as elliptic curves.
    pub fn is_slow(&self) -> bool {
        self.key.schemes.iter().any(|scheme| !matches!(scheme, 0x0403 | 0x0503 | 0x0807))
    }

    /// The signature scheme that both sides know.
    pub fn scheme(&self, theirs: Numbers) -> Option<u16> {
        self.key.scheme(theirs)
    }

    /// In the shortest form that the client can read.
    pub(crate) fn message(&self, methods: Numbers) -> &[u8] {
        self.compressed.iter().find(|(method, _)| methods.contains(*method)).map_or(&self.plain, |(_, message)| message)
    }

    /// The message with the signature, RFC 8446 section 4.4.3.
    pub(crate) fn verify(&self, scheme: u16, transcript: &[u8], out: &mut Vec<u8>) -> Option<()> {
        let signature = self.key.sign(scheme, &[&[b' '; 64], &b"TLS 1.3, server CertificateVerify\0"[..], transcript].concat())?;
        crate::hello::message(15, out, |out| {
            out.extend_from_slice(&scheme.to_be_bytes());
            crate::hello::list(out, |out| out.extend_from_slice(&signature));
        });
        Some(())
    }
}

/// A length in three bytes.
fn size(size: usize) -> Option<[u8; 3]> {
    let [0, a, b, c] = u32::try_from(size).ok()?.to_be_bytes() else { return None };
    Some([a, b, c])
}
