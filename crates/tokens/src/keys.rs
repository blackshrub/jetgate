//! The keys of a key set, and which algorithms each of them may be used with.

use crate::{Wrong, base64url, json::Value};
use aws_lc_rs::{
    hmac,
    signature::{self, ParsedPublicKey, RsaParameters, RsaPublicKeyComponents, VerificationAlgorithm},
};

/// A token that does not name its key is tried with this many, so that nobody can keep the server busy with a single token.
const TRIES: usize = 8;

const LOOKS: &str = r#"a key set looks like {"keys": [{"kty": "EC", "crv": "P-256", "x": "...", "y": "..."}]}"#;
const NONE: &str = r#"no key in it can check a signature: one is needed with "kty" RSA, EC (P-256, P-384, P-521), OKP (Ed25519) or oct. If it has "use", that has to be sig, and "alg" has to be an algorithm for signatures, like RS256 or ES256"#;

static RSA: [(&str, &RsaParameters); 6] = [
    ("RS256", &signature::RSA_PKCS1_2048_8192_SHA256),
    ("RS384", &signature::RSA_PKCS1_2048_8192_SHA384),
    ("RS512", &signature::RSA_PKCS1_2048_8192_SHA512),
    ("PS256", &signature::RSA_PSS_2048_8192_SHA256),
    ("PS384", &signature::RSA_PSS_2048_8192_SHA384),
    ("PS512", &signature::RSA_PSS_2048_8192_SHA512),
];

/// Kind, curve, algorithm, and how many bytes `x` and `y` have.
static CURVES: [(&str, &str, &str, usize, &dyn VerificationAlgorithm); 4] = [
    ("EC", "P-256", "ES256", 32, &signature::ECDSA_P256_SHA256_FIXED),
    ("EC", "P-384", "ES384", 48, &signature::ECDSA_P384_SHA384_FIXED),
    ("EC", "P-521", "ES512", 66, &signature::ECDSA_P521_SHA512_FIXED),
    ("OKP", "Ed25519", "EdDSA", 32, &signature::ED25519),
];

/// The secret has at least as many bytes as the hash (RFC 7518, 3.2).
static SHARED: [(&str, usize, hmac::Algorithm); 3] =
    [("HS256", 32, hmac::HMAC_SHA256), ("HS384", 48, hmac::HMAC_SHA384), ("HS512", 64, hmac::HMAC_SHA512)];

/// The public keys and shared secrets that tokens are checked with.
pub struct Keys(Vec<Key>);

/// Secrets do not belong into a log.
impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{} keys", self.0.len())
    }
}

struct Key {
    name: Option<String>,
    ways: Ways,
}

/// The algorithms a key may be used with. Its kind and its `alg` settle them, before there is any token.
type Ways = Vec<(&'static str, Way)>;

enum Way {
    Public(ParsedPublicKey),
    Shared(Box<hmac::Key>),
}

impl Way {
    fn made(&self, signed: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Public(key) => key.verify_sig(signed, signature).is_ok(),
            Self::Shared(key) => hmac::verify(key, signed, signature).is_ok(),
        }
    }
}

impl Keys {
    /// Reads a key set. Keys that are not for signatures or of an unknown kind are left out.
    /// The message says which key is wrong and why, and holds nothing of a secret.
    pub fn read(text: &[u8]) -> Result<Self, String> {
        Self::all(text, false)
    }

    /// Reads the key set that an issuer publishes. Nobody here can correct a wrong key in it, so it is left out, and the others are good
    /// without it (RFC 7517, 5). A shared secret is one of the wrong ones.
    pub fn published(text: &[u8]) -> Result<Self, String> {
        Self::all(text, true)
    }

    fn all(text: &[u8], is_published: bool) -> Result<Self, String> {
        let text = Value::read(text).ok_or_else(|| format!("it is not JSON, or a name stands twice in one place: {LOOKS}"))?;
        let Value::List(list) = text.get("keys") else {
            return Err(format!("the list \"keys\" is missing: {LOOKS}"));
        };
        let (mut keys, mut first) = (Vec::new(), None);
        for (at, key) in list.iter().enumerate() {
            let name = key.get("kid").text();
            let ways = match key.get("kty").text() {
                Some("oct") if is_published => Err("it is a shared secret, and everybody can read what an issuer publishes".into()),
                _ => ways(key),
            };
            let wrong = match ways {
                Ok(ways) if ways.is_empty() => continue,
                Ok(ways) => {
                    keys.push(Key { name: name.map(str::to_owned), ways });
                    continue;
                }
                Err(wrong) => match name {
                    Some(name) => format!("the key {name:?}: {wrong}"),
                    None => format!("key number {}, which has no name in \"kid\": {wrong}", at + 1),
                },
            };
            if !is_published {
                return Err(wrong);
            }
            first.get_or_insert(wrong);
        }
        if keys.is_empty() { Err(first.unwrap_or_else(|| NONE.into())) } else { Ok(Self(keys)) }
    }

    /// Whether one of the keys made this signature. The token only chooses among what a key may be used with:
    /// if its word were enough, `none` would do, or a public key as the secret of HS256.
    pub(crate) fn verify(&self, name: Option<&str>, algorithm: &str, signed: &[u8], signature: &[u8]) -> Result<(), Wrong> {
        let mut named = self.0.iter().filter(|key| name.is_none() || key.name.as_deref() == name).peekable();
        if named.peek().is_none() {
            return Err(Wrong::Key);
        }
        let mut fitting = named.flat_map(|key| &key.ways).filter(|(known, _)| *known == algorithm).peekable();
        if fitting.peek().is_none() {
            return Err(Wrong::Algorithm);
        }
        if fitting.take(TRIES).any(|(_, way)| way.made(signed, signature)) { Ok(()) } else { Err(Wrong::Signature) }
    }
}

/// Empty for a key that is left out.
fn ways(key: &Value) -> Result<Ways, String> {
    let named = |name| match key.get(name) {
        Value::Null => None,
        value => Some(value.text().unwrap_or_default()),
    };
    let algorithm = named("alg");
    let known = |name: &str| {
        RSA.iter().any(|way| way.0 == name) || CURVES.iter().any(|way| way.2 == name) || SHARED.iter().any(|way| way.0 == name)
    };
    let operations = key.get("key_ops").list();
    if named("use").is_some_and(|purpose| purpose != "sig")
        || !operations.is_empty() && operations.iter().all(|operation| operation.text() != Some("verify"))
        || algorithm.is_some_and(|name| !known(name))
    {
        return Ok(Vec::new());
    }
    if !matches!(key.get("kid"), Value::Null | Value::Text(_)) {
        return Err("\"kid\" is not a text: put it in quotes".into());
    }
    let mut ways = match text(key, "kty")? {
        "RSA" => rsa(key)?,
        kind @ ("EC" | "OKP") => curve(key, kind)?,
        "oct" => shared(key, algorithm)?,
        _ => Vec::new(),
    };
    let Some(algorithm) = algorithm.filter(|_| !ways.is_empty()) else { return Ok(ways) };
    let Some(at) = ways.iter().position(|(name, _)| *name == algorithm) else {
        let names: Vec<_> = ways.iter().map(|(name, _)| *name).collect();
        return Err(format!("\"alg\" is {algorithm}, and a key like this is for {}", names.join(", ")));
    };
    Ok(vec![ways.swap_remove(at)])
}

fn rsa(key: &Value) -> Result<Ways, String> {
    // Some libraries put a zero in front (RFC 7518, 6.3.1.1).
    let number = |name| field(key, name).map(|bytes| bytes.into_iter().skip_while(|byte| *byte == 0).collect::<Vec<_>>());
    let (n, e) = (number("n")?, number("e")?);
    let bits = n.len() * 8 - n.first().map_or(0, |first| first.leading_zeros() as usize);
    if !(2048..=8192).contains(&bits) {
        return Err(format!("it has {bits} bits, and an RSA key needs 2048 to 8192"));
    }
    let key = RsaPublicKeyComponents { n: n.as_slice(), e: e.as_slice() };
    let way = |(name, how): &(&'static str, &'static RsaParameters)| match key.to_parsed_public_key(how) {
        Ok(key) => Ok((*name, Way::Public(key))),
        Err(_) => Err("\"n\" and \"e\" do not make an RSA key".to_owned()),
    };
    RSA.iter().map(way).collect()
}

fn curve(key: &Value, kind: &str) -> Result<Ways, String> {
    let name = text(key, "crv")?;
    let Some((_, _, algorithm, size, how)) = CURVES.iter().find(|curve| (curve.0, curve.1) == (kind, name)) else {
        return Ok(Vec::new());
    };
    // Four stands for a point with both coordinates.
    let (mut point, parts) = if kind == "EC" { (vec![4], &["x", "y"][..]) } else { (Vec::new(), &["x"][..]) };
    for part in parts {
        let bytes = field(key, part)?;
        if bytes.len() != *size {
            return Err(format!("\"{part}\" has {} bytes, and {name} needs {size}", bytes.len()));
        }
        point.extend(bytes);
    }
    let key = ParsedPublicKey::new(*how, point).map_err(|_| format!("\"x\" and \"y\" are not a point of {name}"))?;
    Ok(vec![(*algorithm, Way::Public(key))])
}

fn shared(key: &Value, algorithm: Option<&str>) -> Result<Ways, String> {
    let secret = field(key, "k")?;
    let (name, least, _) = SHARED.iter().find(|way| Some(way.0) == algorithm).unwrap_or(&SHARED[0]);
    if secret.len() < *least {
        return Err(format!("the secret in \"k\" has {} bytes, and {name} needs {least} or more", secret.len()));
    }
    let long_enough = SHARED.iter().filter(|way| way.1 <= secret.len());
    Ok(long_enough.map(|(name, _, how)| (*name, Way::Shared(Box::new(hmac::Key::new(*how, &secret))))).collect())
}

fn text<'a>(key: &'a Value, name: &str) -> Result<&'a str, String> {
    key.get(name).text().ok_or_else(|| format!("\"{name}\" is missing"))
}

fn field(key: &Value, name: &str) -> Result<Vec<u8>, String> {
    base64url::read(text(key, name)?.as_bytes())
        .ok_or_else(|| format!("\"{name}\" is not base64url: it takes letters, digits, - and _, and no = at the end"))
}
