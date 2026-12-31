//! Our own signature under a file: one of Ed25519 and one of ML-DSA-87, and both have to be right. So the file is safe as long as one of the two
//! methods is, also when somebody has a quantum computer.
use aws_lc_rs::signature::{ED25519, ML_DSA_87, UnparsedPublicKey};

/// What a release of the engine consists of.
pub const FILES: [&str; 2] = ["engine.conf", "engine.model"];
/// Every server chooses one of so many groups by chance. The first one hears of a new version first.
pub const GROUPS: u8 = 10;
/// Bytes of a key and of a signature of Ed25519. Those of ML-DSA-87 come after them.
const KEY: usize = 32;
const SIGNATURE: usize = 64;

/// The public halves of both keys, one after the other.
pub struct Keys(Vec<u8>);

impl Keys {
    /// Ours. The program `release` in the examples makes such a file.
    pub fn of_the_project() -> Self {
        Self(include_bytes!("own.pub").to_vec())
    }

    pub fn new(both: Vec<u8>) -> Self {
        Self(both)
    }

    /// Whether both keys have signed this file.
    pub fn check(&self, file: &[u8], signatures: &[u8]) -> Result<(), String> {
        let is_right = || {
            let (first, second) = (self.0.split_at_checked(KEY)?, signatures.split_at_checked(SIGNATURE)?);
            UnparsedPublicKey::new(&ED25519, first.0).verify(file, second.0).ok()?;
            UnparsedPublicKey::new(&ML_DSA_87, first.1).verify(file, second.1).ok()
        };
        is_right().ok_or_else(|| "The signature is not from the project, or the file was changed after it was signed.".to_owned())
    }
}
