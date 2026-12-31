//! The key exchange, RFC 8446 section 4.2.8. A group with ML-KEM is two exchanges in one, and whoever wants to read along has to
//! break both: draft-ietf-tls-ecdhe-mlkem.
use crate::Alert;
use aws_lc_rs::{
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral},
    kem::{self, EncapsulationKey},
    rand::SystemRandom,
};
use zeroize::Zeroizing;

/// By their numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Group {
    P256 = 0x0017,
    P384 = 0x0018,
    X25519 = 0x001d,
    P256MlKem768 = 0x11eb,
    X25519MlKem768 = 0x11ec,
    P384MlKem1024 = 0x11ed,
}

/// What a group is made of. With ML-KEM, the curve comes first or last, in the keys as in the secret.
struct Parts {
    curve: &'static agreement::Algorithm,
    point: usize,
    kem: Option<&'static kem::Algorithm>,
    is_curve_first: bool,
}

impl Group {
    /// The first three hold against a quantum computer too. P-384 alone is the slowest, and only for clients that have nothing else.
    pub const ALL: [Self; 6] = [Self::X25519MlKem768, Self::P384MlKem1024, Self::P256MlKem768, Self::X25519, Self::P256, Self::P384];

    pub fn from_number(number: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|group| *group as u16 == number)
    }

    /// Whether what is recorded today stays closed when there is a quantum computer.
    pub fn is_quantum_safe(self) -> bool {
        self.parts().kem.is_some()
    }

    fn parts(self) -> Parts {
        let parts = |curve, point, kem, is_curve_first| Parts { curve, point, kem, is_curve_first };
        match self {
            Self::P256 => parts(&agreement::ECDH_P256, 65, None, true),
            Self::P384 => parts(&agreement::ECDH_P384, 97, None, true),
            Self::X25519 => parts(&agreement::X25519, 32, None, true),
            Self::P256MlKem768 => parts(&agreement::ECDH_P256, 65, Some(&kem::ML_KEM_768), true),
            Self::X25519MlKem768 => parts(&agreement::X25519, 32, Some(&kem::ML_KEM_768), false),
            Self::P384MlKem1024 => parts(&agreement::ECDH_P384, 97, Some(&kem::ML_KEM_1024), true),
        }
    }

    /// Our key for the client, and the secret that both have then.
    pub(crate) fn answer(self, theirs: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Alert> {
        let Parts { curve, point, kem, is_curve_first } = self.parts();
        let Some(kem) = kem else { return agree(curve, theirs) };
        let at = if is_curve_first { Some(point) } else { theirs.len().checked_sub(point) };
        let (first, last) = at.and_then(|at| theirs.split_at_checked(at)).ok_or(Alert::IllegalParameter)?;
        let (their_point, their_key) = if is_curve_first { (first, last) } else { (last, first) };
        // It has a length of its own, and numbers that are too large are refused.
        let their_key = EncapsulationKey::new(kem, their_key).map_err(|_| Alert::IllegalParameter)?;
        let (our_point, from_curve) = agree(curve, their_point)?;
        let (sealed, from_kem) = their_key.encapsulate().map_err(|_| Alert::IllegalParameter)?;
        let join = |curve: &[u8], kem: &[u8]| if is_curve_first { [curve, kem].concat() } else { [kem, curve].concat() };
        Ok((join(&our_point, sealed.as_ref()), Zeroizing::new(join(&from_curve, from_kem.as_ref()))))
    }
}

fn agree(curve: &'static agreement::Algorithm, theirs: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Alert> {
    let ours = EphemeralPrivateKey::generate(curve, &SystemRandom::new()).map_err(|_| Alert::InternalError)?;
    let point = ours.compute_public_key().map_err(|_| Alert::InternalError)?.as_ref().to_vec();
    // It refuses points that are not on the curve, and for X25519 those that make the secret known to everybody.
    let theirs = UnparsedPublicKey::new(curve, theirs);
    let secret = agree_ephemeral(ours, theirs, Alert::IllegalParameter, |secret| Ok(Zeroizing::new(secret.to_vec())))?;
    Ok((point, secret))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::kem::DecapsulationKey;

    #[test]
    fn both_sides_have_the_same_secret() {
        for group in Group::ALL {
            let Parts { curve, point, kem, is_curve_first } = group.parts();
            let key = EphemeralPrivateKey::generate(curve, &SystemRandom::new()).unwrap();
            let their_point = key.compute_public_key().unwrap().as_ref().to_vec();
            let split = |all: &[u8]| match (kem, is_curve_first) {
                (None, _) => (all.to_vec(), Vec::new()),
                (_, true) => (all[..point].to_vec(), all[point..].to_vec()),
                _ => (all[all.len() - point..].to_vec(), all[..all.len() - point].to_vec()),
            };
            let opener = kem.map(|kem| DecapsulationKey::generate(kem).unwrap());
            let their_key = opener.as_ref().map(|opener| opener.encapsulation_key().unwrap().key_bytes().unwrap().as_ref().to_vec());
            let their_key = their_key.unwrap_or_default();
            let share = if is_curve_first { [their_point, their_key].concat() } else { [their_key, their_point].concat() };
            let (answer, secret) = group.answer(&share).unwrap();
            let (our_point, sealed) = split(&answer);
            let from_curve = agree_ephemeral(key, UnparsedPublicKey::new(curve, our_point), (), |secret| Ok(secret.to_vec())).unwrap();
            let from_kem = opener.map(|opener| opener.decapsulate(sealed[..].into()).unwrap().as_ref().to_vec()).unwrap_or_default();
            let expected = if is_curve_first { [from_curve, from_kem].concat() } else { [from_kem, from_curve].concat() };
            assert_eq!(*secret, expected, "{group:?}");
            for wrong in
                [&share[..share.len() - 1], &share[1..], &[&share[..], &[4]].concat(), &vec![0; share.len()], &vec![255; share.len()], b""]
            {
                let is_all_ones_on_the_curve = group == Group::X25519 && wrong.len() == 32 && wrong[0] == 255;
                assert!(is_all_ones_on_the_curve || group.answer(wrong) == Err(Alert::IllegalParameter), "{group:?}");
            }
        }
    }
}
