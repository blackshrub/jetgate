//! What many answers of a site have in common, compressed once and for all.
//!
//! It consists of pieces, each of them in ready bits. All answers of a site use the same codes, so these bits fit into any of them. What
//! a piece says again is mostly in another piece, and how far back that is changes from answer to answer. Only that is worked out anew.
use crate::deflate::Codes;

/// Stands for no piece.
pub const NONE: u16 = u16::MAX;
/// The shortest piece, and the longest. What a long one repeats is mostly in itself, and then nothing has to be worked out anew.
pub const LEAST: usize = 8;
pub const MOST: usize = 8192;
/// Pieces of this length are found by so many bytes, shorter ones by `LEAST`.
pub const KEY: usize = 16;
/// Of pieces that begin alike, so many are looked at.
pub const ALIKE: usize = 8;

/// With this mark in the code of a letter a piece may begin with it,
pub const MAY_BEGIN: u32 = 128;
/// and with this one a word may begin behind it.
pub const IS_BLANK: u32 = 64;
/// How long a code is.
pub const LENGTH: u32 = 63;

/// Up to 56 bits that are always the same, and perhaps the distance to a text in another piece.
#[derive(Clone, Copy)]
pub struct Word {
    /// From bit 8 on. Below them is how many they are.
    pub bits: u64,
    /// What to say instead if the other piece is not there, or too far away.
    pub other: u32,
    pub from: u16,
    /// How far back the text would be if both pieces began at the same place.
    pub delta: i16,
}

#[derive(Clone, Copy)]
pub struct Piece {
    pub start: u32,
    pub length: u32,
    pub words: (u32, u32),
    /// The two that mostly come next.
    pub next: [u16; 2],
    /// Another one that begins alike.
    pub more: u16,
    /// Mostly more than some words come between this one and the next.
    pub is_long: bool,
    pub begins: u64,
}

/// What many answers have in common.
pub struct Common {
    pub(crate) text: Vec<u8>,
    pub(crate) pieces: Vec<Piece>,
    pub(crate) words: Vec<Word>,
    pub(crate) others: Vec<(u32, u32)>,
    pub(crate) other_words: Vec<Word>,
    pub(crate) long: Vec<u16>,
    pub(crate) short: Vec<u16>,
    pub(crate) shift: u32,
    pub(crate) first: [u16; 2],
    pub(crate) codes: Codes,
    /// Begins a block that uses these codes.
    pub(crate) head: Vec<Word>,
}

pub fn eight(text: &[u8]) -> u64 {
    u64::from_le_bytes(text[..8].try_into().expect("eight bytes"))
}

#[inline(always)]
pub fn mix(one: u64, two: u64) -> u64 {
    (one ^ two.wrapping_mul(0x9e37_79b1_85eb_ca87).rotate_left(23)).wrapping_mul(0xc2b2_ae3d_27d4_eb4f)
}

impl Common {
    #[inline(always)]
    pub(crate) fn text(&self, piece: &Piece) -> &[u8] {
        &self.text[piece.start as usize..][..piece.length as usize]
    }

    #[inline(always)]
    pub(crate) fn may_begin(&self, letter: u8) -> bool {
        self.codes.letters[usize::from(letter)] & MAY_BEGIN != 0
    }

    /// The longest piece with which a text goes on. Its first sixteen bytes come first.
    #[inline(never)]
    pub(crate) fn find(&self, one: u64, two: u64, rest: &[u8]) -> u16 {
        for first in [self.long[(mix(one, two) >> self.shift) as usize], self.short[(mix(one, 0) >> self.shift) as usize]] {
            let mut piece = first;
            while let Some(known) = self.pieces.get(usize::from(piece)) {
                if known.begins == one && rest.starts_with(self.text(known)) {
                    return piece;
                }
                piece = known.more;
            }
        }
        NONE
    }

    /// How much memory it takes.
    pub fn size(&self) -> usize {
        let words = self.words.len() + self.other_words.len() + self.head.len();
        size_of::<Self>()
            + self.text.len()
            + size_of_val(&self.pieces[..])
            + words * size_of::<Word>()
            + size_of_val(&self.others[..])
            + size_of_val(&self.long[..])
            + size_of_val(&self.short[..])
    }

    /// How many bytes the pieces have.
    pub fn length(&self) -> usize {
        self.text.len()
    }
}
