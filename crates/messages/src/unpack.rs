//! Keeps the beginning of a message, and unpacks a packed one (RFC 7692).

use crate::Wrong;
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::inflate_flags::{TINFL_FLAG_HAS_MORE_INPUT, TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF};
use miniz_oxide::inflate::core::{DecompressorOxide, TINFL_LZ_DICT_SIZE, decompress};

/// An idle connection keeps no more room than this for its next message.
const IDLE: usize = 16 * 1024;
/// A message may refer to so many bytes before it.
const WINDOW: usize = TINFL_LZ_DICT_SIZE;
/// The window with the room behind it, when it has grown to its full size.
const FULL: usize = WINDOW + 16 * 1024;
/// With less room than this the decoder is slow.
const ROOM: usize = 1024;

/// Every packed message ends with these bytes, and the sender leaves them out.
const TAIL: [u8; 4] = [0, 0, 0xff, 0xff];
/// An empty last block. It fits only where a block has ended, and there a message has to end.
const LAST: [u8; 5] = [1, 0, 0, 0xff, 0xff];

const BROKEN: Wrong = Wrong { code: 1007, reason: "compressed message is damaged" };
const TOO_LARGE: Wrong = Wrong { code: 1009, reason: "compressed message is too large" };

/// What is kept of a message.
pub struct Content {
    pub bytes: Vec<u8>,
    pub is_cut: bool,
    most: usize,
}

impl Content {
    pub fn new(most: usize) -> Self {
        Self { bytes: Vec::new(), is_cut: false, most }
    }

    /// Keeps what there is room for, and takes no more memory than `most`.
    pub fn keep(&mut self, piece: &[u8]) {
        let length = self.bytes.len();
        let some = piece.len().min(self.most - length);
        self.is_cut |= some < piece.len();
        if length + some > self.bytes.capacity() {
            let wanted = (2 * self.bytes.capacity()).max(length + some).min(self.most);
            self.bytes.reserve_exact(wanted - length);
        }
        self.bytes.extend_from_slice(&piece[..some]);
    }

    pub fn clear(&mut self) {
        self.is_cut = false;
        self.bytes.clear();
        self.bytes.shrink_to(IDLE);
    }
}

/// Unpacks the messages of one side.
pub struct Unpacker {
    inflater: DecompressorOxide,
    /// What has come out last stands before `at`, room for more behind it. It grows when it is needed.
    window: Vec<u8>,
    at: usize,
    /// How long the message is so far.
    packed: u64,
    unpacked: u64,
    /// The message has had a last block. Some libraries stop reading there and others go on, so that
    /// nothing may follow: the firewall would judge something else than the application gets.
    has_ended: bool,
    /// Not a single byte has come since that block.
    is_at_end: bool,
}

impl Unpacker {
    pub fn new() -> Box<Self> {
        Box::new(Self {
            inflater: DecompressorOxide::new(),
            window: Vec::new(),
            at: 0,
            packed: 0,
            unpacked: 0,
            has_ended: false,
            is_at_end: false,
        })
    }

    /// Unpacks the next bytes of a message.
    pub fn unpack(&mut self, packed: &[u8], content: &mut Content) -> Result<(), Wrong> {
        self.packed += packed.len() as u64;
        self.inflate(packed, content)
    }

    /// The message is complete. The window stays for the next one.
    pub fn finish(&mut self, content: &mut Content) -> Result<(), Wrong> {
        if !self.is_at_end {
            self.inflate(&TAIL, content)?;
            self.has_ended = true;
            self.inflate(&LAST, content)?;
        }
        if !self.is_at_end {
            return Err(BROKEN);
        }
        (self.packed, self.unpacked) = (0, 0);
        (self.has_ended, self.is_at_end) = (false, false);
        Ok(())
    }

    fn inflate(&mut self, mut packed: &[u8], content: &mut Content) -> Result<(), Wrong> {
        const FLAGS: u32 = TINFL_FLAG_HAS_MORE_INPUT | TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
        self.is_at_end = false;
        loop {
            self.make_room();
            let (status, read, written) = decompress(&mut self.inflater, packed, &mut self.window, self.at, FLAGS);
            packed = &packed[read..];
            content.keep(&self.window[self.at..][..written]);
            self.at += written;
            self.unpacked += written as u64;
            if self.unpacked > 1000 * self.packed + (1 << 20) {
                return Err(TOO_LARGE);
            }
            if written > 0 && self.has_ended {
                return Err(BROKEN);
            }
            match status {
                TINFLStatus::NeedsMoreInput => return Ok(()),
                TINFLStatus::HasMoreOutput => {}
                TINFLStatus::Done => {
                    self.inflater.init();
                    self.has_ended = true;
                    if packed.is_empty() {
                        self.is_at_end = true;
                        return Ok(());
                    }
                }
                _ => return Err(BROKEN),
            }
        }
    }

    fn make_room(&mut self) {
        if self.window.len() - self.at >= ROOM {
            return;
        }
        if self.window.len() < FULL {
            self.window.resize((4 * self.window.len()).clamp(4096, FULL), 0);
        } else {
            self.window.copy_within(self.at - WINDOW..self.at, 0);
            self.at = WINDOW;
        }
    }
}
