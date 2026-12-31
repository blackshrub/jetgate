//! Brotli (RFC 7932).
use crate::{Then, room};
use brotli::enc::{
    StandardAlloc,
    encode::{BrotliEncoderOperation, BrotliEncoderParameter, BrotliEncoderStateStruct},
};

pub struct Brotli {
    level: u8,
    state: BrotliEncoderStateStruct<StandardAlloc>,
}

/// How far back it looks: 256 KB, or as far as a shorter answer goes. More would take more memory for each visitor.
const WINDOW: u32 = 18;
/// For the last two levels it is 4 MB. They are for texts that are made smaller once and sent often.
const LARGEST_WINDOW: u32 = 22;
/// From level 5 to 8 the library has no search of its own for windows shorter than this. What it takes instead needs ten times as long.
const LEAST_WINDOW: u32 = 17;

/// Fills this much between two whole bytes with blocks that hold nothing of the text. Their heads take two bytes.
pub fn pad(room: &mut [u8]) {
    for block in room.chunks_mut(2 + 256) {
        // In front of the bytes that are skipped stands how many there are. The shortest block of this kind is a single byte without any.
        block.fill(6);
        if let Some(last) = block.len().checked_sub(3) {
            block[..2].copy_from_slice(&(0b01_0110 | (last as u16) << 6).to_le_bytes());
        }
    }
}

impl Brotli {
    pub fn new(level: u8) -> Self {
        // Level 9 saves one byte in three hundred more than 8, and needs up to six times as long.
        let level = if level == 9 { 8 } else { level.min(11) };
        Self { level, state: BrotliEncoderStateStruct::new(StandardAlloc::default()) }
    }

    pub fn begin(&mut self, length: Option<u64>) {
        self.state = BrotliEncoderStateStruct::new(StandardAlloc::default());
        let (least, most) = match self.level {
            ..=4 => (12, WINDOW),
            5..=9 => (LEAST_WINDOW, WINDOW),
            10.. => (12, LARGEST_WINDOW),
        };
        let window = length.map_or(WINDOW, |length| (length + 16).next_power_of_two().trailing_zeros().clamp(least, most));
        self.state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_QUALITY, u32::from(self.level));
        self.state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_LGWIN, window);
        if let Some(length) = length {
            self.state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_SIZE_HINT, length.min(1 << 30) as u32);
        }
    }

    /// Writes a block about this long that holds nothing of the text, also behind a head that does not fill its last byte.
    pub fn pad(&mut self, bytes: usize, out: &mut Vec<u8>) {
        // Its own head takes the rest.
        self.write(&vec![b'-'; bytes - 3], BrotliEncoderOperation::BROTLI_OPERATION_EMIT_METADATA, out);
    }

    pub fn add(&mut self, text: &[u8], then: Then, out: &mut Vec<u8>) {
        let operation = match then {
            Then::More => BrotliEncoderOperation::BROTLI_OPERATION_PROCESS,
            Then::Pause => BrotliEncoderOperation::BROTLI_OPERATION_FLUSH,
            Then::Nothing => BrotliEncoderOperation::BROTLI_OPERATION_FINISH,
        };
        self.write(text, operation, out);
    }

    fn write(&mut self, text: &[u8], operation: BrotliEncoderOperation, out: &mut Vec<u8>) {
        // Take complete blocks straight from the encoder. A piece may produce no bytes at all, or many pieces at once.
        // Flush and padding still write directly so each operation ends in the same call that drains it.
        use BrotliEncoderOperation::{BROTLI_OPERATION_FINISH, BROTLI_OPERATION_PROCESS};
        let take = matches!(operation, BROTLI_OPERATION_PROCESS | BROTLI_OPERATION_FINISH);
        let (mut left, mut read) = (text.len(), 0);
        loop {
            let start = out.len();
            let (mut free, mut written) = (if take { 0 } else { room(left) }, 0);
            out.resize(start + free, 0);
            let is_right = self.state.compress_stream(
                operation,
                &mut left,
                text,
                &mut read,
                &mut free,
                &mut out[start..],
                &mut written,
                &mut None,
                &mut |_, _, _, _| (),
            );
            out.truncate(start + written);
            if !is_right || left == 0 && !self.state.has_more_output() {
                return;
            }
            if take {
                let mut size = 0;
                let block = self.state.take_output(&mut size);
                out.extend_from_slice(&block[..size]);
                if self.state.is_finished() {
                    return;
                }
            }
        }
    }
}
