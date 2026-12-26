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

impl Brotli {
    pub fn new(level: u8) -> Self {
        Self { level: level.min(11), state: BrotliEncoderStateStruct::new(StandardAlloc::default()) }
    }

    pub fn begin(&mut self, length: Option<u64>) {
        self.state = BrotliEncoderStateStruct::new(StandardAlloc::default());
        let window = length.map_or(WINDOW, |length| (length + 16).next_power_of_two().trailing_zeros().clamp(12, WINDOW));
        self.state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_QUALITY, u32::from(self.level));
        self.state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_LGWIN, window);
        if let Some(length) = length {
            self.state.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_SIZE_HINT, length.min(1 << 30) as u32);
        }
    }

    /// Writes a block about this long that holds nothing of the text.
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
        let (mut left, mut read) = (text.len(), 0);
        loop {
            let start = out.len();
            out.resize(start + room(left), 0);
            let (mut free, mut written) = (out.len() - start, 0);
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
        }
    }
}
