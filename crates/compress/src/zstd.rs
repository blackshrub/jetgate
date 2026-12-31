//! Zstandard (RFC 8878), as RFC 9659 limits it for the web.
use crate::{Then, room};
use zstd_safe::{CCtx, CParameter, InBuffer, OutBuffer, ResetDirective, zstd_sys::ZSTD_EndDirective};

pub struct Zstd(CCtx<'static>);

/// How far back it looks: 256 KB, or as far as a shorter answer goes. More would take more memory for each visitor.
const WINDOW: u32 = 18;
/// From level 16 on it is 4 MB. They are for texts that are made smaller once and sent often.
const LARGEST_WINDOW: u32 = 22;

/// The length of the head of a frame, by the flags behind its first four bytes.
pub fn head(frame: &[u8]) -> usize {
    let (flags, is_single) = (frame[4], frame[4] >> 5 & 1 == 1);
    let dictionary = [0, 1, 2, 4][usize::from(flags & 3)];
    let length = [usize::from(is_single), 2, 4, 8][usize::from(flags >> 6)];
    5 + usize::from(!is_single) + dictionary + length
}

/// Fills this much in front of a block with others that hold nothing: three bytes for one that is not compressed, four for one that repeats
/// a byte not once.
pub fn pad(room: &mut [u8]) {
    let longer = room.len() % 3 * 4;
    room.fill(0);
    room[..longer].iter_mut().step_by(4).for_each(|head| *head = 2);
}

impl Zstd {
    pub fn new(level: u8) -> Self {
        let mut context = CCtx::create();
        let window = if level < 16 { WINDOW } else { LARGEST_WINDOW };
        for parameter in [CParameter::CompressionLevel(i32::from(level.clamp(1, 19))), CParameter::WindowLog(window)] {
            context.set_parameter(parameter).expect("zstd knows its own parameters");
        }
        Self(context)
    }

    pub fn begin(&mut self, length: Option<u64>) {
        self.0.reset(ResetDirective::SessionOnly).expect("a session can always be given up");
        self.0.set_pledged_src_size(length).expect("nothing has been written yet");
    }

    pub fn add(&mut self, text: &[u8], then: Then, out: &mut Vec<u8>) {
        let directive = match then {
            Then::More => ZSTD_EndDirective::ZSTD_e_continue,
            Then::Pause => ZSTD_EndDirective::ZSTD_e_flush,
            Then::Nothing => ZSTD_EndDirective::ZSTD_e_end,
        };
        let mut from = InBuffer::around(text);
        loop {
            let start = out.len();
            out.reserve(room(text.len() - from.pos()));
            let left = self.0.compress_stream2(&mut OutBuffer::around_pos(out, start), &mut from, directive);
            // While more follows, the number only says how much it would like to have next.
            let is_over = from.pos() == text.len() && (then == Then::More || left == Ok(0));
            if is_over || left.is_err() {
                return;
            }
        }
    }
}
