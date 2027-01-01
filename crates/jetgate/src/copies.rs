//! Copies, fills and compares memory in the program that brings its own C library.
//!
//! That library, musl, compares byte by byte, copies eight bytes at a time and moves memory backwards one byte at a time. Every
//! request needs hundreds of these calls, and most of them for a few bytes. The compiler finds these by their names, for C as well.
#[cfg(target_arch = "x86_64")]
use std::{
    arch::naked_asm,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

/// From this length on the processor copies and fills by itself. It needs about 35 cycles to begin, and then is faster than a loop with
/// 16 bytes at a time, and later also than one with 32.
#[cfg(target_arch = "x86_64")]
const LONG: usize = 768;
#[cfg(target_arch = "x86_64")]
const LONGER: usize = 2048;

/// Whether the processor, and the system, know registers of 32 bytes.
#[cfg(target_arch = "x86_64")]
static IS_WIDE: AtomicBool = AtomicBool::new(false);

/// Looks at the processor. Before that everything works too, only slower.
pub fn begin() {
    #[cfg(target_arch = "x86_64")]
    IS_WIDE.store(is_x86_feature_detected!("avx"), Relaxed);
}

/// Copies `count` bytes. The two places may lie over each other: up to 128 bytes are all read before the first one is written.
/// Longer pieces go from the beginning to the end or the other way round, and the ends are read first.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(target_env = "musl", unsafe(no_mangle))]
#[unsafe(naked)]
unsafe extern "C" fn memcpy(to: *mut u8, from: *const u8, count: usize) -> *mut u8 {
    naked_asm!(
        "mov rax, rdi",
        "cmp rdx, 16",
        "jb 20f",
        "cmp rdx, 32",
        "ja 30f",
        // 16 to 32: the first and the last 16, which may be partly the same.
        "movups xmm0, [rsi]",
        "movups xmm1, [rsi + rdx - 16]",
        "movups [rdi], xmm0",
        "movups [rdi + rdx - 16], xmm1",
        "ret",
        // Fewer than 16.
        "20: cmp edx, 8",
        "jb 21f",
        "mov rcx, [rsi]",
        "mov r8, [rsi + rdx - 8]",
        "mov [rdi], rcx",
        "mov [rdi + rdx - 8], r8",
        "ret",
        "21: cmp edx, 4",
        "jb 22f",
        "mov ecx, [rsi]",
        "mov r8d, [rsi + rdx - 4]",
        "mov [rdi], ecx",
        "mov [rdi + rdx - 4], r8d",
        "ret",
        "22: test edx, edx",
        "je 23f",
        // One to three: the first, the one in the middle, the last.
        "movzx ecx, byte ptr [rsi]",
        "movzx r8d, byte ptr [rsi + rdx - 1]",
        "mov r9, rdx",
        "shr r9",
        "movzx r10d, byte ptr [rsi + r9]",
        "mov [rdi + r9], r10b",
        "mov [rdi], cl",
        "mov [rdi + rdx - 1], r8b",
        "23: ret",
        "30: cmp rdx, 64",
        "ja 40f",
        "movups xmm0, [rsi]",
        "movups xmm1, [rsi + 16]",
        "movups xmm2, [rsi + rdx - 32]",
        "movups xmm3, [rsi + rdx - 16]",
        "movups [rdi], xmm0",
        "movups [rdi + 16], xmm1",
        "movups [rdi + rdx - 32], xmm2",
        "movups [rdi + rdx - 16], xmm3",
        "ret",
        // More than 64: eight times 16, half of them counted from the end.
        "40: cmp rdx, 128",
        "ja 50f",
        "movups xmm0, [rsi]",
        "movups xmm1, [rsi + 16]",
        "movups xmm2, [rsi + 32]",
        "movups xmm3, [rsi + 48]",
        "movups xmm4, [rsi + rdx - 64]",
        "movups xmm5, [rsi + rdx - 48]",
        "movups xmm6, [rsi + rdx - 32]",
        "movups xmm7, [rsi + rdx - 16]",
        "41: movups [rdi], xmm0",
        "movups [rdi + 16], xmm1",
        "movups [rdi + 32], xmm2",
        "movups [rdi + 48], xmm3",
        "42: movups [rax + rdx - 64], xmm4",
        "movups [rax + rdx - 48], xmm5",
        "movups [rax + rdx - 32], xmm6",
        "movups [rax + rdx - 16], xmm7",
        "ret",
        // More than 128. If the new place begins inside the old one, it goes from the end to the beginning.
        "50: mov rcx, rdi",
        "sub rcx, rsi",
        "cmp rcx, rdx",
        "jb 60f",
        "cmp byte ptr [rip + {is_wide}], 0",
        "je 54f",
        "cmp rdx, {longer}",
        "jae 70f",
        // 32 bytes at a time. Both ends are read first and written last, because the places may lie over each other. In between `rdi`
        // lies on a boundary, so that no write touches two lines of the cache.
        "51: vmovups ymm8, [rsi]",
        "vmovups ymm4, [rsi + rdx - 128]",
        "vmovups ymm5, [rsi + rdx - 96]",
        "vmovups ymm6, [rsi + rdx - 64]",
        "vmovups ymm7, [rsi + rdx - 32]",
        "lea r8, [rdi + rdx - 128]",
        "sub rsi, rdi",
        "and rdi, -32",
        "add rdi, 32",
        // Up to 160 the two ends are everything.
        "cmp rdi, r8",
        "jae 53f",
        "52: vmovups ymm0, [rsi + rdi]",
        "vmovups ymm1, [rsi + rdi + 32]",
        "vmovups ymm2, [rsi + rdi + 64]",
        "vmovups ymm3, [rsi + rdi + 96]",
        "vmovaps [rdi], ymm0",
        "vmovaps [rdi + 32], ymm1",
        "vmovaps [rdi + 64], ymm2",
        "vmovaps [rdi + 96], ymm3",
        "add rdi, 128",
        "cmp rdi, r8",
        "jb 52b",
        "53: vmovups [r8], ymm4",
        "vmovups [r8 + 32], ymm5",
        "vmovups [r8 + 64], ymm6",
        "vmovups [r8 + 96], ymm7",
        "vmovups [rax], ymm8",
        "vzeroupper",
        "ret",
        // The same with 16 bytes at a time.
        "54: cmp rdx, {long}",
        "jae 70f",
        "55: movups xmm8, [rsi]",
        "movups xmm4, [rsi + rdx - 64]",
        "movups xmm5, [rsi + rdx - 48]",
        "movups xmm6, [rsi + rdx - 32]",
        "movups xmm7, [rsi + rdx - 16]",
        "lea r8, [rdi + rdx - 64]",
        "sub rsi, rdi",
        "and rdi, -16",
        "add rdi, 16",
        "56: movups xmm0, [rsi + rdi]",
        "movups xmm1, [rsi + rdi + 16]",
        "movups xmm2, [rsi + rdi + 32]",
        "movups xmm3, [rsi + rdi + 48]",
        "movaps [rdi], xmm0",
        "movaps [rdi + 16], xmm1",
        "movaps [rdi + 32], xmm2",
        "movaps [rdi + 48], xmm3",
        "add rdi, 64",
        "cmp rdi, r8",
        "jb 56b",
        "movups [rax], xmm8",
        "jmp 42b",
        // Backwards.
        "60: movups xmm0, [rsi]",
        "movups xmm1, [rsi + 16]",
        "movups xmm2, [rsi + 32]",
        "movups xmm3, [rsi + 48]",
        "movups xmm4, [rsi + rdx - 64]",
        "movups xmm5, [rsi + rdx - 48]",
        "movups xmm6, [rsi + rdx - 32]",
        "movups xmm7, [rsi + rdx - 16]",
        "lea r8, [rdi + 64]",
        "sub rsi, rdi",
        "lea r9, [rdi + rdx]",
        "and r9, -16",
        "61: movups xmm8, [rsi + r9 - 16]",
        "movups xmm9, [rsi + r9 - 32]",
        "movups xmm10, [rsi + r9 - 48]",
        "movups xmm11, [rsi + r9 - 64]",
        "movaps [r9 - 16], xmm8",
        "movaps [r9 - 32], xmm9",
        "movaps [r9 - 48], xmm10",
        "movaps [r9 - 64], xmm11",
        "sub r9, 64",
        "cmp r9, r8",
        "ja 61b",
        "jmp 41b",
        // Long. One over the other it goes on in a loop, otherwise the processor copies from the next boundary of 64 on.
        "70: neg rcx",
        "cmp rcx, rdx",
        "jae 71f",
        "cmp byte ptr [rip + {is_wide}], 0",
        "jne 51b",
        "jmp 55b",
        "71: movups xmm0, [rsi]",
        "movups xmm1, [rsi + 16]",
        "movups xmm2, [rsi + 32]",
        "movups xmm3, [rsi + 48]",
        "movups [rdi], xmm0",
        "movups [rdi + 16], xmm1",
        "movups [rdi + 32], xmm2",
        "movups [rdi + 48], xmm3",
        "sub rsi, rdi",
        "lea rcx, [rdi + rdx]",
        "and rdi, -64",
        "add rdi, 64",
        "add rsi, rdi",
        "sub rcx, rdi",
        "rep movsb",
        "ret",
        is_wide = sym IS_WIDE,
        longer = const LONGER,
        long = const LONG,
    )
}

/// Copies `count` bytes, also to a place that lies partly over the old one.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(target_env = "musl", unsafe(no_mangle))]
#[unsafe(naked)]
unsafe extern "C" fn memmove(to: *mut u8, from: *const u8, count: usize) -> *mut u8 {
    naked_asm!("jmp {}", sym memcpy)
}

/// Fills `count` bytes with the lowest byte of `with`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(target_env = "musl", unsafe(no_mangle))]
#[unsafe(naked)]
unsafe extern "C" fn memset(to: *mut u8, with: i32, count: usize) -> *mut u8 {
    naked_asm!(
        "mov rax, rdi",
        "movzx esi, sil",
        "mov rcx, 0x0101010101010101",
        "imul rsi, rcx",
        "cmp rdx, 16",
        "jb 20f",
        "movq xmm0, rsi",
        "punpcklqdq xmm0, xmm0",
        "movups [rdi], xmm0",
        "movups [rdi + rdx - 16], xmm0",
        "cmp rdx, 32",
        "jbe 23f",
        "movups [rdi + 16], xmm0",
        "movups [rdi + rdx - 32], xmm0",
        "cmp rdx, 64",
        "jbe 23f",
        "cmp rdx, {long}",
        "jae 40f",
        "lea r8, [rdi + rdx - 48]",
        "and rdi, -16",
        "30: movaps [rdi + 16], xmm0",
        "movaps [rdi + 32], xmm0",
        "add rdi, 32",
        "cmp rdi, r8",
        "jb 30b",
        "ret",
        "20: cmp edx, 8",
        "jb 21f",
        "mov [rdi], rsi",
        "mov [rdi + rdx - 8], rsi",
        "ret",
        "21: cmp edx, 4",
        "jb 22f",
        "mov [rdi], esi",
        "mov [rdi + rdx - 4], esi",
        "ret",
        "22: test edx, edx",
        "je 23f",
        "mov [rdi], sil",
        "mov [rdi + rdx - 1], sil",
        "shr edx",
        "mov [rdi + rdx], sil",
        "23: ret",
        "40: movups [rdi + 32], xmm0",
        "movups [rdi + 48], xmm0",
        "mov r9, rax",
        "lea rcx, [rdi + rdx]",
        "and rdi, -64",
        "add rdi, 64",
        "sub rcx, rdi",
        "mov eax, esi",
        "rep stosb",
        "mov rax, r9",
        "ret",
        long = const LONG,
    )
}

/// Compares `count` bytes: 0 if they are the same, and otherwise which one has the smaller byte at the first difference.
#[cfg_attr(target_env = "musl", unsafe(no_mangle))]
unsafe extern "C" fn memcmp(one: *const u8, other: *const u8, count: usize) -> i32 {
    #[cfg(target_arch = "x86_64")]
    if count >= 16 {
        // SAFETY: the caller says that so many bytes can be read there.
        return unsafe { compare(one, other, count) };
    }
    // The first byte in memory counts most, so two numbers compare like the bytes that they are made of.
    // SAFETY: as above, and each of these begins and ends among them.
    let eight = |from: *const u8, at: usize| u64::from_be(unsafe { from.add(at).cast::<u64>().read_unaligned() });
    // SAFETY: as for `eight`.
    let four = |from: *const u8, at: usize| u64::from(u32::from_be(unsafe { from.add(at).cast::<u32>().read_unaligned() }));
    // SAFETY: as for `eight`.
    let single = |from: *const u8, at: usize| u64::from(unsafe { *from.add(at) });
    let (mine, its) = match count {
        0 => return 0,
        1..4 => {
            let all = |from| single(from, 0) << 16 | single(from, count / 2) << 8 | single(from, count - 1);
            (all(one), all(other))
        }
        4..8 => {
            let all = |from| four(from, 0) << 32 | four(from, count - 4);
            (all(one), all(other))
        }
        _ => {
            let (mut at, last) = (0, count - 8);
            loop {
                let (mine, its) = (eight(one, at), eight(other, at));
                if mine != its || at == last {
                    break (mine, its);
                }
                at = last.min(at + 8);
            }
        }
    };
    i32::from(mine > its) - i32::from(mine < its)
}

/// Compares 16 bytes or more.
#[cfg(target_arch = "x86_64")]
unsafe fn compare(one: *const u8, other: *const u8, count: usize) -> i32 {
    use std::arch::x86_64::{_mm_and_si128 as both, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8};
    // SAFETY: the caller of `memcmp` says that `count` bytes can be read, and nothing is read behind them.
    unsafe {
        let same = |at: usize| _mm_cmpeq_epi8(_mm_loadu_si128(one.add(at).cast()), _mm_loadu_si128(other.add(at).cast()));
        let mut at = 0;
        while at + 64 <= count && _mm_movemask_epi8(both(both(same(at), same(at + 16)), both(same(at + 32), same(at + 48)))) == 0xFFFF {
            at += 64;
        }
        loop {
            let here = at.min(count - 16);
            let differs = _mm_movemask_epi8(same(here)) ^ 0xFFFF;
            if differs != 0 {
                let first = here + differs.trailing_zeros() as usize;
                return i32::from(*one.add(first)) - i32::from(*other.add(first));
            }
            if here == count - 16 {
                return 0;
            }
            at = here + 16;
        }
    }
}

/// Whether `count` bytes are the same: 0 if they are. Names and paths are compared in this way, and most of them are short.
#[cfg_attr(target_env = "musl", unsafe(no_mangle))]
unsafe extern "C" fn bcmp(one: *const u8, other: *const u8, count: usize) -> i32 {
    // SAFETY: the caller says that so many bytes can be read there, and each of these begins and ends among them.
    unsafe {
        let eight = |at: usize| one.add(at).cast::<u64>().read_unaligned() ^ other.add(at).cast::<u64>().read_unaligned();
        let four = |at: usize| one.add(at).cast::<u32>().read_unaligned() ^ other.add(at).cast::<u32>().read_unaligned();
        let single = |at: usize| *one.add(at) ^ *other.add(at);
        match count {
            0 => 0,
            1..4 => i32::from(single(0) | single(count / 2) | single(count - 1)),
            4..8 => i32::from(four(0) | four(count - 4) != 0),
            8..17 => i32::from(eight(0) | eight(count - 8) != 0),
            17..33 => i32::from((eight(0) | eight(8)) | (eight(count - 16) | eight(count - 8)) != 0),
            _ => memcmp(one, other, count),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{bcmp, memcmp};

    #[cfg(target_arch = "x86_64")]
    mod copies {
        use super::super::{IS_WIDE, LONG, LONGER, begin, memcpy, memmove, memset};
        use std::sync::atomic::Ordering::Relaxed;

        /// Every length up to 300, and those around the borders.
        fn lengths() -> impl Iterator<Item = usize> {
            (0..300).chain(LONG - 10..LONG + 10).chain(LONGER - 10..LONGER + 10).chain([1000, 4095, 4096, 4097, 9001])
        }

        fn pattern(count: usize) -> Vec<u8> {
            (0..count).map(|n| (n * 31 + n / 251) as u8).collect()
        }

        /// Once with registers of 16 bytes, and once with those that the processor has.
        fn both_ways(check: fn()) {
            IS_WIDE.store(false, Relaxed);
            check();
            begin();
            check();
        }

        #[test]
        fn copies_moves_and_fills() {
            // One after the other, because all of them share the setting.
            [a_copy_is_the_same_and_nothing_around_it_changes, bytes_move_over_themselves].into_iter().for_each(both_ways);
            a_piece_is_filled_and_nothing_around_it();
        }

        fn a_copy_is_the_same_and_nothing_around_it_changes() {
            let from = pattern(9100);
            for count in lengths() {
                for (start, end) in (0..64).step_by(3).flat_map(|start| [0, 1, 15, 16, 40, 63].map(|end| (start, end))) {
                    let mut to = vec![0xAA; end + count + 80];
                    // SAFETY: both have room for that.
                    let result = unsafe { memcpy(to.as_mut_ptr().add(end), from.as_ptr().add(start), count) };
                    assert_eq!(result, to[end..].as_mut_ptr());
                    assert!(to[end..][..count] == from[start..][..count], "{count} from {start} to {end}");
                    assert!(to[..end].iter().chain(&to[end + count..]).all(|&byte| byte == 0xAA), "{count} from {start} to {end}");
                }
            }
        }

        fn bytes_move_over_themselves() {
            let all = pattern(9500);
            for count in lengths() {
                for far in [0, 1, 2, 7, 8, 15, 16, 17, 33, 63, 64, 65, 100, 129, 255] {
                    for (from, to) in [(5, 5 + far), (5 + far, 5), (16, 16 + far), (16 + far, 16)] {
                        let (mut mine, mut right) = (all.clone(), all.clone());
                        // SAFETY: both places lie within it.
                        unsafe { memmove(mine.as_mut_ptr().add(to), mine.as_ptr().add(from), count) };
                        right.splice(to..to + count, all[from..from + count].iter().copied());
                        assert!(mine == right, "{count} from {from} to {to}");
                    }
                }
            }
        }

        fn a_piece_is_filled_and_nothing_around_it() {
            for count in lengths() {
                for start in 0..64 {
                    let mut all = vec![1; start + count + 80];
                    // SAFETY: there is room for that.
                    let result = unsafe { memset(all.as_mut_ptr().add(start), 0x1F7, count) };
                    assert_eq!(result, all[start..].as_mut_ptr());
                    assert!(all[start..][..count].iter().all(|&byte| byte == 0xF7), "{count} at {start}");
                    assert!(all[..start].iter().chain(&all[start + count..]).all(|&byte| byte == 1), "{count} at {start}");
                }
            }
        }
    }

    #[test]
    fn the_first_difference_decides() {
        let order = |one: &[u8], other: &[u8]| {
            // SAFETY: both are as long as the first one.
            unsafe { (memcmp(one.as_ptr(), other.as_ptr(), one.len()), bcmp(one.as_ptr(), other.as_ptr(), one.len())) }
        };
        for count in (0..150).chain([200, 1000]) {
            let one: Vec<u8> = (0..count).map(|n| (n * 7) as u8).collect();
            assert_eq!(order(&one, &one.clone()), (0, 0));
            for at in 0..count {
                let mut other = one.clone();
                other[at] ^= 0x80;
                // What comes after the first difference does not count.
                other[at + 1..].iter_mut().for_each(|byte| *byte = !*byte);
                let right = if one[at] < other[at] { -1 } else { 1 };
                assert_eq!((order(&one, &other).0.signum(), order(&other, &one).0.signum()), (right, -right), "{count} at {at}");
                assert_ne!(order(&one, &other).1, 0);
            }
        }
    }
}
