//! Texts to compress, and decoders that share no code with the encoders.
use compress::Coding;
use std::{array::from_fn, io::Read, sync::LazyLock};
use zstd_safe::{DCtx, InBuffer, OutBuffer};

pub fn read(coding: Coding, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match coding {
        Coding::Zstd => _ = ruzstd::decoding::StreamingDecoder::new(bytes).unwrap().read_to_end(&mut out).unwrap(),
        Coding::Brotli => _ = brotli_decompressor::Decompressor::new(bytes, 4096).read_to_end(&mut out).unwrap(),
        Coding::Gzip => {
            let end = bytes.len() - 8;
            out = miniz_oxide::inflate::decompress_to_vec(&bytes[head(bytes)..end]).unwrap();
            assert_eq!(bytes[end + 4..], (out.len() as u32).to_le_bytes());
            assert_eq!(bytes[end..end + 4], sum(&out).to_le_bytes());
        }
    }
    out
}

/// The length of the head of a gzip file, which may have a name.
fn head(bytes: &[u8]) -> usize {
    assert_eq!(bytes[..3], [0x1f, 0x8b, 8]);
    match bytes[3] {
        0 => 10,
        8 => 10 + bytes[10..].iter().position(|&byte| byte == 0).unwrap() + 1,
        other => panic!("extras {other}"),
    }
}

/// CRC-32, as plain as it can be.
fn sum(bytes: &[u8]) -> u32 {
    static TABLE: LazyLock<[u32; 256]> =
        LazyLock::new(|| from_fn(|byte| (0..8).fold(byte as u32, |sum, _| if sum & 1 == 1 { sum >> 1 ^ 0xedb8_8320 } else { sum >> 1 })));
    let table = &*TABLE;
    !bytes.iter().fold(!0, |sum, &byte| sum >> 8 ^ table[(sum as u8 ^ byte) as usize])
}

/// A page like others: tags that come back, words, and numbers that do not.
pub fn page(length: usize, mut seed: u32) -> Vec<u8> {
    let words = [
        "<li class=\"item\">",
        "</li>\n",
        "price",
        " and ",
        "the ",
        "<a href=\"/products/",
        "\">",
        "</a>",
        "bottle",
        "glass",
        "{\"id\":",
        ",",
    ];
    let mut text = Vec::with_capacity(length + 32);
    while text.len() < length {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        match words.get(seed as usize % 16) {
            Some(word) => text.extend_from_slice(word.as_bytes()),
            None => text.extend_from_slice(seed.to_string().as_bytes()),
        }
    }
    text.truncate(length);
    text
}

/// Nothing in it comes back.
pub fn noise(length: usize, seed: u32) -> Vec<u8> {
    page(length, seed).iter().zip(1u32..).map(|(c, n)| (n.wrapping_mul(2_654_435_761) >> 13) as u8 ^ c).collect()
}

/// How much a visitor can read who has only this much of an answer.
#[allow(dead_code, reason = "not every test asks for it")]
pub fn so_far(coding: Coding, bytes: &[u8]) -> usize {
    let mut count = 0;
    let mut out = [0; 4096];
    match coding {
        Coding::Zstd => {
            // The other decoder holds back as much as it may still have to look at. This one is that of the browsers.
            let (mut decoder, mut from) = (DCtx::create(), InBuffer::around(bytes));
            loop {
                let mut to = OutBuffer::around(&mut out[..]);
                decoder.decompress_stream(&mut to, &mut from).unwrap();
                match to.pos() {
                    0 => break,
                    more => count += more,
                }
            }
        }
        Coding::Brotli => {
            let mut decoder = brotli_decompressor::Decompressor::new(bytes, 4096);
            while let Ok(more @ 1..) = decoder.read(&mut out) {
                count += more;
            }
        }
        Coding::Gzip => {
            let mut state = miniz_oxide::inflate::stream::InflateState::new_boxed(miniz_oxide::DataFormat::Raw);
            let mut rest = &bytes[head(bytes)..];
            loop {
                let done = miniz_oxide::inflate::stream::inflate(&mut state, rest, &mut out, miniz_oxide::MZFlush::None);
                rest = &rest[done.bytes_consumed..];
                count += done.bytes_written;
                if done.bytes_written == 0 {
                    break;
                }
            }
        }
    }
    count
}
