//! Reads what the server has made smaller, with decoders that share no code with it.
use miniz_oxide::{
    DataFormat, MZFlush,
    inflate::stream::{InflateState, inflate},
};
use std::io::Read;
use zstd_safe::{DCtx, InBuffer, OutBuffer};

/// A page like others: tags that come back, words, and numbers that do not.
pub fn page(length: usize) -> String {
    let words = ["<li class=\"item\">", "</li>\n", "price", " and ", "the ", "<a href=\"/products/", "\">", "</a>", "bottle", "glass", ","];
    let (mut text, mut seed) = (String::with_capacity(length + 32), length as u32 | 1);
    while text.len() < length {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        match words.get(seed as usize % 14) {
            Some(word) => text.push_str(word),
            None => text.push_str(&seed.to_string()),
        }
    }
    text.truncate(length);
    text
}

/// A text in which nothing comes back.
pub fn noise(length: usize) -> Vec<u8> {
    let mut seed = 77u64;
    let next = |_| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 56) as u8
    };
    (0..length).map(next).collect()
}

/// As much of a text as can be read of a part of its smaller form.
pub fn open(coding: &str, bytes: &[u8]) -> Vec<u8> {
    let (mut text, mut out) = (Vec::new(), [0; 4096]);
    match coding {
        "" => text = bytes.to_vec(),
        "zstd" => {
            let (mut decoder, mut from) = (DCtx::create(), InBuffer::around(bytes));
            loop {
                let mut to = OutBuffer::around(&mut out[..]);
                decoder.decompress_stream(&mut to, &mut from).unwrap();
                if to.pos() == 0 {
                    break;
                }
                text.extend_from_slice(to.as_slice());
            }
        }
        "br" => {
            let mut decoder = brotli_decompressor::Decompressor::new(bytes, 4096);
            while let Ok(more @ 1..) = decoder.read(&mut out) {
                text.extend_from_slice(&out[..more]);
            }
        }
        "gzip" => {
            let mut state = InflateState::new_boxed(DataFormat::Raw);
            // Behind the head there may be a name, up to the first zero.
            let name =
                if bytes.len() > 10 && bytes[3] == 8 { bytes[10..].iter().position(|&byte| byte == 0).map(|end| end + 1) } else { Some(0) };
            let mut rest = name.and_then(|name| bytes.get(10 + name..)).unwrap_or_default();
            loop {
                let done = inflate(&mut state, rest, &mut out, MZFlush::None);
                rest = &rest[done.bytes_consumed..];
                text.extend_from_slice(&out[..done.bytes_written]);
                if done.bytes_written == 0 {
                    break;
                }
            }
        }
        other => panic!("nobody has asked for {other:?}"),
    }
    text
}
