//! How small and how fast, on the files in a folder: `cargo run --release -p compress --example speed FOLDER [gzip|zstd|br|zlib]`
//!
//! `bench/texts.py` fills a folder with pages, scripts and styles of real websites. With the name of a coding it leaves the others out.
//! With `zlib` it only compares our engine for gzip with zlib-rs, which other programs use.
use compress::{Coding, Encoder, Then};
use std::{env, fs, time::Instant};
use zlib_rs::{Deflate, DeflateConfig, DeflateFlush};

/// Adds the compressed form of a text to a buffer.
type Make = Box<dyn FnMut(&[u8], &mut Vec<u8>)>;

fn ours(coding: Coding, level: u8) -> (String, Make) {
    let mut encoder = Encoder::new(coding, level);
    let make = move |text: &[u8], out: &mut Vec<u8>| {
        encoder.begin(Some(text.len() as u64));
        encoder.add(text, Then::Nothing, out);
    };
    (format!("{} {level}", coding.name()), Box::new(make))
}

fn zlib(level: i32) -> (String, Make) {
    let mut engine = Deflate::new_with_config(DeflateConfig { level, window_bits: 31, ..DeflateConfig::default() });
    let make = move |text: &[u8], out: &mut Vec<u8>| {
        engine.reset();
        out.resize(text.len() + 1000, 0);
        engine.compress(text, out, DeflateFlush::Finish).expect("there is enough room");
        out.truncate(engine.total_out() as usize);
    };
    (format!("zlib-rs {level}"), Box::new(make))
}

fn main() {
    let mut arguments = env::args().skip(1);
    let folder = arguments.next().expect("a folder with files to compress");
    let mut files: Vec<Vec<u8>> = fs::read_dir(folder).unwrap().map(|entry| fs::read(entry.unwrap().path()).unwrap()).collect();
    files.sort_by_key(Vec::len);
    let classes = [(0, 4), (4, 16), (16, 64), (64, 256), (256, 2048)];
    let only = arguments.next();
    let engines: Vec<_> = if only.as_deref() == Some("zlib") {
        [ours(Coding::Gzip, 5)].into_iter().chain((1..=9).map(zlib)).collect()
    } else {
        let levels = [
            (Coding::Gzip, &[5, 7, 9][..]),
            (Coding::Zstd, &[1, 2, 3, 5, 9, 12, 19]),
            (Coding::Brotli, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]),
        ];
        let wanted = levels.into_iter().filter(|(coding, _)| only.as_deref().is_none_or(|only| only == coding.name()));
        wanted.flat_map(|(coding, levels)| levels.iter().map(move |&level| ours(coding, level))).collect()
    };
    print!("{:12}", "");
    classes.iter().for_each(|(low, high)| print!("{:>21}", format!("{low} to {high} KB")));
    println!("\n{:12}{}", "", "    size   MB/s    us".repeat(classes.len()));
    for (name, mut make) in engines {
        print!("{name:12}");
        for (low, high) in classes {
            let some: Vec<_> = files.iter().filter(|file| (low << 10..high << 10).contains(&file.len())).collect();
            let (whole, mut out) = (some.iter().map(|file| file.len()).sum::<usize>() as f64, Vec::new());
            let (mut best, mut made, start) = (f64::MAX, 0, Instant::now());
            // The best round is the one that was disturbed least.
            while best == f64::MAX || start.elapsed().as_millis() < 300 {
                let round = Instant::now();
                made = 0;
                for file in &some {
                    out.clear();
                    make(file, &mut out);
                    made += out.len();
                }
                best = best.min(round.elapsed().as_secs_f64());
            }
            print!("{:>7.1}% {:>5.0} {:>6.0}", made as f64 * 100.0 / whole, whole / best / 1e6, best * 1e6 / some.len() as f64);
        }
        println!();
    }
}
