//! What it brings to know what the answers of a site have in common: `cargo run --release -p compress --example visitors FOLDER [ROUNDS]`
//!
//! `bench/visitors.py` fills a folder with one page for each visitor. The first ones are learned, and all others are compressed. With
//! a number of rounds it only does that again and again, for whoever wants to measure it.
use compress::{Coding, Encoder, Then, learn};
use std::{env, fs, hint::black_box, sync::Arc, time::Instant};

const LEARNED: usize = 24;
const NEED: usize = 5;

fn main() {
    let mut arguments = env::args().skip(1);
    let folder = arguments.next().expect("a folder with one page for each visitor");
    let mut files: Vec<_> = fs::read_dir(folder).unwrap().map(|entry| entry.unwrap().path()).collect();
    files.sort();
    let pages: Vec<Vec<u8>> = files.iter().map(|file| fs::read(file).unwrap()).collect();
    let (samples, others) = pages.split_at(LEARNED);
    let start = Instant::now();
    let common = learn(samples, NEED);
    let took = start.elapsed().as_millis();
    let Some(common) = common.map(Arc::new) else { return println!("They have nothing in common.") };
    let whole: usize = others.iter().map(Vec::len).sum();
    let mut encoders = [(Coding::Gzip, 5), (Coding::Gzip, 5), (Coding::Gzip, 7), (Coding::Zstd, 3), (Coding::Brotli, 4)]
        .map(|(coding, level)| Encoder::new(coding, level));
    encoders[0].share(Some(common.clone()));
    let mut out = Vec::new();
    let mut make = |encoder: &mut Encoder, text: &[u8]| {
        out.clear();
        encoder.begin(Some(text.len() as u64));
        encoder.add(black_box(text), Then::Nothing, &mut out);
        black_box(out.len())
    };
    if let Some(rounds) = arguments.next() {
        for _ in 0..rounds.parse().unwrap() {
            others.iter().for_each(|page| _ = make(&mut encoders[0], page));
        }
        return;
    }
    println!("{LEARNED} pages learned in {took} ms, {} KB kept, {} KB of them text", common.size() >> 10, common.length() >> 10);
    println!("{:28}{:>8}{:>8}{:>8}", "", "bytes", "size", "MB/s");
    println!("{:28}{:>8}", "a page", whole / others.len());
    let names = ["gzip, only what is new", "gzip 5", "gzip 7", "zstd 3", "br 4"];
    for (name, encoder) in names.iter().zip(&mut encoders) {
        let (mut best, mut made, start) = (f64::MAX, 0, Instant::now());
        while best == f64::MAX || start.elapsed().as_millis() < 500 {
            let round = Instant::now();
            made = others.iter().map(|page| make(encoder, page)).sum::<usize>();
            best = best.min(round.elapsed().as_secs_f64());
        }
        let (size, speed) = (100.0 * made as f64 / whole as f64, whole as f64 / best / 1e6);
        println!("{name:28}{:>8}{size:>7.1}%{speed:>8.0}", made / others.len());
    }
}
