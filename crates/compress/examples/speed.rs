//! How small and how fast, on the files in a folder: `cargo run --release -p compress --example speed FOLDER`
use compress::{Coding, Encoder, Then};
use std::{env, fs, time::Instant};

fn main() {
    let folder = env::args().nth(1).expect("a folder with files to compress");
    let mut files: Vec<Vec<u8>> = fs::read_dir(folder).unwrap().map(|entry| fs::read(entry.unwrap().path()).unwrap()).collect();
    files.sort_by_key(Vec::len);
    let classes = [(0, 4), (4, 16), (16, 64), (64, 256), (256, 2048)];
    print!("{:12}", "");
    classes.iter().for_each(|(low, high)| print!("{:>21}", format!("{low} to {high} KB")));
    println!("\n{:12}{}", "", "    size   MB/s    us".repeat(classes.len()));
    for (coding, levels) in
        [(Coding::Gzip, &[1, 3, 5, 6, 9][..]), (Coding::Zstd, &[1, 2, 3, 5, 9, 12, 19]), (Coding::Brotli, &[0, 1, 2, 3, 4, 5, 6, 9, 11])]
    {
        for &level in levels {
            let mut encoder = Encoder::new(coding, level);
            print!("{:12}", format!("{} {level}", coding.name()));
            for (low, high) in classes {
                let some: Vec<_> = files.iter().filter(|file| (low << 10..high << 10).contains(&file.len())).collect();
                let (whole, mut out) = (some.iter().map(|file| file.len()).sum::<usize>(), Vec::new());
                let (mut best, start) = (f64::MAX, Instant::now());
                // The best round is the one that was disturbed least.
                while start.elapsed().as_millis() < 300 {
                    let (round, mut made) = (Instant::now(), 0);
                    for file in &some {
                        out.clear();
                        encoder.begin(Some(file.len() as u64));
                        encoder.add(file, Then::Nothing, &mut out);
                        made += out.len();
                    }
                    let time = round.elapsed().as_secs_f64();
                    if time < best {
                        best = time;
                    }
                    if start.elapsed().as_millis() >= 300 || best > 0.3 {
                        print!(
                            "{:>7.1}% {:>5.0} {:>6.0}",
                            made as f64 * 100.0 / whole as f64,
                            whole as f64 / best / 1e6,
                            best * 1e6 / some.len() as f64
                        );
                        break;
                    }
                }
            }
            println!();
        }
    }
}
