//! Loads a rule file and prints what is wrong with it: `check RULES`
use std::{path::Path, process::ExitCode, time::Instant};

fn main() -> ExitCode {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: check RULES");
        return ExitCode::from(2);
    };
    let start = Instant::now();
    match firewall::program::load(Path::new(&path)) {
        Ok(p) => {
            p.notes.iter().for_each(|n| println!("note: {n}"));
            let phases: Vec<usize> = p.starts.windows(2).map(|w| w[1] - w[0]).collect();
            println!(
                "{} rules, by phase {phases:?}, {} names, {} rule sets, {:?}",
                p.rules.len(),
                p.names.len(),
                p.sets.len(),
                start.elapsed()
            );
            ExitCode::SUCCESS
        }
        Err(errors) => {
            errors.iter().for_each(|e| eprintln!("{e}"));
            ExitCode::FAILURE
        }
    }
}
