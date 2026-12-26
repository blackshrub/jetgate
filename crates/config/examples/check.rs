//! Reads a configuration as the server would, and says how it is: `check /etc/nginx --all`.
use config::report::check;
use std::{path::Path, process::exit};

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let path = words.iter().find(|word| !word.starts_with("--")).map_or(".", |path| path);
    let checked = check(Path::new(path));
    if words.iter().any(|word| word == "--json") {
        println!("{}", checked.json());
    } else {
        print!("{}", checked.report(Path::new(path), words.iter().any(|word| word == "--all")));
    }
    exit(i32::from(!checked.is_fine()))
}
