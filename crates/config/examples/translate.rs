//! Says in our language what the files of nginx or Angie say: `translate /etc/nginx`.
use config::{load::load, nginx, tree::Sources, tree::write};
use std::{collections::BTreeMap, path::Path};

fn main() {
    let path = std::env::args().nth(1).expect("a file or a folder");
    let quiet = std::env::args().any(|word| word == "--quiet");
    let mut sources = Sources::default();
    let lines = match nginx::read(&mut sources, Path::new(&path)) {
        Ok(lines) => lines,
        Err(problem) => return println!("{}", sources.show(&problem)),
    };
    let new = nginx::translate(&lines);
    let text = write(&new.lines);
    if !quiet {
        println!("{text}");
    }
    for (title, all) in [("problems", &new.problems), ("notes", &new.notes)] {
        let mut same: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for problem in all {
            same.entry(&problem.text).or_default().push(sources.place(problem.at).to_string());
        }
        println!("\n{} {title}", all.len());
        for (text, places) in same {
            println!("{:4}  {text}  ({})", places.len(), places[0]);
        }
    }
    let file = sources.add(Path::new("new"), text);
    match config::tree::parse(&sources, file).map_err(|problem| vec![problem]).and_then(|lines| load(&lines)) {
        Ok((config, notes)) => {
            println!("\nloads: {} sites, {} listeners, {} notes", config.sites.len(), config.listeners.len(), notes.len())
        }
        Err(problems) => {
            println!("\ndoes not load: {} problems", problems.len());
            problems.iter().take(12).for_each(|problem| println!("{}", sources.show(problem)));
        }
    }
}
