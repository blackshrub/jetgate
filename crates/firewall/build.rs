//! Puts the rules that come with the program into it.
use std::{env, fmt::Write, fs, path::Path};

fn main() {
    let folder = Path::new(&env::var("CARGO_MANIFEST_DIR").expect("cargo sets it")).join("crs");
    println!("cargo:rerun-if-changed={}", folder.display());
    let mut names = ["jetgate.conf", "crs-setup.conf.example", "engine.conf", "engine.model"].map(str::to_owned).to_vec();
    for entry in fs::read_dir(folder.join("rules")).expect("the rules are there") {
        names.push(format!("rules/{}", entry.expect("the folder can be read").file_name().to_string_lossy()));
    }
    names.sort();
    let mut list = String::from("static FILES: &[(&str, &[u8])] = &[\n");
    for name in names {
        let path = folder.join(&name);
        writeln!(list, "    ({name:?}, include_bytes!({path:?})),").expect("this is only memory");
    }
    list.push_str("];\n");
    fs::write(Path::new(&env::var("OUT_DIR").expect("cargo sets it")).join("files.rs"), list).expect("the folder is ours");
}
