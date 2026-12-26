//! Where rule files come from: the disk, or this program itself, which has the OWASP Core Rule Set in it.
use std::{
    fs, io,
    path::{Path, PathBuf},
};

include!(concat!(env!("OUT_DIR"), "/files.rs"));

/// The folder that is not on any disk.
const FOLDER: &str = "built-in";

/// The rules that come with the program.
pub fn built_in() -> PathBuf {
    Path::new(FOLDER).join("jetgate.conf")
}

/// A file as it was written. The rules that come with the program cannot be replaced by a folder of the same name.
pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let Ok(name) = path.strip_prefix(FOLDER) else { return fs::read(path) };
    let found = FILES.iter().find(|(known, _)| Path::new(known) == name);
    found.map(|(_, text)| text.to_vec()).ok_or_else(|| io::ErrorKind::NotFound.into())
}

/// The files in a folder.
pub fn list(folder: &Path) -> io::Result<Vec<PathBuf>> {
    let Ok(name) = folder.strip_prefix(FOLDER) else {
        return Ok(fs::read_dir(folder)?.filter_map(|entry| Some(entry.ok()?.path())).collect());
    };
    let names = FILES.iter().map(|(known, _)| Path::new(known)).filter(|known| known.parent() == Some(name));
    Ok(names.map(|known| Path::new(FOLDER).join(known)).collect())
}
