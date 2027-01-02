//! Reads files that may lie in a folder of somebody else, such as the passwords or the certificate of one site.
//!
//! Whoever owns the folder can put something else in the place of the file. A pipe with a name would hold up the reader until somebody
//! writes into it, a device like `/dev/zero` never ends, and a file with a hole in it can have any size.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]
pub mod named;

use named::{From, Wish};
use std::{
    fs::File,
    io::{Error, ErrorKind, Read, Result},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

/// Opens a file to read it, if it is a plain one. It never waits.
pub fn open(path: &Path) -> Result<File> {
    plain(File::options().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY).open(path)?)
}

fn plain(file: File) -> Result<File> {
    if file.metadata()?.is_file() { Ok(file) } else { Err(Error::new(ErrorKind::InvalidInput, "it is not a plain file")) }
}

/// Reads a file that is open, if it has no more than so many megabytes. A larger one is refused before anything of it is in memory.
pub fn read_from(file: &File, megabytes: u64) -> Result<Vec<u8>> {
    let (most, size) = (megabytes << 20, file.metadata()?.len());
    let mut contents = Vec::new();
    if size <= most {
        contents.reserve_exact(size as usize + 1);
        // It can grow in the meantime.
        file.take(most + 1).read_to_end(&mut contents)?;
        if contents.len() as u64 <= most {
            return Ok(contents);
        }
    }
    Err(Error::new(ErrorKind::FileTooLarge, format!("it has more than {megabytes} MB")))
}

/// Opens a file that the configuration names, and reads it.
pub fn read(path: &Path, megabytes: u64) -> Result<Vec<u8>> {
    read_from(&named::tried(path, From::Server, Wish::Read, || open(path), plain)?, megabytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink, process::Command};

    #[test]
    fn only_a_plain_file_of_a_usual_size_is_read() {
        let folder = tempfile::tempdir().unwrap();
        let at = |name: &str| folder.path().join(name);
        fs::write(at("file"), "text").unwrap();
        symlink("file", at("link")).unwrap();
        symlink("/dev/zero", at("endless")).unwrap();
        fs::create_dir(at("folder")).unwrap();
        assert!(Command::new("mkfifo").arg(at("pipe")).status().unwrap().success());
        for (name, size) in [("whole", 1 << 20), ("more", (1 << 20) + 1), ("hole", 1 << 40)] {
            File::create(at(name)).unwrap().set_len(size).unwrap();
        }
        let said = |name: &str| read(&at(name), 1).map_or_else(|error| error.to_string(), |contents| contents.len().to_string());
        assert_eq!((said("file"), said("link"), said("whole")), ("4".to_owned(), "4".to_owned(), (1 << 20).to_string()));
        for name in ["endless", "folder", "pipe"] {
            assert_eq!(said(name), "it is not a plain file", "{name}");
        }
        for name in ["more", "hole"] {
            assert_eq!(said(name), "it has more than 1 MB", "{name}");
        }
        assert_eq!(read(&at("nothing"), 1).unwrap_err().kind(), ErrorKind::NotFound);
    }
}
