//! Only a local rule can select the inspection program. The whole value is a single argument.
use plain::named;
use std::{
    ffi::OsStr,
    io::Read,
    os::fd::OwnedFd,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::OnceLock,
    time::{Duration, Instant},
};

/// What the server does to a program before it starts.
static PREPARE: OnceLock<fn(&mut Command)> = OnceLock::new();

/// Has this done to every program from now on.
pub fn prepare_with(what: fn(&mut Command)) {
    PREPARE.get_or_init(|| what);
}

pub struct Helper(PathBuf);

#[derive(Clone, Default)]
pub(crate) struct Budget {
    calls: u8,
    spent: Duration,
}

impl Helper {
    pub fn new(path: &Path) -> Result<Self, String> {
        let path = named::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let meta = named::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if !meta.is_file() || meta.permissions().mode() & 0o022 != 0 {
            return Err("Use a local inspection program writable only by its owner".into());
        }
        Ok(Self(path))
    }

    pub(crate) fn rejects(&self, value: &[u8], budget: &mut Budget) -> bool {
        let left = Duration::from_millis(250).saturating_sub(budget.spent);
        if left.is_zero() || budget.calls >= 8 {
            return true;
        }
        let start = Instant::now();
        budget.calls += 1;
        let rejected = self.verdict(value, left).unwrap_or(true);
        budget.spent += start.elapsed();
        rejected
    }

    fn verdict(&self, value: &[u8], left: Duration) -> std::io::Result<bool> {
        if value.len() > 4096 || value.contains(&0) || value.starts_with(b"-") {
            return Ok(true);
        }
        let (mut input, output) = UnixStream::pair()?;
        input.set_read_timeout(Some(left))?;
        let mut command = Command::new(&self.0);
        command
            .arg(OsStr::from_bytes(value))
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(OwnedFd::from(output));
        PREPARE.get().into_iter().for_each(|prepare| prepare(&mut command));
        let mut child = command.spawn()?;
        // It holds the other end, which has to close with the program.
        drop(command);
        let mut byte = [0];
        let approved = input.read_exact(&mut byte).is_ok() && byte[0] == b'1';
        // A scanner can stall even after it has produced the verdict.
        if child.try_wait()?.is_none() {
            let _ = child.kill();
        }
        child.wait()?;
        Ok(!approved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspection_requires_a_trusted_file_and_remaining_budget() {
        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file().set_permissions(std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(Helper::new(file.path()).is_err());
        let scanner = Helper::new(Path::new("/bin/echo")).unwrap();
        let mut budget = Budget::default();
        assert!(!scanner.rejects(b"1", &mut budget));
        assert!(scanner.rejects(b"0", &mut budget));
        budget.calls = 8;
        assert!(scanner.rejects(b"1", &mut budget));
        budget.calls = 0;
        budget.spent = Duration::from_millis(250);
        assert!(scanner.rejects(b"1", &mut budget));
    }
}
