//! Keeps keys and certificates in a folder, so that a restart needs no issuer.
use crate::{
    acme::Issued,
    der::{Certificate, Key},
    json::{Value, quote},
    text::{base64url, day, from_pem, to_pem},
};
use aws_lc_rs::digest::{SHA256, digest};
use plain::named;
use rustls::{
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::CertifiedKey,
};
use std::{
    fs::{self, DirBuilder, OpenOptions, Permissions},
    io::{self, ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};

const CHAIN: &str = "CERTIFICATE";
const KEY: &str = "PRIVATE KEY";
const TRIES: &str = "tries.json";

/// What has to outlive a restart, so that a server that starts again and again does not ask the issuer each time.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tries {
    /// How many failed since the last success.
    pub failures: usize,
    /// When the last one began, and when the next one is due.
    pub last: u64,
    pub next: u64,
    /// When to ask the issuer again about the renewal.
    pub ask: u64,
    /// The last failure, to tell it once more after a restart.
    pub names: Vec<String>,
    pub why: String,
}

/// Letters and digits that are safe in the name of a file.
fn plain(text: &str) -> String {
    text.chars().map(|letter| if letter.is_ascii_alphanumeric() || letter == '.' { letter } else { '-' }).collect()
}

/// The folder of a certificate: the first name for people, and a fingerprint of everything that makes it different from others.
pub fn entry(names: &[String], directory: &str, profile: Option<&str>) -> String {
    let mut sorted = names.to_vec();
    sorted.sort();
    let all = format!("{directory}\n{}\n{}", profile.unwrap_or_default(), sorted.join("\n"));
    let first: String = plain(names.first().map_or("", String::as_str)).trim_start_matches('.').chars().take(100).collect();
    format!("{first}-{}", plain(&base64url(&digest(&SHA256, all.as_bytes()).as_ref()[..9])))
}

fn new(path: &Path) -> PathBuf {
    let mut path = path.as_os_str().to_owned();
    path.push(".new");
    path.into()
}

fn make_folder(folder: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(folder)?;
    fs::set_permissions(folder, Permissions::from_mode(0o700))
}

/// Writes the files next to the old ones first, so whatever happens, one whole set is always there.
#[allow(clippy::disallowed_methods, reason = "it writes, and into its own folder")]
pub fn write(folder: &Path, files: &[(&str, String)]) -> Result<(), String> {
    let write = || {
        make_folder(folder)?;
        for (name, text) in files {
            let path = new(&folder.join(name));
            let _ = fs::remove_file(&path);
            let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
        }
        for (name, _) in files {
            fs::rename(new(&folder.join(name)), folder.join(name))?;
        }
        named::open(folder)?.sync_all()
    };
    write().map_err(|error: io::Error| format!("The folder {} cannot be written: {error}.", folder.display()))
}

/// The key of the account at this issuer. The first time it is made and kept.
pub fn account(folder: &Path, directory: &str) -> Result<Vec<u8>, String> {
    let name = format!("account-{}.key", plain(directory.trim_start_matches("https://")));
    let path = folder.join(&name);
    match named::read_to_string(&path) {
        Ok(text) => {
            let key = from_pem(KEY, &text).and_then(|mut keys| keys.pop());
            key.ok_or_else(|| format!("{} is broken. Delete it, then a new account is made.", path.display()))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let key = Key::new()?.pkcs8;
            write(folder, &[(&name, to_pem(KEY, &key))])?;
            Ok(key)
        }
        Err(error) => Err(format!("{} cannot be read: {error}.", path.display())),
    }
}

pub fn save_tries(folder: &Path, entry: &str, tries: &Tries) -> Result<(), String> {
    let Tries { failures, last, next, ask, names, why } = tries;
    let names: Vec<_> = names.iter().map(|name| quote(name)).collect();
    let (names, why) = (names.join(","), quote(why));
    let text = format!("{{\"failures\":{failures},\"last\":{last},\"next\":{next},\"ask\":{ask},\"names\":[{names}],\"why\":{why}}}\n");
    write(&folder.join(entry), &[(TRIES, text)])
}

/// `None` also if the file is damaged. The next try then comes too early at worst.
pub fn load_tries(folder: &Path, entry: &str) -> Option<Tries> {
    let kept = Value::read(&named::read(&folder.join(entry).join(TRIES)).ok()?)?;
    let number = |name: &str| kept.get(name).number();
    let names = kept.get("names").list().iter().map(|name| name.text().map(str::to_string)).collect::<Option<_>>()?;
    let why = kept.get("why").text()?.to_string();
    let failures = usize::try_from(number("failures")?).ok()?;
    Some(Tries { failures, last: number("last")?, next: number("next")?, ask: number("ask")?, names, why })
}

pub fn save(folder: &Path, entry: &str, issued: &Issued) -> Result<(), String> {
    make_folder(folder).map_err(|error| format!("The folder {} cannot be written: {error}.", folder.display()))?;
    let chain = issued.chain.iter().map(|certificate| to_pem(CHAIN, certificate)).collect();
    let kind = match issued.key {
        PrivateKeyDer::Pkcs1(_) => "RSA PRIVATE KEY",
        PrivateKeyDer::Sec1(_) => "EC PRIVATE KEY",
        _ => KEY,
    };
    // The key comes first: `load` counts on it.
    write(&folder.join(entry), &[("key.pem", to_pem(kind, issued.key.secret_der())), ("chain.pem", chain)])
}

/// Other programs that need the certificate of a name, such as a mail server, find it at a place that stays the same.
#[allow(clippy::disallowed_methods, reason = "the link is one of its own")]
pub fn link(folder: &Path, entry: &str, names: &[String]) -> io::Result<()> {
    let (live, target) = (folder.join("live"), Path::new("..").join(entry));
    make_folder(&live)?;
    for name in names {
        let path = live.join(plain(name));
        if fs::read_link(&path).is_ok_and(|now| now == target) {
            continue;
        }
        let _ = fs::remove_file(new(&path));
        symlink(&target, new(&path))?;
        fs::rename(new(&path), path)?;
    }
    Ok(())
}

/// Reads a chain and its key, and makes sure that they belong together.
fn read(chain: &Path, key: &Path, password: Option<&Path>) -> Result<(Certificate, Issued), String> {
    let text = named::read(chain).map_err(|error| format!("{} cannot be read: {error}.", chain.display()))?;
    let private = tls::private_key(key, password).map_err(|problem| problem.to_string())?;
    let read = || {
        let chain = CertificateDer::pem_slice_iter(&text).collect::<Result<Vec<_>, _>>().ok()?;
        let certificate = Certificate::read(chain.first()?)?;
        let issued = Issued { chain: chain.iter().map(|one| one.to_vec()).collect(), key: private.clone_key() };
        CertifiedKey::from_der(chain, private, &default_provider()).ok()?;
        Some((certificate, issued))
    };
    let (chain, key) = (chain.display(), key.display());
    read().ok_or_else(|| format!("The certificate in {chain} and the key in {key} do not belong together, or one of them is broken."))
}

/// The best certificate that another program keeps in these files, each with its key, and whether that is locked. If there is none for
/// today, it says why.
pub fn look(files: &[crate::Files], names: &[String], now: u64) -> Result<(Certificate, Issued, bool), String> {
    let (mut best, mut wrong) = (None::<(Certificate, Issued, bool)>, Vec::new());
    for (path, key, password) in files {
        match read(path, key, password.as_deref()) {
            Err(why) => wrong.push(why),
            Ok((found, _)) if found.from > now => {
                wrong.push(format!("The certificate in {} is not valid yet. Use a certificate that is valid now.", path.display()));
            }
            Ok((found, _)) if found.until <= now => {
                wrong.push(format!("The certificate in {} ended on {}.", path.display(), day(found.until)));
            }
            Ok((found, _)) if found.rank(names).0 == 0 => {
                wrong.push(format!("The certificate in {} is not for {}.", path.display(), names.join(", ")));
            }
            Ok((found, issued)) if best.as_ref().is_none_or(|best| found.rank(names) > best.0.rank(names)) => {
                best = Some((found, issued, password.is_some()));
            }
            Ok(_) => {}
        }
    }
    best.ok_or_else(|| wrong.join(" "))
}

/// As `look`, and after the best one those for the names that it does not have: another program may have got one for each name.
pub fn look_for_all(files: &[crate::Files], names: &[String], now: u64) -> Result<Vec<(Certificate, Issued)>, String> {
    let (mut found, mut lacks) = (Vec::new(), names.to_vec());
    loop {
        match look(files, &lacks, now) {
            Ok((certificate, issued, _)) => {
                lacks.retain(|name| !crate::covers(&certificate.names, name));
                found.push((certificate, issued));
            }
            Err(why) if found.is_empty() => return Err(why),
            Err(_) => return Ok(found),
        }
        if lacks.is_empty() {
            return Ok(found);
        }
    }
}

/// `None` if there is nothing yet.
pub fn load(folder: &Path, entry: &str) -> Result<Option<(Certificate, Issued)>, String> {
    let folder = folder.join(entry);
    if !named::exists(&folder.join("key.pem")) && !named::exists(&folder.join("chain.pem")) {
        return Ok(None);
    }
    // If the machine stopped between the two files, the new key is in place and its chain is not yet.
    let found = ["chain.pem", "chain.pem.new"].iter().find_map(|chain| read(&folder.join(chain), &folder.join("key.pem"), None).ok());
    found.map(Some).ok_or_else(|| format!("The certificate in {} is broken. A new one is ordered.", folder.display()))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use rustls::pki_types::PrivatePkcs8KeyDer;

    /// An empty folder that is gone after the test.
    pub struct Folder(pub PathBuf);

    impl Folder {
        pub fn new(name: &str) -> Self {
            let folder = std::env::temp_dir().join(format!("jetgate-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&folder);
            Self(folder)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Locks a key with a password. Returns the file with that.
    pub fn lock(key: &Path, locked: &Path) -> PathBuf {
        let mut openssl = std::process::Command::new("openssl");
        openssl.args(["pkcs8", "-topk8", "-v2", "aes-256-cbc", "-passout", "pass:secret", "-in"]).arg(key).arg("-out").arg(locked);
        assert!(openssl.status().expect("openssl is needed for this test").success());
        let password = locked.with_extension("password");
        fs::write(&password, "secret\n").unwrap();
        password
    }

    pub fn issued(name: &str, now: u64) -> Issued {
        let key = Key::new().unwrap();
        Issued { chain: vec![key.sign_itself(name, &[], now).unwrap()], key: PrivatePkcs8KeyDer::from(key.pkcs8).into() }
    }

    #[test]
    fn what_is_saved_is_found_again() {
        let folder = Folder::new("store");
        assert!(load(&folder.0, "a").unwrap().is_none());
        let (first, second) = (issued("example.com", 1_800_000_000), issued("example.com", 1_900_000_000));
        save(&folder.0, "a", &first).unwrap();
        save(&folder.0, "a", &second).unwrap();
        let (certificate, found) = load(&folder.0, "a").unwrap().unwrap();
        assert!(found.key == second.key && found.chain == second.chain && certificate.names == ["example.com"]);
        let mode = |path: &str| fs::metadata(folder.0.join(path)).unwrap().permissions().mode() & 0o777;
        assert_eq!([mode(""), mode("a"), mode("a/key.pem"), mode("a/chain.pem")], [0o700, 0o700, 0o600, 0o600]);
        let key = account(&folder.0, "https://a.example/dir").unwrap();
        assert!(account(&folder.0, "https://a.example/dir").unwrap() == key && mode("account-a.example-dir.key") == 0o600);
    }

    #[test]
    fn a_stop_in_the_middle_loses_nothing() {
        let folder = Folder::new("stop");
        let (first, second) = (issued("example.com", 1_800_000_000), issued("example.com", 1_900_000_000));
        save(&folder.0, "b", &second).unwrap();
        let chain = fs::read(folder.0.join("b/chain.pem")).unwrap();
        save(&folder.0, "a", &first).unwrap();
        fs::write(folder.0.join("a/chain.pem.new"), chain).unwrap();
        assert!(load(&folder.0, "a").unwrap().unwrap().1.key == first.key);
        fs::copy(folder.0.join("b/key.pem"), folder.0.join("a/key.pem")).unwrap();
        assert!(load(&folder.0, "a").unwrap().unwrap().1.key == second.key);
        // A key that belongs to neither, half a file and no file.
        fs::remove_file(folder.0.join("a/chain.pem.new")).unwrap();
        assert!(load(&folder.0, "a").err().unwrap().contains("is broken"));
        fs::write(folder.0.join("b/chain.pem"), "-----BEGIN CERTIFICATE-----\nMII").unwrap();
        assert!(load(&folder.0, "b").is_err());
        fs::remove_file(folder.0.join("b/key.pem")).unwrap();
        assert!(load(&folder.0, "b").is_err());
    }

    #[test]
    fn tries_are_found_again_unless_they_are_damaged() {
        let folder = Folder::new("tries");
        let names = vec!["a.example".to_string(), "b.example".to_string()];
        let why = "\"b.example\" has no address.\nIs it in DNS? \u{e9}".to_string();
        let tries = Tries { failures: 3, last: 1_800_000_000, next: 1_800_001_800, ask: 7, names, why };
        assert_eq!(load_tries(&folder.0, "a"), None);
        save_tries(&folder.0, "a", &Tries::default()).unwrap();
        save_tries(&folder.0, "a", &tries).unwrap();
        assert_eq!(load_tries(&folder.0, "a").as_ref(), Some(&tries));
        // They are no certificate.
        assert!(load(&folder.0, "a").unwrap().is_none());
        let path = folder.0.join("a/tries.json");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!new(&path).exists());
        let text = fs::read_to_string(&path).unwrap();
        for end in 0..text.len() - 2 {
            fs::write(&path, &text.as_bytes()[..end]).unwrap();
            assert_eq!(load_tries(&folder.0, "a"), None, "{end}");
        }
        for damaged in [text.replace("3", "\"3\""), text.replace("last", "lost"), text.replace("[\"a.example\"", "[null")] {
            assert!(damaged != text && Value::read(damaged.as_bytes()).is_some());
            fs::write(&path, damaged).unwrap();
            assert_eq!(load_tries(&folder.0, "a"), None);
        }
    }

    #[test]
    fn entries_differ_when_the_order_would() {
        let names = ["*.example.com".to_string(), "../x".to_string()];
        let one = entry(&names, "https://a/dir", None);
        assert!(one.starts_with("-.example.com-") && one == entry(&names, "https://a/dir", None));
        let turned = [names[1].clone(), names[0].clone()];
        assert_eq!(entry(&turned, "https://a/dir", None).rsplit_once("x-").unwrap().1, one.strip_prefix("-.example.com-").unwrap());
        assert!(!entry(&turned, "https://a/dir", None).contains('/'));
        assert_ne!(entry(&names, "https://b/dir", None), one);
        assert_ne!(entry(&names, "https://a/dir", Some("shortlived")), one);
    }
}
