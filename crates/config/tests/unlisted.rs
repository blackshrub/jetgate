//! Checks that a folder which cannot be listed is said: files may be missing then that keep somebody out.
mod common;

use common::place;
use config::report::check;
use std::{
    fs,
    os::unix::fs::{MetadataExt, lchown, symlink},
    process::Command,
    thread,
    time::Duration,
};

#[test]
fn a_folder_that_cannot_be_listed_is_named() {
    let folder = place("unlisted");
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).unwrap();
    symlink("loop", folder.join("loop")).unwrap();
    // No file can have such a name, and whoever makes a link to it shall not keep the others from starting either.
    symlink("x".repeat(300), folder.join("long")).unwrap();
    // The system opens this folder of a process that has ended, and then cannot list it, as with a broken disk.
    let mut ended = Command::new("true").spawn().unwrap();
    let broken = format!("/proc/{}/net", ended.id());
    let is_broken = || fs::read_dir(&broken).map_or(true, |mut all| all.any(|one| one.is_err()));
    assert!(
        (0..2000).any(|_| is_broken() || {
            thread::sleep(Duration::from_millis(5));
            false
        }),
        "{broken} can be listed"
    );
    fs::create_dir_all(folder.join("homes/bob")).unwrap();
    let link = folder.join("homes/bob/sites");
    let other = fs::metadata(&folder).unwrap().uid() + 1;
    let own = "example.com {\nrespond 200 here\n}\n";
    let server = "http {\nserver {\nlisten 80;\nserver_name example.com;\nreturn 200 here;\n}\ninclude PLACE/*.conf;\n}\n";
    for (name, text) in [
        ("jetgate.conf", format!("include PLACE/*.conf\n{own}")),
        ("nginx.conf", server.to_owned()),
        ("httpd.conf", "ServerRoot HERE\nListen 80\nServerName example.com\nDocumentRoot HERE\n<Directory HERE>\nRequire all granted\n</Directory>\nIncludeOptional PLACE/*.conf\n".to_owned()),
        ("Caddyfile", "import PLACE/*.conf\nexample.com {\nrespond here\n}\n".to_owned()),
    ] {
        let file = folder.join(name);
        let report = |place: &str| {
            fs::write(&file, text.replace("PLACE", place).replace("HERE", &folder.display().to_string())).unwrap();
            let checked = check(&file);
            (checked.problems.len(), checked.report(&file, true))
        };
        let (wrong, said) = report(&broken);
        // Apache looks beside the main file and above it, so it may say it for both.
        assert!(wrong > 0 && said.contains("cannot list the files in") && said.contains("ls -la"), "{name}: {said}");
        // One of many people who shall not keep the others from starting.
        for link in ["loop", "long"] {
            let (wrong, said) = report(link);
            assert!(wrong == 0 && said.contains("cannot list the files in"), "{name}, {link}: {said}");
        }
        // What a star finds may belong to one of these people, and then it is theirs to repair.
        let _ = fs::remove_file(&link);
        symlink(&broken, &link).unwrap();
        for owner in [None, Some(other)] {
            // Only root can give it away, and only to somebody whom this machine knows.
            if owner.is_some() && lchown(&link, owner, None).is_err() {
                continue;
            }
            let (wrong, said) = report("homes/*/sites");
            assert!((wrong > 0) == owner.is_none() && said.contains("cannot list the files in"), "{name}, {owner:?}: {said}");
        }
        let (wrong, said) = report("nothing");
        assert!(wrong == 0 && !said.contains("cannot list"), "{name}: {said}");
    }
    let file = folder.join("haproxy.cfg");
    let text = "defaults\n  mode http\nfrontend web\n  bind :443 ssl crt PLACE\n  http-request return status 200\n";
    fs::write(&file, text.replace("PLACE", &broken)).unwrap();
    let said = check(&file).report(&file, true);
    assert!(said.contains("cannot list the certificates in"), "{said}");
    ended.wait().unwrap();
    fs::remove_dir_all(&folder).unwrap();
}
