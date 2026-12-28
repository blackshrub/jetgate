//! `jetgate check` opens the sockets of the applications as the user that the server becomes, and says what is in the way.
mod common;

use common::has;
use std::{
    env, fs,
    os::unix::{
        fs::{PermissionsExt, chown},
        net::UnixListener,
    },
    process::{self, Command},
};

#[test]
fn a_check_says_which_sockets_the_server_may_not_open() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipped: only root can try a socket as another user");
        return;
    }
    // Everybody has to be able to get here, so it is not the folder of the build.
    let folder = env::temp_dir().join(format!("jetgate-sockets-{}", process::id()));
    fs::create_dir_all(folder.join("private")).unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
    // The group 1 is "daemon", which "nobody" does not belong to.
    let all =
        [("open", 0o666, 0), ("own", 0o600, 0), ("root", 0o660, 0), ("shared", 0o660, 1), ("private/open", 0o666, 0), ("left", 0o666, 0)];
    let mut listeners: Vec<_> = all
        .iter()
        .map(|&(name, mode, group)| {
            let path = folder.join(name);
            let listener = UnixListener::bind(&path).unwrap();
            chown(&path, None, Some(group)).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            listener
        })
        .collect();
    fs::set_permissions(folder.join("private"), fs::Permissions::from_mode(0o700)).unwrap();
    // The file of the last one stays, and nobody listens there any more.
    listeners.pop();

    let place = folder.display();
    let apps = ["open", "own", "shared", "private/open", "left", "missing"].map(|name| format!("unix:{place}/{name}")).join(", ");
    let php = format!("http://php.example.org {{\n    files {place}\n    php unix:{place}/root\n}}\n");
    let text = format!("user nobody\nhttp://example.org {{\n    rules off\n    app {apps}\n}}\n{php}");
    fs::write(folder.join("jetgate.conf"), text).unwrap();
    let check = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_jetgate")).args(args).current_dir(&folder).output().unwrap();
    let output = check(&["check", "."]);
    let out = String::from_utf8(output.stdout).unwrap();
    println!("{out}");
    assert_eq!(output.status.code(), Some(0), "{out}");
    has(
        &out,
        &[
            &format!("unix:{place}/own: the server runs as the user nobody, who may not open this socket (rw------- root root)."),
            &format!("unix:{place}/root: the server runs as the user nobody, who may not open this socket (rw-rw---- root root)."),
            "nobody\" in the file of its pool",
            &format!("unix:{place}/shared: the server runs as the user nobody, who may not open this socket (rw-rw---- root daemon)."),
            "Type: usermod --append --groups daemon nobody && jetgate restart",
            &format!(
                "unix:{place}/private/open: the server runs as the user nobody, who may not enter {place}/private (rwx------ root root)."
            ),
            &format!("chmod o+x {place}/private"),
            &format!("unix:{place}/left: nobody listens there."),
            &format!("unix:{place}/missing: there is no such socket."),
        ],
    );
    assert!(!out.contains(&format!("{place}/open:")), "{out}");
    assert!(!out.contains(":0:"), "a note without a line names one: {out}");
    // The group of root would give far more than a socket.
    assert!(!out.contains("--groups root"), "{out}");
    fs::remove_dir_all(&folder).unwrap();
}
