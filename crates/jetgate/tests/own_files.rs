//! Checks that no visitor gets the files that the configuration comes from.
mod common;

use common::*;
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{self, Child, Command},
    sync::atomic::{AtomicU32, Ordering},
    thread::sleep,
    time::{Duration, Instant},
};

const PROGRAM: &str = env!("CARGO_BIN_EXE_jetgate");

/// An address that nobody else uses.
fn free() -> SocketAddr {
    static COUNT: AtomicU32 = AtomicU32::new(1);
    let [.., high, low] = process::id().to_be_bytes();
    SocketAddr::from(([127, high | 128, low, COUNT.fetch_add(1, Ordering::Relaxed) as u8], 8080))
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(file: &Path, address: SocketAddr) -> Running {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let state = folder.join(format!("own-state-{}", address.ip()));
    let said = folder.join(format!("own-said-{}", address.ip()));
    let process = Command::new(PROGRAM).env("JETGATE_STATE", state).arg(file).stderr(fs::File::create(&said).unwrap()).spawn().unwrap();
    let (running, begin) = (Running(process), Instant::now());
    while TcpStream::connect(address).is_err() {
        assert!(begin.elapsed() < Duration::from_secs(20), "{}", fs::read_to_string(&said).unwrap());
        sleep(Duration::from_millis(20));
    }
    running
}

fn ask(address: SocketAddr, method: &str, path: &str, more: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(address).unwrap();
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{more}Connection: close\r\n\r\n").unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).unwrap();
    let answer = String::from_utf8_lossy(&answer).into_owned();
    (answer[9..12].parse().unwrap(), answer)
}

/// A folder with a page, and with the Caddyfile that serves it.
fn site(name: &str, address: SocketAddr) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("own-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    let site = folder.join("site");
    fs::create_dir_all(site.join("parts")).unwrap();
    fs::write(site.join("page.txt"), "A page").unwrap();
    fs::write(site.join("parts/extra.txt"), "header X-Extra on\n").unwrap();
    symlink("Caddyfile", site.join("link.txt")).unwrap();
    let (ip, port, root) = (address.ip(), address.port(), site.display());
    let text = format!(
        ":{port} {{\n\tbind {ip}\n\troot * {root}\n\timport parts/*.txt\n\thandle_path /static/* {{\n\t\troot * {root}\n\t\tfile_server browse\n\t}}\n\
         \tfile_server browse\n}}\n"
    );
    fs::write(site.join("Caddyfile"), text).unwrap();
    site
}

#[test]
fn a_caddyfile_in_the_folder_of_the_site_stays_closed() {
    let address = free();
    let site = site("caddy", address);
    let _running = start(&site.join("Caddyfile"), address);
    assert_eq!(ask(address, "GET", "/page.txt", "").0, 200);
    let own = ["/Caddyfile", "/%43addyfile", "/parts/extra.txt", "/link.txt", "/static/Caddyfile", "/static/parts/extra.txt"];
    let open: Vec<_> = own.iter().filter(|path| ask(address, "GET", path, "").0 != 404).collect();
    assert!(open.is_empty(), "{open:?}");
    let (status, list) = ask(address, "GET", "/", "");
    assert!(status == 200 && list.contains("page.txt") && !list.contains("Caddyfile") && !list.contains("link.txt"), "{list}");
    // An editor puts a new file in its place.
    fs::write(site.join("new"), fs::read(site.join("Caddyfile")).unwrap()).unwrap();
    assert_eq!(ask(address, "GET", "/new", "").0, 200);
    fs::rename(site.join("new"), site.join("Caddyfile")).unwrap();
    // Each place is looked at again after a second, and not all of them at the same moment.
    let begin = Instant::now();
    while begin.elapsed() < Duration::from_millis(2500) {
        assert_eq!((ask(address, "GET", "/page.txt", "").0, ask(address, "GET", "/Caddyfile", "").0), (200, 404), "{:?}", begin.elapsed());
        sleep(Duration::from_millis(30));
    }
    fs::remove_dir_all(site.parent().unwrap()).unwrap();
}

#[test]
fn the_files_of_before_stay_closed_after_convert() {
    let address = free();
    let site = site("convert", address);
    let made = Command::new(PROGRAM).arg("convert").arg(site.join("Caddyfile")).output().unwrap();
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    let new = site.with_file_name("jetgate.conf");
    fs::write(&new, &made.stdout).unwrap();
    let _running = start(&new, address);
    assert_eq!((ask(address, "GET", "/page.txt", "").0, ask(address, "GET", "/static/page.txt", "").0), (200, 200));
    let own = ["/Caddyfile", "/%43addyfile", "/parts/extra.txt", "/static/Caddyfile", "/static/parts/extra.txt"];
    let open: Vec<_> = own.iter().filter(|path| ask(address, "GET", path, "").0 != 404).collect();
    assert!(open.is_empty(), "{open:?}\n{}", String::from_utf8_lossy(&made.stdout));
    let list = ask(address, "GET", "/static/", "").1;
    assert!(list.contains("page.txt") && !list.contains("Caddyfile"), "{list}");
    fs::remove_dir_all(site.parent().unwrap()).unwrap();
}

#[test]
fn a_drive_cannot_touch_the_files_of_the_configuration() {
    let config = "localhost {\nlisten 127.0.0.1:0\nrules off\n/files/* {\nfiles .\nallow all\nwebdav on\nguard-files off\n}\n}\ninclude parts/*.txt sites/*/site.conf\n";
    let files = [
        ("parts/extra.txt", "# Nothing\n"),
        ("parts/page.html", "A page"),
        ("page.txt", "A page"),
        ("ready/site.conf", "# Nothing\n"),
        ("sites/page.txt", "A page"),
    ];
    let server = Server::with(config, &files);
    let (address, before) = (server.address, fs::read(server.folder.join("jetgate.conf")).unwrap());
    // The server has the rights to change all of it.
    for folder in ["", "parts", "ready", "sites"].map(|name| server.folder.join(name)) {
        fs::set_permissions(folder, fs::Permissions::from_mode(0o777)).unwrap();
    }
    for path in ["/files/jetgate.conf", "/files/parts/extra.txt"] {
        assert_eq!(ask(address, "GET", path, "").0, 404, "{path}");
        assert_eq!(ask(address, "PROPFIND", path, "Depth: 0\r\n").0, 404, "{path}");
        assert_eq!(ask(address, "DELETE", path, "").0, 404, "{path}");
        assert_eq!(ask(address, "COPY", path, "Destination: /files/copy.txt\r\n").0, 404, "{path}");
        assert_eq!(ask(address, "MOVE", path, "Destination: /files/copy.txt\r\n").0, 404, "{path}");
        assert_eq!(ask(address, "PUT", path, "Content-Length: 0\r\n").0, 403, "{path}");
        assert_eq!(ask(address, "COPY", "/files/page.txt", &format!("Destination: {path}\r\n")).0, 403, "{path}");
    }
    assert_eq!(ask(address, "DELETE", "/files/parts/", "").0, 403);
    assert_eq!(ask(address, "MOVE", "/files/parts/", "Destination: /files/other/\r\n").0, 403);
    assert_eq!(ask(address, "COPY", "/files/parts/", "Destination: /files/other/\r\n").0, 201);
    assert_eq!(ask(address, "GET", "/files/other/page.html", "").0, 200);
    assert_eq!(ask(address, "GET", "/files/other/extra.txt", "").0, 404);
    // What an "include" with a star would read the next time.
    assert_eq!(ask(address, "PUT", "/files/parts/new.txt", "Content-Length: 0\r\n").0, 403);
    assert_eq!(ask(address, "COPY", "/files/page.txt", "Destination: /files/parts/new.txt\r\n").0, 403);
    assert_eq!(ask(address, "PUT", "/files/parts/new.html", "Content-Length: 0\r\n").0, 201);
    for method in ["COPY", "MOVE"] {
        assert_eq!(ask(address, method, "/files/ready/", "Destination: /files/sites/new/\r\n").0, 403, "{method}");
    }
    assert_eq!(ask(address, "COPY", "/files/other/", "Destination: /files/sites/new/\r\n").0, 201);
    assert_eq!(ask(address, "PUT", "/files/sites/new/site.conf", "Content-Length: 0\r\n").0, 403);
    assert_eq!(ask(address, "PUT", "/files/sites/new/page.txt", "Content-Length: 0\r\n").0, 201);
    let list = ask(address, "PROPFIND", "/files/", "Depth: 1\r\n").1;
    assert!(list.contains("page.txt") && !list.contains("jetgate.conf"), "{list}");
    assert_eq!(fs::read(server.folder.join("jetgate.conf")).unwrap(), before);
    assert!(server.folder.join("parts/extra.txt").exists());
}
