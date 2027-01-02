//! Checks what the command line says, where it says it, and how it ends.
#[allow(dead_code, reason = "only the test of the build script runs here")]
#[path = "../build.rs"]
mod build;
mod common;

use common::{Application, Server, authority::signed_between, has, parts};
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{self, Command, Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

#[test]
fn cargo_watches_just_the_file_even_when_its_name_is_not_utf8() {
    use std::os::unix::ffi::OsStrExt;

    let folder = Folder::with(&[]);
    let watch = |name: &[u8]| {
        let file = folder.0.join(std::ffi::OsStr::from_bytes(name));
        fs::write(&file, name).unwrap();
        let link = build::tracked(&folder.0, 0, file.as_os_str().as_bytes()).unwrap();
        assert_eq!(fs::read(&link).unwrap(), name);
        link
    };
    let first = watch(b"\xf1");
    assert_eq!(watch(b"\xf1"), first);
    assert_eq!(watch(b"one\ntwo"), first);
}

const GOOD: &str = "http://example.org {\n    rules off\n    respond 200 hello\n}\n";

const NGINX: &str = "events {}\nhttp {\n    include more/*.conf;\n    access_log logs/access.log;\n}\n";
const MORE: &str = "server {\n    listen 127.0.0.1:0;\n    server_name example.org;\n    return 204;\n}\n";

/// A folder of its own, which is gone after the test.
struct Folder(PathBuf);

impl Folder {
    fn with(files: &[(&str, &str)]) -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let name = format!("commands-{}-{}", process::id(), COUNT.fetch_add(1, Ordering::Relaxed));
        let folder = Self(Path::new(env!("CARGO_TARGET_TMPDIR")).join(name));
        fs::create_dir_all(&folder.0).unwrap();
        for (name, text) in files {
            let file = folder.0.join(name);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, text).unwrap();
        }
        folder
    }

    /// Runs jetgate in here: how it ends, its output and its errors.
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        self.run_as(env!("CARGO_BIN_EXE_jetgate"), args)
    }

    fn run_as(&self, program: &str, args: &[&str]) -> (i32, String, String) {
        let Output { status, stdout, stderr } = Command::new(program).args(args).current_dir(&self.0).output().unwrap();
        (status.code().unwrap(), String::from_utf8(stdout).unwrap(), String::from_utf8(stderr).unwrap())
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Reads one value of JSON and returns what follows it.
fn json(text: &str) -> &str {
    let text = text.trim_start();
    let end = match text.chars().next().unwrap() {
        '{' => '}',
        '[' => ']',
        '"' => {
            let mut chars = text.char_indices().skip(1);
            while let Some((at, c)) = chars.next() {
                match c {
                    '"' => return &text[at + 1..],
                    '\\' => assert!("\"\\/bfnrtu".contains(chars.next().unwrap().1), "{text}"),
                    c => assert!(c >= ' ', "{text}"),
                }
            }
            panic!("a text without an end: {text}");
        }
        _ => {
            let end = text.find([',', '}', ']', '\n']).unwrap_or(text.len());
            assert!(matches!(&text[..end], "true" | "false" | "null") || text[..end].parse::<f64>().is_ok(), "{text}");
            return &text[end..];
        }
    };
    let mut rest = text[1..].trim_start();
    while !rest.starts_with(end) {
        if end == '}' {
            assert!(rest.starts_with('"'), "{rest}");
            rest = json(rest).trim_start().strip_prefix(':').unwrap();
        }
        rest = json(rest).trim_start();
        rest =
            rest.strip_prefix(',').map_or(rest, |rest| rest.trim_start().strip_prefix(end).map_or(rest, |_| panic!("a comma at the end")));
        assert!(rest.starts_with(end) || !rest.is_empty(), "{text}");
    }
    &rest[1..]
}

#[test]
fn switching_reads_each_relative_file_from_the_callers_folder() {
    let other = GOOD.replace("example.org", "other.test");
    let folder = Folder::with(&[("first/jetgate.conf", GOOD), ("second/jetgate.conf", &other)]);
    for (one, two) in [("first", "second"), ("second", "first")] {
        let (code, out, errors) = folder.run(&[
            "switch",
            "--json",
            &format!("{one}/jetgate.conf"),
            &format!("{two}/jetgate.conf"),
            &format!("./{one}/jetgate.conf"),
        ]);
        // SAFETY: this call only reads the effective user ID.
        if unsafe { libc::geteuid() } != 0 {
            assert_ne!(code, 0);
            has(&errors, &["needs root"]);
            continue;
        }
        assert_eq!(code, 0, "{errors}");
        assert!(json(&out).trim().is_empty(), "{out}");
        assert_eq!(out.matches("\"can_move\":true").count(), 2, "{out}");
        has(&out, &["example.org", "other.test"]);
    }
}

#[test]
fn a_site_is_tried_beside_its_server() {
    let origin = common::origin::Origin::new(|head, _, stream| match common::origin::target(head) {
        "/" => common::origin::reply(
            stream,
            200,
            "Content-Type: text/html\r\nX-Own: 1\r\n",
            b"<a href=\"/more\">more</a><a href=\"/logout\">bye</a>",
        ),
        _ => common::origin::reply(stream, 200, "Content-Type: text/plain\r\n", b"more"),
    });
    // SAFETY: this call only reads the effective user ID.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    // What answers now is the application itself, and jetgate would stand in front of it.
    let port = origin.address.port();
    let site = |lines: &str| format!("http://example.org:{port} {{\n    rules off\n    app {}\n{lines}}}\n", origin.address);
    let folder = Folder::with(&[("same.conf", &site("")), ("other.conf", &site("    header X-New 1\n"))]);
    let (code, out, errors) = folder.run(&["try", "--json", "./same.conf"]);
    assert_eq!((code, &*errors), (0, ""), "{out}");
    has(&out, &["\"result\":\"same\"", "example.org", "/more\"", "/jetgate-try/not-there"]);
    assert!(json(&out).trim().is_empty() && !out.contains("logout"), "{out}");
    let (code, out, _) = folder.run(&["try", "./other.conf"]);
    assert_eq!(code, 1, "{out}");
    has(&out, &["different at 3 of 3 addresses", "the header x-new is new: 1", "Nothing was changed, all sites stay with "]);
    let (code, out, _) = folder.run(&["try", "--json", "./missing.conf", "./same.conf"]);
    assert_eq!(code, 1, "{out}");
    assert!(json(&out).trim().is_empty(), "{out}");
    has(&out, &["missing.conf", "\"why\":\"", "\"sites\":[]", "\"result\":\"same\""]);
    let (code, out, _) = folder.run(&["try", "./same.conf", "./missing.conf"]);
    assert_eq!(code, 1, "{out}");
    has(&out, &["missing.conf", "cannot compare", "Move what is the same: jetgate switch example.org"]);
    assert!(!out.contains("Move them:"), "{out}");
    let (code, out, errors) = folder.run(&["try", "./same.conf", "nobody.test"]);
    assert_ne!(code, 0, "{out}");
    has(&errors, &["No server here has a site with the name nobody.test"]);
}

#[test]
fn a_comparison_needs_at_least_one_site() {
    let folder = Folder::with(&[("empty.conf", "# No sites here.\n")]);
    for file in ["./missing.conf", "./empty.conf"] {
        let (code, out, errors) = folder.run(&["try", "--json", file]);
        // SAFETY: this call only reads the effective user ID.
        if unsafe { libc::geteuid() } != 0 {
            assert_ne!(code, 0);
            has(&errors, &["needs root"]);
            continue;
        }
        assert_eq!((code, &*errors), (1, ""), "{out}");
        assert!(json(&out).trim().is_empty(), "{out}");
        has(&out, &[&file[2..], "\"why\":\"", "\"sites\":[]"]);
    }
}

#[test]
fn a_good_configuration_is_fine() {
    let folder = Folder::with(&[("jetgate.conf", GOOD)]);
    for args in [&["check"][..], &["check", "jetgate.conf"], &["check", "-c", "jetgate.conf"]] {
        let args = if args.len() == 1 { &["check", "."][..] } else { args };
        let (end, out, errors) = folder.run(args);
        assert_eq!((end, &*errors), (0, ""), "{out}");
        has(&out, &["is valid: 1 site in 1 file", "example.org", "answers 200"]);
    }
    let (end, out, errors) = folder.run(&["-t", "-p", folder.0.to_str().unwrap(), "-c", "jetgate.conf"]);
    assert_eq!((end, &*out), (0, ""));
    has(&errors, &["syntax is ok", "test is successful"]);
    for args in [&["-tq", "."][..], &["check", "-q", "."], &["check", ".", "-q"]] {
        assert_eq!(folder.run(args), (0, String::new(), String::new()));
    }
    let (end, out, errors) = folder.run(&["-Tq", "."]);
    assert_eq!((end, &*errors), (0, ""));
    has(&out, &["# configuration file", GOOD]);
    assert_eq!(folder.run(&["check", "-q", "--json", "."]), folder.run(&["check", "--json", "."]));
}

#[test]
fn a_file_named_check_does_not_speak_up_during_a_quiet_or_json_check() {
    let folder = Folder::with(&[("check", GOOD), ("bad.conf", "bad-setting\n")]);
    let (end, _, warning) = folder.run(&["check", "check"]);
    assert_eq!(end, 0);
    has(&warning, &["There is also a file or folder named check"]);
    assert_eq!(folder.run(&["check", "check", "-q"]), (0, String::new(), String::new()));
    for path in ["check", "bad.conf"] {
        let by_option = folder.run(&["-t", "--json", "-c", path]);
        assert_eq!(by_option.2, "");
        assert_eq!(folder.run(&["check", "--json", path]), by_option);
        assert_eq!(folder.run(&["check", "-q", "--json", path]), by_option);
    }
    let (end, report, errors) = folder.run(&["check", "-q", "bad.conf"]);
    assert_eq!((end, &*errors), (1, ""));
    has(&report, &["bad.conf:1:1", "bad-setting"]);
}

#[test]
fn an_option_keeps_a_file_or_topic_named_like_the_command() {
    let folder = Folder::with(&[("conf/nginx.conf", GOOD), ("check", "bad-setting\n")]);
    for flag in ["-t", "-T"] {
        let (end, _, errors) = folder.run(&["check", "check", flag, "-p", "."]);
        assert_eq!(end, 1, "{errors}");
        has(&errors, &["check:1:1", "bad-setting"]);
    }
    let (end, out, _) = folder.run(&["help", "help", "--help"]);
    assert_eq!(end, 0);
    assert_eq!(out, folder.run(&["help", "help"]).1);
}

#[test]
fn a_mistake_is_shown_with_its_line_and_the_cure() {
    let folder = Folder::with(&[("jetgate.conf", "http://example.org {\n    rules off\n    fils /var/www/shop\n}\n")]);
    let wanted = ["jetgate.conf:3:5: ", "3 |     fils /var/www/shop", "files /var/www/shop", "1 mistake in 1 file"];
    let (end, out, _) = folder.run(&["check", "."]);
    assert_eq!(end, 1);
    has(&out, &wanted);
    assert_eq!(folder.run(&["check", "-q", "."]), (end, out, String::new()));
    // A start says the same.
    for args in [&["."][..], &["-tq", "."]] {
        let (end, out, errors) = folder.run(args);
        assert_eq!((end, &*out), (1, ""));
        has(&errors, &wanted);
    }
    let (end, out, _) = folder.run(&["check", "--json", "."]);
    assert_eq!(end, 1);
    assert_eq!(json(&out).trim(), "", "{out}");
    has(&out, &["\"fine\":false", "\"line\":3", "\"column\":5", "fils"]);
}

#[test]
fn no_message_repeats_a_password() {
    let hash = "$2y$10$5/hQQKJsL3Gkz1BfJ8lH6eJqzB1o2dW3k9uT7cXvY0aZrE4sNmPiW";
    for (line, secrets) in [
        (format!("login \"Members\" {{ usr alice {hash} }}"), vec![hash]),
        ("login \"Members\" { user alice hunter2 }".to_owned(), vec!["hunter2"]),
        ("app-headr Authorization \"Basic YWxhZGRpbjpvcGVu\"".to_owned(), vec!["YWxhZGRpbjpvcGVu"]),
        ("tokn a-key-of-somebody".to_owned(), vec!["a-key-of-somebody"]),
        ("app http://shop:hunter2@127.0.0.1:x".to_owned(), vec!["hunter2"]),
    ] {
        let folder = Folder::with(&[("jetgate.conf", &format!("http://example.org {{\n    {line}\n}}\n"))]);
        for args in [&["check", "."][..], &["check", "--json", "."], &["."], &["-t", "."]] {
            let (end, out, errors) = folder.run(args);
            assert_eq!(end, 1, "{line}: {out}{errors}");
            let said = out + &errors;
            assert!(secrets.iter().all(|secret| !said.contains(secret)), "{args:?} repeats it: {said}");
            has(&said, &["jetgate.conf"]);
        }
        has(&folder.run(&["check", "."]).1, &["jetgate.conf:2:", "2 | ", "****"]);
    }
}

#[test]
fn a_check_finds_what_only_the_start_would() {
    let site = "http://example.org https://example.org {\n    rules off\n    certificate no.pem no.key\n    respond 200\n}\n";
    let folder = Folder::with(&[("jetgate.conf", site)]);
    let (end, out, _) = folder.run(&["check", "."]);
    assert_eq!(end, 1, "{out}");
    has(&out, &["jetgate.conf:3:", "certificate no.pem no.key", "no.pem does not exist", "Correct the path", "1 mistake in 1 file"]);
    let (end, json_out, _) = folder.run(&["check", "--json", "."]);
    assert_eq!((end, json(&json_out).trim()), (1, ""));
    has(&json_out, &["\"line\":3", "no.pem"]);
    let (end, _, errors) = folder.run(&["."]);
    assert_eq!((end, errors), (1, out));

    let folder =
        Folder::with(&[("jetgate.conf", "http://example.org {\n    rules own.conf\n    respond 200\n}\n"), ("own.conf", "SecRule ARGS\n")]);
    let (end, out, _) = folder.run(&["check", "."]);
    assert_eq!(end, 1, "{out}");
    has(&out, &["own.conf", "1 mistake"]);
}

#[test]
fn a_check_tells_about_a_certificate_that_has_ended() {
    let (chain, key) = signed_between("example.org", -20, -10);
    let text = "https://example.org {\n    rules off\n    certificate own.pem own.key\n    respond 200\n}\n";
    let folder = Folder::with(&[("jetgate.conf", text), ("own.pem", &chain), ("own.key", &key)]);
    let (end, out, _) = folder.run(&["check", "."]);
    assert_eq!(end, 0, "{out}");
    has(&out, &["jetgate.conf:3:", "The certificate expired 10 days ago", "Renew it"]);
}

#[test]
fn connections_whose_tls_ends_here_need_no_certificate_from_files() {
    let text = "tls://turn.example.org:8443 {\n    app 127.0.0.1:5349\n}\nhttp://turn.example.org respond 404\n";
    let (end, out, _) = Folder::with(&[("jetgate.conf", text)]).run(&["check", "."]);
    assert_eq!(end, 0, "{out}");
}

#[test]
fn a_folder_can_have_its_main_file_in_conf() {
    let folder = Folder::with(&[
        ("conf/nginx.conf", "events {} http { include site.conf; }"),
        ("conf/site.conf", "server { listen 8080; server_name shop.example.com; return 204; }"),
    ]);
    for command in ["check", "convert"] {
        let (end, out, errors) = folder.run(&[command, "."]);
        assert_eq!(end, 0, "{errors}");
        has(&out, &["shop.example.com"]);
    }

    // A configuration in the folder itself still comes first.
    fs::write(folder.0.join("local.conf"), "http://local.example.com respond 202\n").unwrap();
    let (end, out, errors) = folder.run(&["check", "."]);
    assert_eq!(end, 0, "{errors}");
    has(&out, &["local.example.com"]);
    assert!(!out.contains("shop.example.com"), "{out}");
}

#[test]
fn files_of_nginx_are_read_as_nginx_does() {
    let folder = Folder::with(&[("nginx.conf", NGINX), ("more/site.conf", MORE), ("logs/other.log", "")]);
    let (end, out, errors) = folder.run(&["-t", "-c", "nginx.conf"]);
    assert_eq!((end, &*out), (0, ""), "{errors}");
    has(&errors, &["nginx.conf is valid: 1 site in 2 files", "example.org", "test is successful"]);
    let (end, out, _) = folder.run(&["-T", "-c", "nginx.conf"]);
    assert_eq!(end, 0);
    let [main, more] = ["nginx.conf", "more/site.conf"].map(|name| format!("# configuration file {}:\n", folder.0.join(name).display()));
    has(&out, &[&format!("{main}{NGINX}"), &format!("{more}{MORE}")]);
    assert!(!folder.0.join("logs/access.log").exists(), "a check has created a file");

    fs::remove_dir_all(folder.0.join("logs")).unwrap();
    let (end, _, errors) = folder.run(&["-t", "-c", "nginx.conf"]);
    assert_eq!(end, 1);
    has(&errors, &["logs/access.log cannot be written", "mkdir -p ", "test failed"]);
}

#[test]
fn files_of_another_server_become_one_file_that_says_the_same() {
    let folder = Folder::with(&[("etc/nginx.conf", NGINX), ("etc/more/site.conf", MORE), ("etc/logs/other.log", ""), ("a.conf", GOOD)]);
    let (end, new, errors) = folder.run(&["convert", "etc/nginx.conf"]);
    assert_eq!((end, &*errors), (0, ""));
    // It says where it comes from and what is different, and its paths no longer depend on its folder.
    let place = folder.0.join("etc");
    has(&new, &[&format!("# Converted from {0}/nginx.conf and the files that it includes.\n", place.display())]);
    has(&new, &[&format!("log {}/logs/", place.display())]);
    fs::write(folder.0.join("new.conf"), &new).unwrap();
    let [(old_end, old, _), (end, out, _)] = ["etc/nginx.conf", "new.conf"].map(|file| folder.run(&["check", file]));
    let sites = |out: &str| out.lines().skip(2).take_while(|line| !line.is_empty()).map(str::to_owned).collect::<Vec<_>>();
    assert_eq!((old_end, end, sites(&out)), (0, 0, sites(&old)), "{new}");
    // What is ours already stays, and a mistake is shown as always.
    fs::write(folder.0.join("etc/more/site.conf"), "server { lissten 80; }").unwrap();
    for (file, wanted) in [("a.conf", "a.conf is written in the words of jetgate already."), ("etc/nginx.conf", "1 mistake in 1 file")] {
        let (end, out, errors) = folder.run(&["convert", file]);
        assert_eq!((end, &*out), (1, ""));
        has(&errors, &[wanted]);
    }
}

#[test]
fn lines_from_the_command_line_count_first() {
    let folder = Folder::with(&[
        ("nginx.conf", NGINX),
        ("site.conf", MORE),
        ("more/site.conf", MORE),
        ("logs/other.log", ""),
        ("own/jetgate.conf", GOOD),
    ]);
    let pid = folder.0.join("nginx.pid");
    let lines = format!("daemon off; worker_processes 2; user www-data; pid {}; error_log /dev/stderr info;", pid.display());
    for file in ["nginx.conf", "site.conf"] {
        let (end, _, errors) = folder.run(&["-t", "-g", &lines, "-c", file]);
        assert_eq!(end, 0, "{file}: {errors}");
        assert!(!errors.contains("foreground"), "{errors}");
        let (end, _, errors) = folder.run(&["-t", "-g", "worker_proceses 2;", "-c", file]);
        assert_eq!(end, 1, "{file}: {errors}");
        has(&errors, &["-g:1:1: ", "worker_processes 2;"]);
    }
    has(&folder.run(&["-t", "-g", "daemon on;", "-c", "nginx.conf"]).2, &["-g:1: ", "stays in the foreground"]);
    let (end, out, _) = folder.run(&["check", "-g", "workers 2", "own"]);
    assert_eq!(end, 0, "{out}");
    let (end, out, _) = folder.run(&["check", "-g", "daemon off;", "own"]);
    assert_eq!(end, 1, "{out}");
    has(&out, &["-g:1:1: "]);
}

#[test]
fn it_answers_to_the_name_of_nginx() {
    let folder = Folder::with(&[("nginx.conf", NGINX), ("more/site.conf", MORE), ("logs/other.log", "")]);
    let nginx = folder.0.join("nginx");
    symlink(env!("CARGO_BIN_EXE_jetgate"), &nginx).unwrap();
    let (_, _, errors) = folder.run_as(nginx.to_str().unwrap(), &["-t"]);
    assert!(["/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf"].iter().any(|path| errors.contains(path)), "{errors}");
    // As its image for Docker starts it, as a service of systemd does, and by its own name.
    let nginx = nginx.to_str().unwrap();
    for (program, lines, is_service) in [
        (nginx, "daemon off;", false),
        (nginx, "daemon on; master_process on;", true),
        (env!("CARGO_BIN_EXE_jetgate"), "daemon on; master_process on;", false),
    ] {
        let mut command = Command::new(program);
        command.args(["-g", lines, "-c", "nginx.conf"]).current_dir(&folder.0).env_remove("NOTIFY_SOCKET").stderr(Stdio::piped());
        if is_service {
            command.env("NOTIFY_SOCKET", "@jetgate-test-where-nobody-listens");
        }
        let mut server = command.spawn().unwrap();
        let mut said = String::new();
        for line in BufReader::new(server.stderr.take().unwrap()).lines().map(Result::unwrap) {
            said += &(line + "\n");
            if said.contains("listening on 127.0.0.1:") {
                break;
            }
        }
        assert!(server.try_wait().unwrap().is_none(), "{said}");
        server.kill().unwrap();
        server.wait().unwrap();
        has(&said, &["listening on 127.0.0.1:"]);
        assert_eq!(said.contains("stays in the foreground"), program != nginx, "{said}");
    }
}

/// A server that is nobody's child, and still gone after the test.
struct Background(i32);

impl Drop for Background {
    fn drop(&mut self) {
        // SAFETY: the call takes no pointer.
        unsafe { libc::kill(self.0, libc::SIGKILL) };
    }
}

#[test]
fn called_as_nginx_it_goes_to_the_background() {
    let folder = Folder::with(&[("nginx.conf", NGINX), ("more/site.conf", MORE), ("logs/other.log", "")]);
    let [nginx, number, said] = ["nginx", "server.pid", "said"].map(|name| folder.0.join(name));
    symlink(env!("CARGO_BIN_EXE_jetgate"), &nginx).unwrap();
    let pid = format!("pid {};", number.display());
    // The server goes on writing where its caller did. A pipe would stay open with it.
    let call = || {
        let mut command = Command::new(&nginx);
        command.args(["-g", &pid, "-c", "nginx.conf"]).current_dir(&folder.0).env_remove("NOTIFY_SOCKET");
        let end = command.stderr(File::create(&said).unwrap()).status().unwrap().code();
        (end, fs::read_to_string(&said).unwrap())
    };
    let (end, text) = call();
    assert_eq!(end, Some(0), "{text}");
    let server = Background(fs::read_to_string(&number).unwrap().trim().parse().unwrap());
    let address = text.split("listening on ").nth(1).and_then(|rest| rest.split_whitespace().next()).unwrap();
    let mut visitor = TcpStream::connect(address).unwrap();
    visitor.write_all(b"GET / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n").unwrap();
    let mut answer = String::new();
    visitor.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 204 "), "{answer}");
    // No terminal can end it, and the scripts of a system find it by its name.
    // SAFETY: the call takes no pointer.
    assert_eq!(unsafe { libc::getsid(server.0) }, server.0);
    assert_eq!(fs::read_to_string(format!("/proc/{}/comm", server.0)).unwrap(), "nginx\n");
    drop(server);

    // What keeps it from starting is said before the prompt comes back.
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = other.local_addr().unwrap().to_string();
    fs::write(folder.0.join("more/site.conf"), MORE.replace("127.0.0.1:0", &address)).unwrap();
    let (end, text) = call();
    assert_eq!(end, Some(1), "{text}");
    has(&text, &[&address]);
}

#[test]
fn a_background_server_can_gain_and_lose_an_error_log() {
    let nginx = format!("pid server.pid;\n{NGINX}");
    let folder = Folder::with(&[("nginx.conf", &nginx), ("more/site.conf", MORE), ("logs/access.log", "")]);
    let [program, number, log, errors] = ["nginx", "server.pid", "logs/error.log", "stderr"].map(|name| folder.0.join(name));
    symlink(env!("CARGO_BIN_EXE_jetgate"), &program).unwrap();
    let end = Command::new(&program)
        .args(["-c", "nginx.conf"])
        .current_dir(&folder.0)
        .env_remove("NOTIFY_SOCKET")
        .stderr(File::create(&errors).unwrap())
        .status()
        .unwrap();
    assert!(end.success(), "{:?}", fs::read_to_string(&errors));
    let running = || Background(fs::read_to_string(&number).unwrap().trim().parse().unwrap());
    let _first = running();
    let run = |word| {
        let (end, out, errors) = folder.run(&[word, "nginx.conf"]);
        assert_eq!(end, 0, "{word}: {out}{errors}");
        out
    };
    let changes = |path: &Path| fs::read_to_string(path).unwrap().matches("is in use as it is now").count();
    fs::write(folder.0.join("nginx.conf"), format!("error_log logs/error.log notice;\n{nginx}")).unwrap();
    run("reload");
    assert_eq!((changes(&log), changes(&errors)), (1, 0));
    has(&run("reopen"), &["2 logs were opened again"]);
    run("restart");
    let _second = running();
    fs::write(folder.0.join("nginx.conf"), nginx).unwrap();
    run("reload");
    assert_eq!((changes(&log), changes(&errors)), (1, 1));
    has(&run("reopen"), &["1 log was opened again"]);
}

#[test]
fn in_the_background_its_messages_go_where_nginx_writes_them() {
    let nginx = format!("error_log logs/error.log notice;\npid server.pid;\n{NGINX}");
    let folder = Folder::with(&[("nginx.conf", &nginx), ("more/site.conf", MORE), ("logs/access.log", "")]);
    let [program, number, log] = ["nginx", "server.pid", "logs/error.log"].map(|name| folder.0.join(name));
    symlink(env!("CARGO_BIN_EXE_jetgate"), &program).unwrap();
    // A script such as `said=$(nginx 2>&1)` gets its answer although the server goes on.
    let mut command = Command::new(&program);
    let said = command.args(["-c", "nginx.conf"]).current_dir(&folder.0).env_remove("NOTIFY_SOCKET").output().unwrap();
    assert!(said.status.success(), "{said:?}");
    has(&String::from_utf8(said.stderr).unwrap(), &["listening on "]);
    let process = || fs::read_to_string(&number).unwrap().trim().parse().unwrap();
    let mut servers = vec![Background(process())];
    let run = |args: &[&str]| {
        let (end, out, errors) = folder.run(args);
        assert_eq!(end, 0, "{args:?}: {out}{errors}");
        out
    };
    run(&["reload", "nginx.conf"]);
    has(&fs::read_to_string(&log).unwrap(), &["is in use as it is now"]);
    // It goes on in a new file once the old one was moved away, also as the next server.
    run(&["restart", "nginx.conf"]);
    servers.push(Background(process()));
    fs::rename(&log, folder.0.join("logs/error.1")).unwrap();
    has(&run(&["reopen", "nginx.conf"]), &["2 logs were opened again"]);
    run(&["reload", "nginx.conf"]);
    has(&fs::read_to_string(&log).unwrap(), &["is in use as it is now"]);
    // A script took the original output through a pipe. The file in use still needs rotation after a restart.
    fs::write(folder.0.join("nginx.conf"), format!("pid server.pid;\n{NGINX}")).unwrap();
    has(&run(&["reload", "nginx.conf"]), &["Messages stay in the current log", "Set error_log"]);
    run(&["restart", "nginx.conf"]);
    servers.push(Background(process()));
    fs::rename(&log, folder.0.join("logs/error.2")).unwrap();
    has(&run(&["reopen", "nginx.conf"]), &["2 logs were opened again"]);
    run(&["reload", "nginx.conf"]);
    has(&fs::read_to_string(&log).unwrap(), &["is in use as it is now"]);
    // Messages and requests can go to the same file. Both handles must move, but only one file was opened.
    fs::write(folder.0.join("nginx.conf"), nginx.replace("logs/error.log", "logs/access.log")).unwrap();
    run(&["reload", "nginx.conf"]);
    has(&run(&["reopen", "nginx.conf"]), &["1 log was opened again"]);
    fs::write(folder.0.join("nginx.conf"), format!("pid server.pid;\n{NGINX}")).unwrap();
    has(&run(&["reload", "nginx.conf"]), &["Messages stay in the current log", "Set error_log"]);
}

#[test]
fn a_wrong_command_gets_one_line_that_helps() {
    let folder = Folder::with(&[("chek/jetgate.conf", "nonsense\n"), ("check/a.txt", ""), ("good.conf", GOOD)]);
    for (args, wanted) in [
        (&["chekc"][..], "Did you mean: jetgate check"),
        (&["relaod"], "Did you mean: jetgate reload"),
        (&["website"], "See all with: jetgate help"),
        (&["start"], "jetgate [FILE|FOLDER]"),
        (&["--jsn"], "Did you mean: --json"),
        (&["-x"], "jetgate has no option -x"),
        (&["-c"], "-c needs a file"),
        (&["explain", "http://example.org/", "--from"], "--from 203.0.113.7"),
        (&["words", "--method", "GET"], "This belongs to \"jetgate explain\"."),
        (&["-s", "relod"], "Did you mean: jetgate -s reload"),
        (&["reload", "good.conf", "other.conf"], "good.conf and other.conf"),
        (&["convert"], "Which configuration? For example: jetgate convert /etc/nginx/nginx.conf"),
        (
            &["words", "--json"],
            "\"jetgate words\" does not take --json. This belongs to \"jetgate check\", \"jetgate why\", \"jetgate allow\", \"jetgate top\", \"jetgate apps\", \"jetgate rules\", \"jetgate try\" and \"jetgate switch\".",
        ),
        (&["--force"], "A start does not take --force. This belongs to \"jetgate pause\"."),
        (&["pause", "8004", "--wait", "30"], "A time needs its unit: --wait 30s."),
        (&["pause"], "Which application? See all of them with \"jetgate apps\". For example: jetgate pause 10.0.0.5:8080"),
        (&["-t", "good.conf", "other.conf"], "good.conf and other.conf"),
        (&["version", "good.conf"], "good.conf"),
        (&["help", "chekc"], "Did you mean: jetgate help check"),
    ] {
        let (end, out, errors) = folder.run(args);
        assert_eq!((end, &*out, errors.lines().count()), (2, "", 1), "{args:?}: {errors}");
        has(&errors, &[wanted]);
    }
    // What is there is a path, unless it has the exact name of a command.
    let (end, _, errors) = folder.run(&["chek"]);
    assert_eq!(end, 1);
    has(&errors, &["nonsense"]);
    let (end, out, errors) = folder.run(&["check", "good.conf"]);
    assert_eq!(end, 0);
    has(&out, &["good.conf is valid"]);
    has(&errors, &["jetgate ./check"]);
}

#[test]
fn the_command_lists_every_available_application_profile() {
    let folder = Folder::with(&[("jetgate.conf", GOOD)]);
    let (end, out, errors) = folder.run(&["words", "profile"]);
    assert_eq!((end, &*errors), (0, ""));
    for name in firewall::profiles::names() {
        assert!(out.contains(name), "{name} is missing from {out}");
        assert!(config::report::words(Some(name)).contains("profile wordpress"), "{name}");
    }
}

#[test]
fn it_explains_itself() {
    let folder = Folder::with(&[("jetgate.conf", GOOD)]);
    for (args, wanted) in [
        (&["help"][..], &["check [PATH] [-q] [--all] [--json]", "-c FILE", "reload"][..]),
        // A command that is longer than its column has the explanation below it.
        (&["help"], &["[--force]\n                                  Sends no new requests"]),
        (&["check", "-h"], &["jetgate check [PATH] [-q]", "--json", "even with -q or -T"]),
        (&["help", "reload"], &["workers", "user", "jetgate restart"]),
        (&["help", "restart"], &["workers", "user", "jetgate reload", "requests already in progress"]),
        (&["version"], &[concat!("jetgate ", env!("CARGO_PKG_VERSION"))]),
        (&["words", "certificate"], &["certificate"]),
        (&["values", "{host}"], &["The name that the visitor asked for, in small letters.\n    {host}\n"]),
        (&["values", "header"], &["{header.user-agent}"]),
        (&["explain", "http://example.org/a", "jetgate.conf"], &["example.org/a on port 80", "answers 200"]),
    ] {
        let (end, out, errors) = folder.run(args);
        assert_eq!((end, &*errors), (0, ""), "{args:?}: {out}");
        has(&out, wanted);
    }
    let (end, out, short) = folder.run(&["-v"]);
    assert_eq!((end, &*out, short.lines().count()), (0, "", 1));
    let (_, _, long) = folder.run(&["-V"]);
    has(&long, &[short.trim(), "rustls 0.", "io_uring", "core"]);
}

/// The commands that `jetgate help` lists, each with what may follow, and the options that stand alone.
fn listed(folder: &Folder) -> (Vec<(String, String)>, Vec<String>) {
    let (_, help, _) = folder.run(&["help"]);
    let (commands, options) = help.split_once("The options of nginx").unwrap();
    let names = commands.lines().filter_map(|line| line.strip_prefix("  ")).filter(|line| line.starts_with(|c: char| c.is_lowercase()));
    let takes = |name: &str| {
        let (_, about, _) = folder.run(&["help", name]);
        about.lines().next().unwrap().strip_prefix(&format!("jetgate {name} ")).unwrap().to_owned()
    };
    let names = names.map(|line| line.split(' ').next().unwrap()).map(|name| (name.to_owned(), takes(name)));
    let letters = options.split([' ', '\n', ',', '.']).filter(|word| word.len() == 2 && word.starts_with('-'));
    (names.collect(), letters.chain(["--help", "--version"]).map(str::to_owned).collect())
}

fn options(takes: &str) -> Vec<&str> {
    takes.split([' ', '[', ']']).filter(|word| word.starts_with('-')).collect()
}

#[test]
fn the_manual_page_has_every_command() {
    let page = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/files/jetgate.8")).unwrap();
    let (commands, alone) = listed(&Folder::with(&[]));
    assert!(commands.len() > 20, "{commands:?}");
    for (name, takes) in &commands {
        let start = format!(".It Cm {name}");
        let line = page.lines().find(|line| line.strip_prefix(&start).is_some_and(|rest| rest.is_empty() || rest.starts_with(' ')));
        let line = line.unwrap_or_else(|| panic!("packaging/files/jetgate.8 needs a part \"{start}\""));
        for option in options(takes) {
            assert!(line.contains(&format!("Fl {}", &option[1..])), "packaging/files/jetgate.8 needs {option} here: {line}");
        }
    }
    for option in alone {
        let is_there = page.lines().any(|line| line.starts_with(".It Fl") && line.contains(&format!("Fl {}", &option[1..])));
        assert!(is_there, "packaging/files/jetgate.8 needs {option}");
    }
}

#[test]
fn the_tab_key_offers_every_command_and_option() {
    let folder = Folder::with(&[]);
    let (commands, alone) = listed(&folder);
    for shell in ["bash", "zsh", "fish"] {
        let (end, script, errors) = folder.run(&["completion", shell]);
        assert_eq!((end, &*errors), (0, ""));
        // What the script offers behind this command.
        let offers = |name: &str, what: &str| {
            let start = match shell {
                "fish" => format!("complete -c jetgate -n '__jetgate_is \"{name}\"' "),
                _ => format!("        {}) ", if name.is_empty() { "''" } else { name }),
            };
            let what = match (shell, what.trim_start_matches('-')) {
                ("fish", "files=yes") => "-F".to_owned(),
                ("fish", letter) if letter.len() == 1 => format!("-s {letter}"),
                ("fish", long) if what.starts_with("--") => format!("-l {long}"),
                _ => what.to_owned(),
            };
            let mut lines = script.lines().filter_map(|line| line.strip_prefix(&start));
            assert!(
                lines.any(|line| line.split([' ', '\'', '(', ')']).collect::<Vec<_>>().join(" ").contains(&what)),
                "{shell}: {name} {what}"
            );
        };
        for (name, takes) in &commands {
            assert!(script.contains(&format!("{}{name}", if shell == "fish" { "-a " } else { "" })), "{shell}: {name}");
            options(takes).iter().for_each(|option| offers(name, option));
            offers(name, "--help");
            if takes.contains("PATH") || takes.contains("FILE") || takes.contains("WHAT") {
                offers(name, "files=yes");
            }
        }
        alone.iter().for_each(|option| offers("", option));
        offers("", "files=yes");
    }
    let (end, _, errors) = folder.run(&["completion"]);
    assert_eq!(end, 2);
    has(&errors, &["bash, zsh or fish"]);
}

#[test]
fn bash_completes_what_fits() {
    let folder = Folder::with(&[]);
    let (commands, _) = listed(&folder);
    let (_, script, _) = folder.run(&["completion", "bash"]);
    fs::write(folder.0.join("script"), script).unwrap();
    let offered = |line: &[&str]| {
        const ASK: &str = "source ./script; COMP_WORDS=(\"$@\") COMP_CWORD=$(($# - 1)); _jetgate 2>/dev/null; echo \"${COMPREPLY[*]}\"";
        let (_, out, errors) = folder.run_as("bash", &[&["-c", ASK, "bash", "jetgate"], line].concat());
        assert_eq!(errors, "", "{line:?}");
        out.trim_end().to_owned()
    };
    for (name, takes) in &commands {
        assert_eq!(offered(&[name, "-"]), [options(takes), vec!["--help"]].concat().join(" "), "{name}");
    }
    let names: Vec<_> = commands.iter().map(|(name, _)| &**name).collect();
    for (line, wanted) in [
        (&[""][..], &*names.join(" ")),
        (&["help", ""], &names.join(" ")),
        (&["re"], "reload restart reopen resume"),
        (&["-c", "stop", "ch"], "check changes"),
        (&["-s", "re"], "reload reopen"),
        (&["-h"], "-h"),
        (&["-h", "ch"], "check changes"),
        (&["-t", "--j"], "--json"),
        (&["-T", "--a"], "--all"),
        (&["-tq", "--j"], "--json"),
        (&["-qt", "-c", "demo.conf", "--a"], "--all"),
        (&["-c", "-t", "--v"], "--version"),
        (&["-ctest", "--v"], "--version"),
        (&["rules", ""], "now back off on"),
        (&["switch", ""], "back"),
        (&["rules", "back", "--"], "--json --help"),
        (&["explain", "--from", ""], ""),
        (&["cluster-key", ""], ""),
    ] {
        assert_eq!(offered(line), wanted, "{line:?}");
    }
}

/// Tries a request, written as `METHOD PATH`, with `explain` and then with the running server: the page of the one and the status of the
/// other.
fn both(server: &Server, request: &str, headers: &[&str]) -> (String, u16) {
    let (method, path) = request.split_once(' ').unwrap();
    // The port is 0 in the file, and the system has given the server another one.
    let url = format!("http://example.org:0{path}");
    let mut args = vec!["explain", &url, "jetgate.conf", "--from", "127.0.0.1", "--method", method];
    headers.iter().for_each(|header| args.extend(["--header", header]));
    let Output { status, stdout, stderr } =
        Command::new(env!("CARGO_BIN_EXE_jetgate")).args(args).current_dir(&server.folder).output().unwrap();
    assert!(status.success(), "{request}: {}", String::from_utf8_lossy(&stderr));
    let lines: String = headers.iter().map(|header| format!("{header}\r\n")).collect();
    let answer = server.send(&format!("{method} {path} HTTP/1.1\r\nHost: example.org:0\r\n{lines}Connection: close\r\n\r\n"));
    (String::from_utf8(stdout).unwrap(), parts(&answer).0)
}

#[test]
fn it_explains_what_the_running_server_does() {
    let origin = Application::start();
    let app = format!("app http://{}", origin.address);
    let site = format!(
        "example.org {{
listen 127.0.0.1:0
trust 127.0.0.1 from X-Forwarded-For
rules rules.conf
rewrite ^/old/(.*)$ /new/{{1}} go-on
if {{header.user-agent}} ~* bot {{
respond 410 gone
}}
{app}
/shut/* {{
allow 192.0.2.7
deny all
}}
/open/* {{
allow 127.0.0.1
deny all
}}
/get/* {{
except GET {{ deny all }}
}}
/new/* {{
deny all
}}
/front/* {{
deny 203.0.113.9
}}
/staff/* {{
login ./users \"Staff\"
}}
}}
"
    );
    let rules = "SecRuleEngine On\nSecRule ARGS \"@contains attack\" \"id:17,phase:2,deny,status:403,log,msg:'A bad word'\"\n";
    // The password is hidden-word.
    let users = "bob:$apr1$12345678$rb/fpImftOmgZ04e5SC.K1\n";
    let own = Server::with(&site, &[("rules.conf", rules), ("users", users)]);
    let (chain, key) = signed_between("example.org", -1, 30);
    let secured = "example.org {\nlisten 127.0.0.1:0 tls\ncertificate a.pem a.key\nrespond 200 open\n}\n";
    let secured = Server::with(secured, &[("a.pem", &chain), ("a.key", &key)]);
    let nginx = format!(
        "events {{}}\nhttp {{\nserver {{\nlisten 127.0.0.1:0;\nserver_name example.org;\nlocation /admin {{\nallow 192.0.2.7;\ndeny all;\n\
         proxy_pass http://{};\n}}\n}}\n}}\n",
        origin.address
    );
    let nginx = Server::with(&nginx, &[]);
    for (server, request, headers, wanted) in [
        (&own, "GET /shut/x", &[][..], &["403, refused", "deny all\n", "This address may not come in here."][..]),
        (&own, "GET /open/x", &[], &["goes to app"]),
        (&own, "POST /get/x", &[], &["403, refused", "This address may not send POST here."]),
        (&own, "GET /", &["User-Agent: A Bot"], &["410, "]),
        (&secured, "GET /a?b=c", &[], &[", sent on to https://example.org"]),
        (&own, "GET /old/x", &[], &["403, refused", "/new/*"]),
        (
            &own,
            "GET /front/x",
            &["X-Forwarded-For: 203.0.113.9"],
            &["  visitor   203.0.113.9, named by", "403, refused", "deny 203.0.113.9"],
        ),
        (&own, "GET /?q=attack", &[], &["403, refused", "rule 17 A bad word"]),
        (&own, "GET /staff/x", &[], &["401, "]),
        (&own, "GET /staff/right", &["Authorization: Basic Ym9iOmhpZGRlbi13b3Jk"], &["goes to app"]),
        (&nginx, "GET /admin", &[], &["403, refused", "deny all;"]),
    ] {
        let (page, status) = both(server, request, headers);
        has(&page, wanted);
        let result = page.lines().find_map(|line| line.strip_prefix("  result    ")).unwrap();
        if result.starts_with("goes to app") {
            assert!(origin.saw(request), "{request} has not reached the application: {status}\n{page}");
        } else {
            assert!(result.starts_with(&format!("{status}, ")), "{request}: the server says {status}\n{page}");
        }
    }
}

#[test]
fn explain_keeps_a_query_out_of_the_site_name() {
    let folder = Folder::with(&[("jetgate.conf", "example.org {\n    respond 200 hello\n}\n")]);
    for (url, full) in [
        ("https://example.org?color=blue", "https://example.org/?color=blue"),
        ("example.org#sale", "https://example.org/"),
        ("example.org/cart/1?ref=https://shop.example.org/", "https://example.org/cart/1?ref=https://shop.example.org/"),
    ] {
        for options in [&[][..], &["--method", "GET"][..]] {
            let show = |url| {
                let (end, page, errors) = folder.run(&[&["explain", url, "jetgate.conf"][..], options].concat());
                assert_eq!(end, 0, "{url}: {errors}");
                page
            };
            assert_eq!(show(url), show(full));
        }
    }
}

#[test]
fn a_trial_needs_a_valid_question_and_leaves_nothing_behind() {
    let folder = Folder::with(&[("jetgate.conf", GOOD), ("wrong.conf", "example.org {\nnonsense\n}\n")]);
    let ask = |more: &[&str]| folder.run(&[&["explain"], more].concat());
    let (end, page, _) = ask(&["http://example.org/a", "jetgate.conf", "--method", "head"]);
    assert_eq!(end, 0);
    has(&page, &["example.org/a on port 80\n", "  visitor   192.0.2.1, an example.", "  result    200, "]);
    for (args, wanted) in [
        (&["http://example.org/", "jetgate.conf", "--from", "nobody"][..], "\"nobody\" is not an IP address"),
        (&["http://example.org/", "jetgate.conf", "--header", "nonsense"], "\"nonsense\" is not a header"),
        (&["http://example.org/", "jetgate.conf", "--method", "G T"], "\"G T\" is not a method"),
        (&["tcp://example.org", "jetgate.conf", "--from", "192.0.2.7"], "Leave them out here"),
        (&["http://example.org/", "wrong.conf", "--from", "192.0.2.7"], "nonsense"),
    ] {
        let (end, page, errors) = ask(args);
        assert_eq!((end, &*page), (1, ""), "{args:?}: {errors}");
        has(&errors, &[wanted]);
    }
    assert_eq!(fs::read_dir(&folder.0).unwrap().count(), 2);
}
