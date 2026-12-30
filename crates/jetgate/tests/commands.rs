//! Checks what the command line says, where it says it, and how it ends.
mod common;

use common::{authority::signed_between, has};
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{self, Command, Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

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
    assert_eq!(folder.run(&["-tq", "."]), (0, String::new(), String::new()));
}

#[test]
fn a_mistake_is_shown_with_its_line_and_the_cure() {
    let folder = Folder::with(&[("jetgate.conf", "http://example.org {\n    rules off\n    fils /var/www/shop\n}\n")]);
    let wanted = ["jetgate.conf:3:5: ", "3 |     fils /var/www/shop", "files /var/www/shop", "1 mistake in 1 file"];
    let (end, out, _) = folder.run(&["check", "."]);
    assert_eq!(end, 1);
    has(&out, &wanted);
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
        (&["-s", "relod"], "Did you mean: jetgate -s reload"),
        (&["reload", "good.conf", "other.conf"], "good.conf and other.conf"),
        (&["convert"], "Which configuration? For example: jetgate convert /etc/nginx/nginx.conf"),
        (
            &["words", "--json"],
            "\"jetgate words\" does not take --json. This belongs to \"jetgate check\", \"jetgate apps\" and \"jetgate rules\".",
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
fn it_explains_itself() {
    let folder = Folder::with(&[("jetgate.conf", GOOD)]);
    for (args, wanted) in [
        (&["help"][..], &["check [PATH] [--all] [--json]", "-c FILE", "reload"][..]),
        // A command that is longer than its column has the explanation below it.
        (&["help"], &["[--force]\n                                  Sends no new requests"]),
        (&["check", "-h"], &["jetgate check [PATH]", "--json"]),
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
