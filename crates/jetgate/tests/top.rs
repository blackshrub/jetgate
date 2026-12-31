//! `jetgate top`: whether all is well, and what each site does at this moment.
mod common;
use common::{Application, Server, ask, has};
use std::{
    process::Command,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    thread,
    time::Duration,
};

const RULES: &str = "SecRuleEngine On\nSecRule ARGS:bad \"@streq hidden-word\" \"id:17,phase:1,deny,status:403,msg:'A bad word'\"\n";

/// What the command says while visitors ask for these pages, and whether all is well.
fn shown(server: &Server, targets: &[&str], option: &str) -> (bool, String) {
    let is_done = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !is_done.load(Relaxed) {
                targets.iter().for_each(|target| _ = ask(server, target, ""));
                thread::sleep(Duration::from_millis(5));
            }
        });
        let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(["top", option]).arg(&server.folder).output();
        is_done.store(true, Relaxed);
        let run = run.unwrap();
        assert!(run.stderr.is_empty(), "{}", String::from_utf8_lossy(&run.stderr));
        (run.status.success(), String::from_utf8(run.stdout).unwrap())
    })
}

#[test]
fn it_says_whether_all_is_well() {
    let application = Application::start();
    // Nobody listens at port 1. The configuration has no "metrics", so only the command has the requests counted.
    let config = format!(
        "group dead {{\n127.0.0.1:1\ncheck / every 100ms fails 1\n}}\n\
         example.org {{\nlisten 127.0.0.1:0\nrules rules.conf\napp http://{}\n/down/* {{ app dead }}\n}}\n",
        application.address
    );
    let server = Server::with(&config, &[("rules.conf", RULES)]);

    let (_, said) = shown(&server, &["/", "/?bad=hidden-word"], "--once");
    has(
        &said,
        &[
            " requests/s",
            " refused by the firewall",
            "Requests/s  Errors",
            "\nexample.org ",
            "\nRefused lately",
            "  firewall  127.0.0.1  GET ",
        ],
    );
    assert!(!said.contains('\x1b') && said.lines().all(|line| line.chars().count() <= 100), "{said}");

    let (is_well, said) = shown(&server, &["/", "/down/1"], "--once");
    assert!(!is_well, "{said}");
    has(&said, &[" problems\n! The application 127.0.0.1:1 is down", "\n! example.org has failed to answer "]);

    let (is_well, said) = shown(&server, &["/", "/down/1", "/?bad=hidden-word"], "--json");
    assert!(!is_well, "{said}");
    has(
        &said,
        &[
            "{\"well\":false,\"problems\":[\"The application ",
            "\"name\":\"example.org\",\"requests_per_second\":",
            "\"state\":\"out\"",
            "\"refusals\":[{",
        ],
    );
    assert!(!said.contains("\"errors\":0") && !said.contains("\"refused\":0") && !said.contains("\"p95_ms\":null"), "{said}");
}

#[test]
fn a_quiet_server_is_well() {
    let application = Application::start();
    let server = Server::start(&application, None);
    let (is_well, said) = shown(&server, &["/"], "--once");
    assert!(is_well && said.starts_with("All is well\n") && !said.contains("Refused lately"), "{said}");
}
