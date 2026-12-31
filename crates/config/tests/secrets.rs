//! Checks that every file with a secret is known as one, so that nobody who keeps a configuration copies it.
use config::report::{check_text, check_with};
use std::path::{Path, PathBuf};

#[test]
fn files_with_secrets_are_known() {
    let site = |lines: &str| format!("example.org {{\n{lines}\n}}\n");
    let sign_in = "login with https://id.example.org {\nclient shop\nsecret file /k/client\nkey file /k/sessions\n}\nfiles /srv";
    let cases = [
        (site("certificate /k/a.pem /k/a.key password /k/a.password\nfiles /srv"), &["/k/a.key", "/k/a.password"][..]),
        (site("certificate /k/both.pem\nfiles /srv"), &["/k/both.pem"]),
        (site("login /k/users\nfiles /srv"), &["/k/users"]),
        (site(sign_in), &["/k/client", "/k/sessions"]),
        (site("files /srv"), &[]),
    ];
    for (text, secrets) in cases {
        let checked = check_text("jetgate.conf", text.clone(), "");
        let mut found = checked.secrets().to_vec();
        found.sort();
        found.dedup();
        assert!(checked.config.is_some(), "{text}{}", checked.report("jetgate.conf".as_ref(), false));
        assert_eq!(found, secrets.iter().map(PathBuf::from).collect::<Vec<_>>(), "{text}");
    }
    let nginx = "events {}\nhttp { server { listen 443 ssl; ssl_certificate /k/a.pem; ssl_certificate_key /k/a.key;\n\
                 auth_basic a; auth_basic_user_file /k/users; root /srv; } }\n";
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("secrets.nginx.conf");
    std::fs::write(&path, nginx).unwrap();
    let checked = check_with(&path, "");
    for secret in ["/k/a.key", "/k/users"] {
        assert!(checked.secrets().contains(&secret.into()), "{secret}: {}", checked.report(&path, false));
    }
}
