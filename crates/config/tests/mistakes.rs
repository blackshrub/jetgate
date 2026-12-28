//! What people see when they make the usual mistakes. The texts stand in `mistakes.txt`, to be read as a whole.
//!
//! After a change on purpose: `WRITE=1 cargo test -p config --test mistakes`, then read the difference.
use config::report::check;
use std::{env, fs, path::Path};

#[test]
fn everybody_sees_what_is_wrong_and_what_is_right() {
    let list = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/mistakes.txt");
    let folder = env::temp_dir().join(format!("jetgate-mistakes-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    fs::copy(list.with_file_name("keys.json"), folder.join("keys.json")).unwrap();
    let text = fs::read_to_string(&list).unwrap();
    let mut new = String::new();
    for case in text.split("=== ").skip(1) {
        let (title, rest) = case.split_once('\n').unwrap();
        let (input, _) = rest.split_once("\n---\n").unwrap_or((rest.trim_end(), ""));
        let name = match title {
            _ if title.starts_with("nginx") => "nginx.conf",
            _ if title.starts_with("Caddy") => "Caddyfile",
            _ => "jetgate.conf",
        };
        let file = folder.join(name);
        fs::write(&file, format!("{input}\n")).unwrap();
        let checked = check(&file);
        let shown = checked.report(&file, false).replace(&format!("{}/{name}", folder.display()), name);
        let shown = shown.replace(&*folder.to_string_lossy(), "/etc/jetgate");
        new.push_str(&format!("=== {title}\n{input}\n---\n{shown}\n"));
    }
    fs::remove_dir_all(&folder).unwrap();
    if env::var_os("WRITE").is_some() {
        fs::write(&list, new).unwrap();
    } else {
        assert!(new == text, "the messages are not those of tests/mistakes.txt. Look at them with WRITE=1 and git diff");
    }
}
