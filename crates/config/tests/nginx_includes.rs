//! What an `include` of nginx finds, and what it does not.
use config::report::check;
use std::{fs, path::Path};

/// How many sites jetgate finds in a folder with one of its own, an empty `conf.d` and a site in `sites`. FOLDER is where it stands.
fn sites(name: &str, include: &str) -> usize {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("includes-{name}"));
    fs::create_dir_all(folder.join("conf.d")).unwrap();
    fs::create_dir_all(folder.join("sites")).unwrap();
    let site = |name: &str| format!("server {{ listen 8080; server_name {name}; return 204; }}");
    fs::write(folder.join("sites/more.conf"), site("more.example.com")).unwrap();
    let include = include.replace("FOLDER", folder.to_str().unwrap());
    let path = folder.join("nginx.conf");
    fs::write(&path, format!("events {{}} http {{ include {include}; {} }}", site("www.example.com"))).unwrap();
    let checked = check(&path);
    assert!(checked.config.is_some(), "{include}: {}", checked.report(&path, true));
    checked.config.unwrap().sites.len()
}

#[test]
fn an_empty_folder_has_nothing_to_include() {
    assert_eq!(sites("empty", "FOLDER/conf.d/*.conf"), 1);
    assert_eq!(sites("part", "FOLDER/no-*/*.conf"), 1);
    assert_eq!(sites("full", "FOLDER/sites/*.conf"), 2);
}

#[test]
fn a_copy_is_read_where_it_lies() {
    assert_eq!(sites("copy", "/etc/nginx-of-another-server/sites/*.conf"), 2);
    // It never finds the file that it stands in.
    assert_eq!(sites("copy-empty", "/etc/nginx-of-another-server/conf.d/*.conf"), 1);
    assert_eq!(sites("copy-itself", "/etc/nginx-of-another-server/*.conf"), 1);
}
