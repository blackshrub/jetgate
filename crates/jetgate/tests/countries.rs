//! Checks what a server does with the countries of its visitors. The files that say them are made here.
mod common;
#[path = "../../countries/tests/made/mod.rs"]
mod made;

use common::*;
use made::{Data, Data::*, Network, make, map};
use std::{
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Command,
};

fn country(code: &str, name: &str) -> Data {
    let names = map([("en", Some(Text(name.into())))]);
    map([("country", Some(map([("iso_code", Some(Text(code.into()))), ("names", Some(names))])))])
}

/// Puts a file for networks of 256 addresses there in one step, as the programs do that fetch one.
fn write(path: &Path, kind: &str, networks: Vec<([u8; 3], Data)>) {
    let network = |[a, b, c]: [u8; 3]| Network { four: true, bits: u128::from(Ipv4Addr::new(a, b, c, 0).to_bits()) << 96, length: 24 };
    let entries: Vec<_> = networks.into_iter().map(|(start, data)| (network(start), data)).collect();
    let new = path.with_extension("new");
    fs::write(&new, make(kind, true, 28, 0, &entries).bytes).unwrap();
    fs::rename(new, path).unwrap();
}

fn folder(name: &str) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    fs::create_dir_all(&folder).unwrap();
    folder
}

#[test]
fn a_site_knows_the_countries_of_its_visitors() {
    let folder = folder("countries");
    let (path, networks) = (folder.join("country.mmdb"), folder.join("networks.mmdb"));
    // Somebody has put a line of a header into the second name.
    let first = vec![([192, 0, 2], country("ID", "Indonesia")), ([198, 51, 100], country("SG", "Singapore\r\nX-More: 1"))];
    write(&path, "DBIP-Country-Lite", first);
    let owner =
        map([("autonomous_system_number", Some(Whole(6, 64500))), ("autonomous_system_organization", Some(Text("Example".into())))]);
    write(&networks, "GeoLite2-ASN", vec![([192, 0, 2], owner)]);
    let server = Server::with(
        &format!(
            "countries {} {}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\ntrust 127.0.0.1 from X-Forwarded-For\n\
             header X-Country {{client.country}}\nheader X-Name {{client.country-name}}\n\
             respond 200 \"[{{client.country}}] [{{client.network-number}} {{client.network-owner}}]\"\n\
             /shop/* {{\nif {{client.country}} is not ID MY {{ deny all }}\nrespond 200 open\n}}\n}}\n",
            path.display(),
            networks.display()
        ),
        &[],
    );
    let ask = |target: &str, from: &str| ask(&server, target, &format!("X-Forwarded-For: {from}\r\n"));
    has(&ask("/", "192.0.2.7"), &["200 ", "X-Country: ID\r\n", "X-Name: Indonesia\r\n", "\r\n\r\n[ID] [64500 Example]"]);
    has(&ask("/", "198.51.100.7"), &["X-Name: SingaporeX-More: 1\r\n", "\r\n\r\n[SG] [ ]"]);
    let nowhere = ask("/", "203.0.113.7");
    has(&nowhere, &["200 ", "\r\n\r\n[] [ ]"]);
    assert!(!nowhere.contains("X-Country"), "{nowhere}");
    has(&ask("/shop/", "192.0.2.7"), &["200 ", "open"]);
    has(&ask("/shop/", "198.51.100.7"), &["403 "]);
    has(&ask("/shop/", "203.0.113.7"), &["403 "]);

    // The file of the next month counts without a reload. Otherwise the server looks once a minute.
    write(&path, "DBIP-Country-Lite", vec![([198, 51, 100], country("MY", "Malaysia"))]);
    server.say("certificates");
    assert!(server.logged("country.mmdb is in use."));
    has(&ask("/shop/", "198.51.100.7"), &["200 ", "X-Country: MY\r\n"]);
    has(&ask("/shop/", "192.0.2.7"), &["403 "]);
    has(&ask("/", "192.0.2.7"), &["\r\n\r\n[] [64500 Example]"]);
    // A damaged one changes nothing.
    fs::write(&path, "nothing").unwrap();
    server.say("certificates");
    server.say("certificates");
    assert!(server.logged("country.mmdb cannot be used"));
    has(&ask("/shop/", "198.51.100.7"), &["200 ", "X-Country: MY\r\n"]);
}

#[test]
fn check_says_what_the_files_cannot_do() {
    let folder = folder("check-countries");
    let (path, config) = (folder.join("country.mmdb"), folder.join("jetgate.conf"));
    let site = "countries country.mmdb\nlocalhost:8080 {\nheader X-Place \"{client.country} {client.city}\"\nfiles .\n}\n";
    fs::write(&config, site).unwrap();
    let check = || {
        let done = Command::new(env!("CARGO_BIN_EXE_jetgate")).arg("check").arg(&config).output().unwrap();
        (done.status.success(), String::from_utf8([done.stdout, done.stderr].concat()).unwrap())
    };
    for kind in ["DBIP-Country-Lite", "GeoIP2-Country", "GeoLite2-Country"] {
        write(&path, kind, vec![([192, 0, 2], country("ID", "Indonesia"))]);
        let (is_right, said) = check();
        assert!(is_right, "{said}");
        has(&said, &["jetgate.conf:3: {client.city} is always empty", &format!("only {kind}")]);
        assert!(!said.contains("{client.country} is"), "{said}");
    }
    let network = map([("autonomous_system_number", Some(Whole(6, 64500)))]);
    write(&path, "GeoLite2-ASN", vec![([192, 0, 2], network)]);
    let (is_right, said) = check();
    assert!(is_right, "{said}");
    has(&said, &["{client.country} is always empty", "only GeoLite2-ASN"]);
    write(&path, "Office-ASN-and-Location", vec![([192, 0, 2], country("ID", "Indonesia"))]);
    let (is_right, said) = check();
    assert!(is_right, "{said}");
    assert!(!said.contains("is always empty"), "{said}");
    fs::write(&path, "nothing").unwrap();
    let (is_right, said) = check();
    assert!(!is_right, "{said}");
    has(&said, &["country.mmdb", "cannot be used: "]);
    fs::remove_file(&path).unwrap();
    let (is_right, said) = check();
    assert!(!is_right, "{said}");
    has(&said, &["country.mmdb", "cannot be used: No such file"]);
}
