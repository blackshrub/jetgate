//! Whose tokens let a visitor in, as the server reads it from the line and its block.
use config::{
    load::load,
    model::{Token, TokenKeys},
    tree::{Sources, parse},
};
use std::{path::Path, sync::Arc};
use tokens::issuer::Place;

fn token(line: &str) -> Arc<Token> {
    let mut sources = Sources::default();
    let file = sources.add("jetgate.conf".as_ref(), format!("api.example.com {{\napp 127.0.0.1:3000\n{line}\n}}\n"));
    let (config, _) = load(&parse(&sources, file).ok().unwrap(), Path::new("")).ok().unwrap();
    config.sites[0].find(b"/").settings.token.clone().unwrap()
}

#[test]
fn tokens_come_from_the_issuer_in_the_line_unless_the_block_says_another() {
    let home = "https://accounts.example.com";
    for (block, names, keys) in [
        ("", vec![home], None),
        ("{ issuer https://sts.example.com/ https://old.example.com }", vec!["https://sts.example.com/", "https://old.example.com"], None),
        ("{ keys http://localhost:9000/set }", vec![home], Some("http://localhost:9000/set")),
    ] {
        let token = token(&format!("token {home} {block}"));
        let TokenKeys::Issuer(place) = &token.keys else { panic!("{block}: {:?}", token.keys) };
        let names: Vec<_> = names.into_iter().map(str::to_owned).collect();
        assert_eq!(token.wanted.issuers, names, "{block}");
        assert_eq!(*place, Place { address: home.to_owned(), names, keys: keys.map(str::to_owned) }, "{block}");
    }
}

#[test]
fn the_explanation_of_a_page_names_who_asks_for_the_login() {
    use config::report::{check, explain};
    let file = std::env::temp_dir().join(format!("jetgate-login-with-{}.conf", std::process::id()));
    let login = "login with https://accounts.example.com/ { client my-shop }";
    std::fs::write(&file, format!("example.com {{\n  {login}\n  app :3000\n  /public/* login off\n}}\n")).unwrap();
    let checked = check(&file);
    std::fs::remove_file(&file).unwrap();
    let says = |url: &str| explain(&checked, url).unwrap().lines().any(|line| line.ends_with("asks for a login with accounts.example.com"));
    assert!(says("https://example.com/") && !says("https://example.com/public/a"));
}
