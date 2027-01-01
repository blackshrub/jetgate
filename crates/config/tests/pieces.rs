//! A configuration of another server comes apart into its sites, so that some of them can move and others stay.
use std::{fs, path::PathBuf};

fn folder(name: &str, files: &[(&str, &str)]) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("jetgate-pieces-{}-{name}", std::process::id()));
    for (file, text) in files {
        let path = folder.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    folder
}

#[test]
fn the_sites_of_nginx_come_apart() {
    let folder = folder(
        "nginx",
        &[
            (
                "nginx.conf",
                "events {}\nhttp {\nupstream shop { server 127.0.0.1:3000; server 127.0.0.1:3001; }\n\
                 limit_req_zone $binary_remote_addr zone=one:10m rate=5r/s;\ninclude sites-enabled/*;\n}\n",
            ),
            (
                "sites-enabled/shop",
                "server { listen 80; server_name shop.test www.shop.test; return 301 https://$host$request_uri; }\n\
                 server { listen 443 ssl; server_name shop.test www.shop.test; ssl_certificate /etc/a.pem; ssl_certificate_key /etc/a.key;\n\
                 location / { limit_req zone=one; proxy_pass http://shop; } }\n",
            ),
            ("sites-enabled/blog", "server { listen 80; server_name blog.test; root /var/www/blog; }\n"),
            ("sites-enabled/rest", "server { listen 80 default_server; server_name _; return 444; }\n"),
        ],
    );
    let checked = config::report::check(&folder.join("nginx.conf"));
    assert!(checked.is_fine(), "{}", checked.report(&folder, true));
    let pieces = checked.pieces(&folder).map_err(|problems| problems[0].text.clone()).unwrap();
    let all: Vec<_> = pieces.sites.iter().map(|site| (&*site.name, site.file(), site.parts.len())).collect();
    // Whoever asks for another name is refused without a site of its own.
    assert_eq!(all, [("blog.test", "blog.test".to_owned(), 1), ("shop.test", "shop.test".to_owned(), 1)]);
    // Each file of its own, with what is shared, says the same as before. What holds for all sites does not hold for those of others.
    let shared = config::tree::write(&pieces.shared);
    assert!(!shared.contains("rules watch") && !shared.contains("upload") && shared.contains("group shop {"), "{shared}");
    assert!(pieces.sites.iter().all(|site| site.text().contains("    rules watch\n") && site.text().contains("    upload 1MB\n")));
    for site in &pieces.sites {
        let new = config::report::check_text("site.conf", format!("{shared}\n{}", site.text()), "");
        assert!(new.is_fine(), "{}", new.report(&folder, true));
    }
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn a_wildcard_and_a_host_called_any_get_their_own_files() {
    let text = "events {}\nhttp {\nserver { listen 80; server_name *.shop.test; root /page; }\n\
                server { listen 80; server_name any.shop.test; root /more; }\n}\n";
    let folder = folder("wildcard", &[("nginx.conf", text)]);
    let checked = config::report::check(&folder.join("nginx.conf"));
    assert!(checked.is_fine(), "{}", checked.report(&folder, true));
    let pieces = checked.pieces(&folder).map_err(|problems| problems[0].text.clone()).unwrap();
    fs::remove_dir_all(folder).unwrap();
    let mut files: Vec<_> = pieces.sites.iter().map(|piece| piece.file()).collect();
    files.sort_unstable();
    assert_eq!(files, ["+.shop.test", "any.shop.test"]);
}

#[test]
fn long_site_names_stay_distinct_and_keep_their_aliases() {
    let first = "warehouse-public-distribution-north-region.one.test";
    let second = "warehouse-public-distribution-north-region.two.test";
    let text = format!(
        "events {{}}\nhttp {{\nserver {{ listen 80; server_name {first} stock.one.test; return 200 one; }}\n\
         server {{ listen 80; server_name {second} stock.two.test; return 200 two; }}\n}}\n"
    );
    let folder = folder("long-names", &[("nginx.conf", &text)]);
    let checked = config::report::check(&folder.join("nginx.conf"));
    assert!(checked.is_fine(), "{}", checked.report(&folder, true));
    let pieces = checked.pieces(&folder).map_err(|problems| problems[0].text.clone()).unwrap();
    fs::remove_dir_all(&folder).unwrap();
    let names: Vec<_> = pieces.sites.iter().map(|site| site.names.as_str()).collect();
    assert_eq!(names, [format!("{first}, stock.one.test, *"), format!("{second}, stock.two.test")]);
    assert_ne!(pieces.sites[0].file(), pieces.sites[1].file());
    assert!(checked.report(&folder, false).contains("..."));
    assert!(names.iter().all(|name| checked.report(&folder, true).contains(name)));
}

#[test]
fn a_site_keeps_aliases_from_each_of_its_ports() {
    let text = "events {}\nhttp {\nserver { listen 80; server_name shop.test plain.test; return 200 one; }\n\
                server { listen 443 ssl; server_name shop.test secure.test; ssl_certificate a.pem; ssl_certificate_key a.key; return 200 two; }\n}\n";
    let folder = folder("both-ports", &[("nginx.conf", text)]);
    let checked = config::report::check(&folder.join("nginx.conf"));
    assert!(checked.is_fine(), "{}", checked.report(&folder, true));
    let pieces = checked.pieces(&folder).map_err(|problems| problems[0].text.clone()).unwrap();
    fs::remove_dir_all(&folder).unwrap();
    assert_eq!(pieces.sites.len(), 1);
    let site = &pieces.sites[0];
    assert_eq!(site.names, "shop.test, plain.test, secure.test, *", "{}", site.text());
}

/// One site with a line that this server cannot follow does not keep the others from moving.
#[test]
fn a_site_that_cannot_move_is_left_out() {
    let folder = folder(
        "left",
        &[
            ("nginx.conf", "events {}\nhttp {\ninclude sites-enabled/*;\n}\n"),
            ("sites-enabled/a", "server { listen 80; server_name a.test; root /var/www/a; }\n"),
            ("sites-enabled/b", "server {\nlisten 80;\nserver_name b.test www.b.test;\ninclude parts/lua.conf;\n}\n"),
            (
                "sites-enabled/c",
                "server { listen 80; server_name c.test; include parts/lua.conf; }\nserver { listen 80; server_name d.test; }\n",
            ),
            ("parts/lua.conf", "content_by_lua_block { ngx.say(1) }\n"),
        ],
    );
    let (checked, left) = config::apart::check(&folder.join("nginx.conf"), |checked| checked);
    assert!(checked.is_fine(), "{}", checked.report(&folder, true));
    let left: Vec<_> = left.iter().map(|left| (&*left.names, left.why.text.contains("lua"))).collect();
    assert_eq!(left, [("b.test, www.b.test", true), ("c.test", true)]);
    let pieces = checked.pieces(&folder).map_err(|problems| problems[0].text.clone()).unwrap();
    assert_eq!(pieces.sites.iter().map(|site| &*site.name).collect::<Vec<_>>(), ["a.test", "d.test"]);
    // What stands outside of all sites concerns all of them.
    fs::write(folder.join("nginx.conf"), "http {\nlua_shared_dict a 1m;\ninclude sites-enabled/*;\n}\n").unwrap();
    assert!(!config::apart::check(&folder.join("nginx.conf"), |checked| checked).0.is_fine());
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn the_sites_of_caddy_come_apart() {
    let text = "{\n email me@example.com\n}\n(common) {\n header X-A b\n}\napi.example.com {\n import common\n reverse_proxy 127.0.0.1:9000 127.0.0.1:9001\n}\n\
                docs.example.com, www.docs.example.com {\n root * /var/www/docs\n file_server\n}\nhttp://plain.example.com {\n respond hi\n}\n";
    let folder = folder("caddy", &[("Caddyfile", text)]);
    let (checked, left) = config::apart::check(&folder.join("Caddyfile"), |checked| checked);
    assert!(checked.is_fine() && left.is_empty(), "{}", checked.report(&folder, true));
    let pieces = checked.pieces(&folder).map_err(|problems| problems[0].text.clone()).unwrap();
    assert_eq!(
        pieces.sites.iter().map(|site| &*site.name).collect::<Vec<_>>(),
        ["api.example.com", "docs.example.com", "plain.example.com"]
    );
    assert!(pieces.sites.iter().all(|site| site.text().contains("certificates letsencrypt me@example.com\n")));
    fs::remove_dir_all(folder).unwrap();
}

/// As with nginx, whatever a snippet brings counts for every site that imports it.
#[test]
fn a_site_of_caddy_that_cannot_move_is_left_out() {
    let text = "(own) {\n tls {\n  dns cloudflare abc\n }\n}\na.example.com {\n respond a\n}\n\
                https://B.example.com, http://b.example.com:8080, *.b.example.com {\n import own\n respond b\n}\n\
                c.example.com, http://c.example.com {\n tls internal\n respond c\n}\n:8081 {\n import own\n respond d\n}\n";
    let folder = folder("caddy-left", &[("Caddyfile", text)]);
    let (checked, left) = config::apart::check(&folder.join("Caddyfile"), |checked| checked);
    assert!(checked.is_fine(), "{}", checked.report(&folder, true));
    let left: Vec<_> = left.iter().map(|left| (&*left.names, left.why.text.contains("dns"))).collect();
    assert_eq!(
        left,
        [("b.example.com, b.example.com:8080, *.b.example.com", true), ("port 8081", true), ("c.example.com, http://c.example.com", false)]
    );
    let pieces = checked.pieces(&folder).map_err(|problems| problems[0].text.clone()).unwrap();
    assert_eq!(pieces.sites.iter().map(|site| &*site.name).collect::<Vec<_>>(), ["a.example.com"]);
    // A setting of the server concerns all of them.
    fs::write(folder.join("Caddyfile"), format!("{{\n acme_ca https://ca.example.com\n}}\n{text}")).unwrap();
    assert!(!config::apart::check(&folder.join("Caddyfile"), |checked| checked).0.is_fine());
    fs::remove_dir_all(folder).unwrap();
}

/// The files that Debian brings, with one site.
#[test]
fn the_background_settings_of_nginx_count_outside_the_site() {
    let folder = folder("background", &[("nginx.conf", "")]);
    let path = folder.join("nginx.conf");
    let site = "server { listen 8000; return 204; }";
    let whole = format!("events {{}}\nhttp {{ {site} }}");
    for body in [site, &whole] {
        let main = "daemon OFF;\nerror_log stderr;\nerror_log first.log notice;\nerror_log other.log;";
        fs::write(&path, format!("{main}\n{body}")).unwrap();
        for (given, log) in [("", "first.log"), ("error_log command.log;", "command.log")] {
            let read = config::report::check_with(&path, given);
            assert!(read.is_fine(), "{}", read.report(&path, true));
            assert!(read.is_in_front);
            assert_eq!(read.messages, Some(PathBuf::from(log)));
            assert!(read.notes.iter().any(|note| {
                note.text.contains("first file named by \"error_log\"") && note.text.contains("-g at startup takes precedence")
            }));
            assert!(!read.notes.iter().any(|note| matches!(&*note.text, "\"daemon\" is not needed" | "\"error_log\" is not needed")));
        }
    }
    let read = |line: &str| {
        fs::write(&path, format!("{line}\n{whole}")).unwrap();
        config::report::check(&path)
    };
    for (bad, good) in
        [("daemon;", "daemon off;"), ("daemon of;", "daemon off;"), ("daemon on off;", "daemon off;"), ("error_log;", "error_log stderr;")]
    {
        let checked = read(bad);
        let [problem] = &checked.problems[..] else { panic!("{bad}: {:?}", checked.problems) };
        let (_, right) = checked.sources.advice(problem);
        assert_eq!(right, good);
        assert!(read(&right).is_fine());
    }
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn the_usual_files_of_debian_come_apart() {
    let text = "user www-data;\nworker_processes auto;\npid /run/nginx.pid;\nerror_log /var/log/nginx/error.log;\nevents { worker_connections 768; }\nhttp {\n\
                sendfile on;\ntcp_nopush on;\ntypes_hash_max_size 2048;\nserver_tokens build;\ntypes { text/html html htm; image/x-own own; }\ndefault_type application/octet-stream;\n\
                ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers off;\naccess_log /var/log/nginx/access.log;\ngzip on;\n\
                add_header X-All yes;\nproxy_set_header X-Real-IP $remote_addr;\ninclude sites-enabled/*;\n}\n";
    let folder = folder(
        "debian",
        &[
            ("nginx.conf", text),
            (
                "sites-enabled/a",
                "server { listen 80; server_name a.example.com; return 301 https://$host$request_uri; }\n\
                 server { listen 443 ssl; server_name a.example.com; root /var/www/a; ssl_certificate a.pem; ssl_certificate_key a.key; }\n",
            ),
            (
                "sites-enabled/b",
                "server { listen 80; server_name b.example.com; add_header X-Own b; location / { proxy_pass http://127.0.0.1:3000; } }\n",
            ),
        ],
    );
    let (checked, _) = config::apart::check(&folder.join("nginx.conf"), |checked| checked);
    let pieces = checked.pieces(&folder).map_err(|problems| problems[0].text.clone()).unwrap();
    assert_eq!(pieces.sites.len(), 2);
    // The file with the number of the process belongs to nginx.
    assert!(!config::tree::write(&pieces.shared).contains("pid-file"));
    fs::remove_dir_all(folder).unwrap();
}
