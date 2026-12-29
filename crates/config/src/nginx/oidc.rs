//! `oidc_provider` and `auth_oidc`: a login at a provider that speaks OpenID Connect.

use super::{Level, Translator, make, word};
use crate::tree::{At, Fix, Line, Problem, Sources, Word, nearest};

const LOGOUT: &str = "/.jetgate/logout";

/// The lines of `oidc_provider` that are read.
const KNOWN: &[&str] = &["issuer", "client_id", "scope", "redirect_uri", "session_timeout", "logout_uri", "config_url", "pkce", "userinfo"];

/// Lines that change what happens, and that jetgate cannot do.
const REFUSED: &[(&str, &str, &str)] = &[
    ("extra_auth_args", "jetgate asks the provider without additional arguments", "Set at the provider what these arguments ask for"),
    (
        "frontchannel_logout_uri",
        "a provider cannot end a session of jetgate, because the session is stored only in the browser",
        "Choose a shorter session_timeout",
    ),
    (
        "ssl_crl",
        "jetgate does not read a list of revoked certificates for a provider",
        "Check that the provider has a certificate that is not revoked",
    ),
    (
        "ssl_trusted_certificate",
        "jetgate checks the certificate of a provider with the authorities that this system trusts",
        "Add the authority to those of the system",
    ),
    (
        "post_logout_uri",
        "after signing out, the provider sends the visitor back to the address of redirect_uri",
        "Enter that address at the provider as the one after signing out",
    ),
];

/// A provider in our words.
pub struct Provider {
    issuer: Word,
    block: Vec<Line>,
    /// `redirect_uri` with the name of a host.
    address: Option<Word>,
    logout: Option<Word>,
}

/// What to say about a value that only nginx has.
pub fn instead(name: &str) -> Option<(String, Fix)> {
    matches!(name, "oidc_id_token" | "oidc_access_token" | "oidc_userinfo").then(|| {
        let fix = "Name the claim that is needed, such as $oidc_claim_email. jetgate takes it from the ID token.";
        (format!("jetgate does not keep the tokens of a provider, so there is no value ${name}"), Fix::Do(fix.to_owned()))
    })
}

/// A mistake in the line of a secret, such as a missing semicolon, is told without that line.
pub fn without_secret(sources: &Sources, problem: Problem) -> Problem {
    let at = problem.at;
    let line = (at.line as usize).checked_sub(1).and_then(|before| sources.text(at.file).lines().nth(before));
    if !line.is_some_and(|line| line.contains("client_secret")) {
        return problem;
    }
    let text = format!("line {}, client_secret: {}", at.line, problem.text);
    let fix = "Correct the quotation marks or the semicolon there. The line is not shown, because it contains the secret.";
    Problem::new(At { line: 0, ..at }, text, Fix::Do(fix.to_owned()))
}

fn asks_provider(level: &Level) -> bool {
    level.word("auth_oidc").is_some_and(|name| name.text != "off")
}

fn asks_password(level: &Level) -> bool {
    level.word("auth_basic").is_some_and(|realm| realm.text != "off") && level.word("auth_basic_user_file").is_some()
}

/// The names of all providers that these lines ask.
fn asked<'l>(lines: &'l [Line], names: &mut Vec<&'l str>) {
    for line in lines {
        if let (true, Some(name)) = (line.name() == "auth_oidc", line.words.get(1)) {
            names.push(&name.text);
        }
        asked(line.block.as_deref().unwrap_or_default(), names);
    }
}

/// Whether a name of a server, which may begin or end with a star, stands for this host.
fn is_for(name: &str, host: &str) -> bool {
    if let Some(end) = name.strip_prefix('*') {
        return host.ends_with(end);
    }
    if let Some(start) = name.strip_suffix('*') {
        return host.starts_with(start);
    }
    name == host || name.strip_prefix('.').is_some_and(|name| host == name || host.ends_with(&format!(".{name}")))
}

impl Translator<'_> {
    /// Reads `oidc_provider`. What is wrong with it is said here, once, and not where somebody uses it.
    pub fn provider(&mut self, line: &Line) {
        let Some(name) = line.words.get(1) else { return };
        let lines = line.block.as_deref().unwrap_or_default();
        let is_secret =
            |own: &Line| own.name() == "client_secret" || own.name() == "secret" && own.words.get(1).is_none_or(|kind| kind.text != "file");
        let secrets: Vec<At> = lines.iter().filter(|own| is_secret(own)).flat_map(|own| own.words.iter().map(|word| word.at)).collect();
        // A message shows the line it is about, and messages go to the journal. A line with the secret is never shown.
        let hides = |at: At| secrets.iter().any(|secret| (secret.file, secret.line) == (at.file, at.line));
        let mut wrong = Vec::new();
        let mut say = |at: At, text: String, fix: Fix| {
            wrong.push(if hides(at) {
                let fix = match fix {
                    Fix::Here(right) | Fix::Line(right) | Fix::Add(_, right) => Fix::Do(format!("Write: {}", right.trim())),
                    fix => fix,
                };
                Problem::new(At { line: 0, ..at }, format!("oidc_provider {}: {text}", name.text), fix)
            } else {
                Problem::new(at, text, fix)
            });
        };
        let mut notes = Vec::new();
        let mut block = Vec::new();
        let (mut issuer, mut client, mut config, mut address, mut logout) = (None, None, None, None, None);
        let (mut back, mut keep) = (word(name, "/oidc_callback"), word(name, "8h"));
        if !secrets.is_empty() {
            let is_plain = name.text.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte));
            let file = if is_plain { &*name.text } else { "provider" };
            let fix = format!("Save it in a file of its own, and write in place of client_secret: secret file /etc/jetgate/{file}.secret;");
            say(name.at, "the secret of the client stands in this block, and a configuration is read by many".to_owned(), Fix::Do(fix));
        }
        for own in lines.iter().filter(|own| !is_secret(own)) {
            let Some(value) = own.words.get(1) else {
                say(own.at(), format!("\"{}\" needs a value", own.name()), Fix::Skip);
                continue;
            };
            match own.name() {
                "issuer" => issuer = Some(value.clone()),
                "client_id" => client = Some(make(own, "client", vec![value.clone()])),
                "secret" => block.push(make(own, "secret", own.words[1..].to_vec())),
                "scope" => {
                    let scopes = own.words[1..].iter().flat_map(|from| from.text.split_whitespace().map(|scope| word(from, scope)));
                    let scopes: Vec<Word> = scopes.filter(|scope| scope.text != "openid").collect();
                    if !scopes.is_empty() {
                        block.push(make(own, "scope", scopes));
                    }
                }
                "session_timeout" => keep = value.clone(),
                "config_url" => config = Some(value),
                "logout_uri" if value.text.starts_with('/') => logout = Some(value.clone()).filter(|path| path.text != LOGOUT),
                "logout_uri" => {
                    say(value.at, "this is a path of the website, and begins with \"/\"".to_owned(), Fix::Here("/logout".to_owned()))
                }
                "redirect_uri" if value.text.starts_with('/') => back = value.clone(),
                "redirect_uri" => match value.text.strip_prefix("https://").and_then(|rest| rest.split_once('/')) {
                    Some((_, path)) => {
                        back = word(value, format!("/{path}"));
                        address = Some(value.clone());
                    }
                    None => {
                        let text = "the way back is a path of this website, or an address with https:// and a path";
                        say(value.at, text.to_owned(), Fix::Here("/oidc_callback".to_owned()));
                    }
                },
                "pkce" if value.text == "off" => {
                    let text = "jetgate always protects a login with PKCE";
                    say(own.at(), text.to_owned(), Fix::Do("Allow PKCE (S256) at the provider, and take this line out.".to_owned()));
                }
                "userinfo" | "logout_token_hint" if value.text == "off" => {}
                "userinfo" => {
                    let fix = "Let the provider put the claims into the ID token, and take this line out.";
                    say(own.at(), "jetgate takes claims only from the ID token".to_owned(), Fix::Do(fix.to_owned()));
                }
                "logout_token_hint" => {
                    let fix = "Check that the provider signs out without id_token_hint, and take this line out.";
                    say(
                        own.at(),
                        "jetgate does not keep the ID token, and names the client ID instead".to_owned(),
                        Fix::Do(fix.to_owned()),
                    );
                }
                known @ ("session_store" | "session_sync_leeway" | "cookie_name" | "pkce") => notes.push((own.at(), known.to_owned())),
                known => match REFUSED.iter().find(|(refused, ..)| *refused == known) {
                    Some((_, text, fix)) => say(own.at(), (*text).to_owned(), Fix::Do(format!("{fix}, and take this line out."))),
                    None => {
                        let fix = nearest(known, KNOWN.iter().copied()).map_or(Fix::Skip, |near| Fix::Here(near.to_owned()));
                        say(own.at(), format!("jetgate does not know the line \"{known}\" in oidc_provider"), fix);
                    }
                },
            }
        }
        for (is_there, text, right) in [
            (issuer.is_some(), "this provider needs its address", "issuer https://accounts.example.com;"),
            (client.is_some(), "this provider needs the client ID that it has given to this website", "client_id my-shop;"),
        ] {
            if !is_there {
                say(name.at, text.to_owned(), Fix::Add("to its block".to_owned(), format!("    {right}")));
            }
        }
        if let (Some(config), Some(issuer)) = (config, &issuer)
            && config.text != format!("{}/.well-known/openid-configuration", issuer.text.trim_end_matches('/'))
        {
            let fix = "Take this line out. If the provider then cannot be found, its issuer is written differently.";
            say(config.at, "jetgate finds the file about a provider below the address of its issuer".to_owned(), Fix::Do(fix.to_owned()));
        }
        let is_good = wrong.is_empty();
        self.problems.extend(wrong);
        let provider = issuer.zip(client).filter(|_| is_good).map(|(issuer, client)| {
            for (at, known) in notes {
                self.note(
                    at,
                    format!("\"{known}\" is not needed, because the session is stored encrypted in the browser and PKCE is always on"),
                );
            }
            let text = format!("a session ends {} after signing in, also if it is in use. nginx counts from the last visit", keep.text);
            self.note(keep.at, text);
            block.insert(0, client);
            block.extend([make(line, "keep", vec![keep]), make(line, "back", vec![back])]);
            Provider { issuer, block, address, logout }
        });
        self.providers.insert(name.text.clone(), provider);
    }

    /// `auth_oidc`.
    pub fn sign_in(&mut self, level: &Level, line: &Line, out: &mut Vec<Line>) {
        let Some(name) = level.word("auth_oidc") else { return };
        if name.text == "off" {
            if level.has_above(&["auth_oidc"]) && !asks_password(level) {
                out.push(make(line, "login", vec![word(name, "off")]));
            }
        } else if name.text.contains('$') {
            let fix = "Name one provider here. For several, give each its own location or server.";
            self.wrong(name.at, "the provider is known before anybody visits, so it has a fixed name", Fix::Do(fix.to_owned()));
        } else if let Some(provider) = self.providers.get(&name.text) {
            let Some(provider) = provider else { return };
            let words = vec![word(name, "with"), provider.issuer.clone()];
            out.push(Line { block: Some(provider.block.clone()), ..make(line, "login", words) });
        } else {
            let fix = match nearest(&name.text, self.providers.keys().map(|name| &**name)) {
                Some(near) => Fix::Here(near.to_owned()),
                None => Fix::Do(format!("Describe it in \"http\": oidc_provider {} {{ ... }}", name.text)),
            };
            self.wrong(name.at, format!("no oidc_provider has the name \"{}\"", name.text), fix);
        }
    }

    /// Whether `login off` for a password would also turn off the login at a provider.
    pub fn is_signed_in_here(level: &Level) -> bool {
        asks_provider(level)
    }

    /// One login holds for a path. A second one would take the place of the first, and let in whoever passes that one.
    pub fn beside_provider(&mut self, level: &Level, line: &Line) {
        if !asks_provider(level) {
            return;
        }
        if asks_password(level) {
            let fix = "Decide for one of them: write auth_basic off; or auth_oidc off; here.";
            self.wrong(line.at(), "auth_basic and auth_oidc both hold here, and jetgate asks for one login", Fix::Do(fix.to_owned()));
        }
        if level.word("satisfy").is_some_and(|how| how.text == "any") {
            let fix = "Take \"satisfy any\" out here, or write auth_oidc off; for the paths that an address may open.";
            self.wrong(line.at(), "with \"satisfy any\", an address alone would open what auth_oidc protects", Fix::Do(fix.to_owned()));
        }
    }

    /// What a server needs once for each provider that it asks: the right name, and the way out.
    pub fn ways_of_providers(&mut self, level: &Level, line: &Line, out: &mut Vec<Line>) {
        let mut names: Vec<&str> = level.word("auth_oidc").map(|name| &*name.text).into_iter().collect();
        asked(level.lines, &mut names);
        names.sort_unstable();
        names.dedup();
        let mut ways: Vec<String> = Vec::new();
        for name in names {
            let Some(Some(provider)) = self.providers.get(name) else { continue };
            let (address, logout) = (provider.address.clone(), provider.logout.clone());
            if let Some(address) = address {
                let host = address.text.split('/').nth(2).unwrap_or_default();
                let host = host.split(':').next().unwrap_or_default().to_ascii_lowercase();
                if !self.names.iter().any(|name| is_for(name, &host)) {
                    let fix = format!(
                        "Write only the path, and enter it at the provider with a name of this server, or add {host} to server_name."
                    );
                    let text = format!("visitors come back to the server on which they sign in, and {host} is not a name of it");
                    self.wrong(address.at, text, Fix::Do(fix));
                } else if self.names.len() > 1 {
                    let text = "visitors come back to the name under which they came: the provider has to know this path with each name of the server";
                    self.note(address.at, text);
                }
            }
            if let Some(path) = logout.filter(|path| !ways.contains(&path.text)) {
                let way = vec![
                    make(line, "login", vec![word(&path, "off")]),
                    make(line, "redirect", vec![word(&path, "302"), word(&path, LOGOUT)]),
                ];
                ways.push(path.text.clone());
                out.push(Line { words: vec![path], block: Some(way), remarks: Vec::new() });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        parse,
        tests::{good, say},
        translate,
    };
    use crate::tree::Sources;
    use std::path::Path;

    const PROVIDER: &str = "issuer https://provider.domain; client_id unique_id;";

    fn site(more: &str, inner: &str) -> String {
        format!("oidc_provider my_idp {{ {PROVIDER} {more} }} server {{ listen 443 ssl; server_name a.org; {inner} }}")
    }

    /// Everything that a person reads about this file.
    fn shown(text: &str) -> String {
        let mut sources = Sources::default();
        let file = sources.add(Path::new("nginx.conf"), text.to_owned());
        let new = translate(&parse(&sources, file).unwrap_or_else(|problem| panic!("{}", sources.show(&problem))));
        new.problems.iter().chain(&new.notes).map(|problem| format!("{}\n", sources.show(problem))).collect()
    }

    #[test]
    fn the_example_of_nginx_signs_in() {
        let text = r#"http {
    resolver 10.0.0.1;
    oidc_provider my_idp {
        issuer        "https://provider.domain";
        client_id     "unique_id";
        secret file   /etc/jetgate/my_idp.secret;
        scope         openid email;
    }
    server {
        listen 443 ssl;
        server_name a.org;
        location / {
            auth_oidc my_idp;
            proxy_set_header username $oidc_claim_sub;
            proxy_pass       http://127.0.0.1:3000;
        }
    }
}"#;
        let (new, config) = good(text);
        for line in [
            "login with https://provider.domain {",
            "client unique_id",
            "secret file /etc/jetgate/my_idp.secret",
            "scope email",
            "keep 8h",
            "back /oidc_callback",
            "username {login.sub}",
        ] {
            assert!(new.contains(line), "{line} in {new}");
        }
        assert_eq!(config.sites.len(), 1);
        assert!(shown(text).contains("a session ends 8h after signing in"));
    }

    #[test]
    fn a_login_holds_below_until_it_is_off() {
        let app = "proxy_pass http://127.0.0.1:3000;";
        let inner = format!(
            "auth_oidc my_idp; location / {{ {app} }} location /open {{ auth_oidc off; {app} }} location /old {{ return 200 old; }}"
        );
        let (new, _) = good(&site("logout_uri /logout; redirect_uri https://a.org/back; session_timeout 1h;", &inner));
        assert_eq!((new.matches("login with").count(), new.matches("login off").count()), (1, 3), "{new}");
        assert!(new.contains("redirect 302 /.jetgate/logout") && new.contains("back /back") && new.contains("keep 1h"), "{new}");
        // A password that is no longer asked for leaves the provider in place.
        let inner = format!("auth_basic x; auth_basic_user_file /u; location / {{ auth_basic off; auth_oidc my_idp; {app} }}");
        let (new, problems, _) = say(&site("", &inner));
        assert!(problems.is_empty() && new.contains("login with") && !new.contains("login off"), "{problems:?} {new}");
        let map = "map $oidc_claim_role $who { cook 1; default 0; }";
        let (new, ..) = say(&format!("{map} {}", site("", &format!("auth_oidc my_idp; {app}"))));
        assert!(new.contains("{login.role}"), "{new}");
    }

    #[test]
    fn what_a_provider_cannot_have_is_said() {
        let app = "auth_oidc my_idp; location / { proxy_pass http://127.0.0.1:3000; }";
        for (more, text) in [
            ("config_url https://provider.domain/other;", "below the address of its issuer"),
            ("extra_auth_args display=page;", "without additional arguments"),
            ("frontchannel_logout_uri /front;", "cannot end a session"),
            ("ssl_crl /crl.pem;", "list of revoked certificates"),
            ("ssl_trusted_certificate /ca.pem;", "authorities that this system trusts"),
            ("userinfo on;", "only from the ID token"),
            ("pkce off;", "always protects a login with PKCE"),
            ("logout_token_hint on;", "does not keep the ID token"),
            ("post_logout_uri /bye;", "back to the address of redirect_uri"),
            ("redirect_uri https://b.org/back;", "b.org is not a name of it"),
            ("logout_uri https://a.org/out;", "a path of the website"),
            ("isuer x;", "does not know the line \"isuer\""),
        ] {
            let (_, problems, _) = say(&site(more, app));
            assert!(problems.len() == 1 && problems[0].contains(text), "{more}: {problems:?}");
        }
        for (inner, text) in [
            ("auth_oidc other;", "no oidc_provider has the name"),
            ("auth_oidc $host;", "fixed name"),
            ("auth_oidc my_idp; auth_basic x; auth_basic_user_file /u;", "both hold here"),
            ("auth_oidc my_idp; location /a { satisfy any; allow 10.0.0.0/8; deny all; }", "an address alone"),
            ("auth_oidc my_idp; add_header x $oidc_access_token;", "no value $oidc_access_token"),
            ("auth_oidc my_idp; auth_jwt off token=$oidc_id_token;", "no value $oidc_id_token"),
        ] {
            let (_, problems, _) = say(&site("", inner));
            assert!(problems.iter().any(|problem| problem.contains(text)), "{inner}: {problems:?}");
        }
        let config = "config_url https://provider.domain/.well-known/openid-configuration; pkce on; cookie_name x; session_store y;";
        let (_, problems, notes) = say(&site(config, app));
        assert!(
            problems.is_empty() && notes.iter().filter(|note| note.contains("is not needed, because")).count() == 3,
            "{problems:?} {notes:?}"
        );
    }

    #[test]
    fn no_message_shows_the_secret() {
        for more in ["client_secret \"s3cr3t\";", "secret s3cr3t;", "isuer x; pkce on; userinfo on; client_secret s3cr3t;"] {
            for text in [site(more, "auth_oidc my_idp;"), site(more, "auth_oidc my_idp;").replace("; ", ";\n").replace("{ ", "{\n")] {
                let shown = shown(&text);
                assert!(shown.contains("secret file /etc/jetgate/my_idp.secret;") && !shown.contains("s3cr3t"), "{shown}");
                assert!(!say(&text).0.contains("s3cr3t"));
            }
        }
        for end in ["\"s3cr3t\" }", "\"s3cr3t; }", "s3cr3t"] {
            let mut sources = Sources::default();
            let file = sources.add(Path::new("nginx.conf"), format!("oidc_provider x {{\nclient_secret {end}\n"));
            let shown = sources.show(&parse(&sources, file).unwrap_err()).to_string();
            assert!(!shown.contains("s3cr3t"), "{shown}");
        }
    }
}
