//! Sites of port 80 that only send everybody to HTTPS. jetgate does that by itself.
use super::{Host, Line, Sites, is_in, is_plain, last, paths, proxy::is_before_redirects, values};
use crate::pattern::Pattern;

/// Two paths that stand for all of them. Who sends both to the same place with HTTPS sends everything there.
const PATHS: [&str; 2] = ["/", "/q7/Zx_9.v"];

/// What Apache asks before the redirects of a site.
const EARLIER: &str = " location locationmatch if elseif else proxypass proxypassmatch rewriterule ";

/// The words in the last brackets of a RewriteCond or RewriteRule.
fn flags(line: &Line) -> Vec<String> {
    let text = line.words.get(3).map_or("", |word| &*word.text);
    text.trim_matches(['[', ']']).split(',').map(|flag| flag.trim().to_ascii_lowercase()).collect()
}

/// Whether a RewriteCond holds for a visitor of port 80 who asks for this name. Nothing if more than the name decides.
fn holds(line: &Line, flags: &[String], name: &str) -> Option<bool> {
    let test = &*line.words.get(2)?.text;
    let (is_not, test) = test.strip_prefix('!').map_or((false, test), |rest| (true, rest));
    let value = match &*line.words.get(1)?.text {
        "%{HTTPS}" => "off",
        "%{SERVER_PORT}" => "80",
        "%{REQUEST_SCHEME}" => "http",
        "%{SERVER_NAME}" | "%{HTTP_HOST}" => name,
        // Issuers of certificates get their answer from jetgate, whatever the sites say.
        "%{REQUEST_URI}" if is_not && test.contains("acme-challenge") => return Some(true),
        _ => return None,
    };
    let is_match = match test.strip_prefix('=') {
        Some(text) => value.eq_ignore_ascii_case(text),
        None if test.starts_with(['<', '>', '-']) => return None,
        None => Pattern::new(test, flags.iter().any(|flag| flag == "nc" || flag == "nocase")).ok()?.is_match(value.as_bytes()),
    };
    Some(is_match != is_not)
}

/// The address with the parts of the path that the pattern found, or nothing if it does not fit.
fn filled(pattern: &str, path: &str, to: &str) -> Option<String> {
    let mut to = to.to_owned();
    let is_match = Pattern::new(pattern, false).ok()?.captures(path.as_bytes(), &mut |place, part| {
        to = to.replace(&format!("${place}"), &String::from_utf8_lossy(part));
    });
    is_match.then_some(to)
}

/// Where a site of port 80 sends who asks for this path of this name. Nothing if it does something else.
fn target(lines: &[Line], name: &str, path: &str) -> Option<String> {
    if last(lines, "rewriteengine").is_some_and(|word| word.text.eq_ignore_ascii_case("on")) {
        // One condition of a chain with OR is enough.
        let mut is_met = false;
        for line in lines {
            let flags = flags(line);
            match line.name() {
                // The rules of the main server join in.
                "rewriteoptions" => return None,
                "rewritecond" => {
                    is_met |= holds(line, &flags, name)?;
                    if !flags.iter().any(|flag| flag == "or" || flag == "ornext") && !std::mem::take(&mut is_met) {
                        return None;
                    }
                }
                "rewriterule" => {
                    let mut permanent = false;
                    for flag in &flags {
                        match flag.split_once('=') {
                            Some(("r" | "redirect", code)) if paths::number(code) == Some("301") => permanent = true,
                            None if is_in(" l last end ne noescape nc nocase qsa qsappend ", flag) || flag.is_empty() => {}
                            _ => return None,
                        }
                    }
                    let to = filled(&line.words.get(1)?.text, path, &line.words.get(2)?.text).filter(|_| permanent)?;
                    return Some(to.replace("%{SERVER_NAME}", name).replace("%{HTTP_HOST}", name).replace("%{REQUEST_URI}", path));
                }
                _ => {}
            }
        }
    }
    if lines.iter().any(|line| is_in(EARLIER, line.name())) {
        return None;
    }
    let first = lines.iter().find(|line| line.name().starts_with("redirect"))?;
    let redirect = paths::redirect(first)?;
    if redirect.code != "301" {
        return None;
    }
    let to = &redirect.to?.text;
    match &*redirect.from.text {
        from if redirect.is_pattern => filled(from, path, to),
        "/" => Some(format!("{to}{}", &path[1..])),
        _ => None,
    }
}

/// Whether a site of port 80 sends everybody who asks for this name to the same address with HTTPS.
fn is_sent(lines: &[Line], name: &str) -> bool {
    PATHS.iter().all(|path| {
        let to = target(lines, name, path).unwrap_or_default();
        let to = to.strip_prefix("https://").and_then(|to| to.split_at_checked(name.len()));
        // A slash too many or too few is a slip that jetgate does not repeat.
        to.is_some_and(|(host, rest)| host.eq_ignore_ascii_case(name) && rest.trim_start_matches('/') == &path[1..])
    })
}

impl<'a> Sites<'a> {
    /// Takes out the names that jetgate sends to HTTPS by itself, and each site that has no other name.
    pub(super) fn leave_out_ways_to_https(&mut self, hosts: &mut Vec<Host<'a>>) {
        let mut gone = Vec::new();
        for place in 0..hosts.len() {
            let Host { line, lines, .. } = hosts[place];
            if hosts[place].tls || !hosts[place].is_usual() {
                continue;
            }
            let names = std::mem::take(&mut hosts[place].names);
            let (needless, others): (Vec<_>, Vec<_>) = names.into_iter().partition(|name| {
                let mut secure = hosts.iter().filter(|host| host.tls && host.is_usual());
                secure.any(|host| host.has(name)) && is_plain(name, hosts) && is_sent(lines, &name.text) && !is_before_redirects(lines)
            });
            if needless.is_empty() {
                hosts[place].names = others;
                continue;
            }
            let what = if others.is_empty() {
                gone.push(line.at());
                format!("<{} {}>", self.spelled(line.at()), values(line))
            } else {
                needless.iter().map(|name| format!("http://{}", name.text)).collect::<Vec<_>>().join(", ")
            };
            hosts[place].names = others;
            self.note(line.at(), format!("\"{what}\" is not needed: visitors of port 80 are sent to HTTPS without it"));
        }
        hosts.retain(|host| !gone.contains(&host.line.at()));
    }
}
