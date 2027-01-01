//! Says in our language what the sites of Apache say.
use super::{INSTEAD, Line, Problem, RULES, Sources, Translated, Word, htaccess};
use crate::texts::is_in;
use crate::{
    load::is_public,
    nginx::{is_fetched, make, word},
    pattern::Pattern,
    tree::{At, Fix, without},
};
use std::collections::HashSet;

mod folders;
mod fronts;
mod groups;
mod headers;
mod https;
mod limits;
mod logins;
mod logs;
mod marks;
mod parts;
mod paths;
mod php;
mod plain;
mod proxy;
mod rewrite;
mod sections;
mod smaller;
pub(super) mod usual;

use marks::Asker;
use paths::{block, quoted};
pub use plain::Plain;

/// What this version cannot translate yet, and what each group decides.
/// Whoever translates one of these names takes it out of here.
const LATER: &[(&str, &[&str])] = &[
    ("It can decide who may see what, so nothing goes on without it", &["If", "ElseIf", "Else", "SSLRequire", "SSLOptions"]),
    (
        "It decides who answers, so nothing goes on without it",
        &["ProxyPassMatch", "BalancerMember", "SetHandler", "AddHandler", "Action", "ScriptAlias", "ScriptAliasMatch", "RewriteMap"],
    ),
];

/// What jetgate does by itself.
const BY_ITSELF: &str = " secdatadir sectmpdir secauditengine secauditlog secauditlogparts secauditlogtype secauditlogformat \
    secauditlogrelevantstatus secauditlogstoragedir secdebuglog secdebugloglevel secuploaddir secuploadkeepfiles secstatusengine \
    secpcrematchlimit secpcrematchlimitrecursion startservers minspareservers maxspareservers minsparethreads maxsparethreads threadsperchild threadlimit \
    serverlimit maxrequestworkers maxclients maxconnectionsperchild maxrequestsperchild maxmemfree asyncrequestworkerfactor \
    keepalive maxkeepaliverequests user group mutex pidfile scoreboardfile defaultruntimedir coredumpdirectory \
    listenbacklog acceptfilter enablesendfile enablemmap loadmodule loadfile serveradmin serversignature servertokens \
    usecanonicalname usecanonicalphysicalport hostnamelookups traceenable extendedstatus proxystatus \
    typesconfig mimemagicfile requestreadtimeout protocols protocolshonororder contentdigest fileetag \
    deflatecompressionlevel deflatebuffersize deflatememlevel deflatewindowsize deflatefilternote \
    deflatealteretag deflateinflatelimitrequestbody deflateinflateratiolimit deflateinflateratioburst brotlicompressionquality \
    brotlicompressionwindow brotlicompressionmaxinputblock brotlialteretag brotlifilternote ssietag ssilastmodified ssiaccessenable \
    davlockdb davgenericlockdb davlockdbtype davmintimeout davdepthinfinity davlockdiscovery davbasepath cgipassauth proxyfcgibackendtype \
    h2copyfiles h2direct h2earlyhint h2maxdataframelen h2maxheaderblocklen h2maxsessionstreams h2maxstreamerrors h2maxworkeridleseconds \
    h2maxworkers h2minworkers h2moderntlsonly h2outputbuffering h2padding h2proxyrequests h2push h2pushdiarysize h2pushpriority \
    h2pushresource h2serializeheaders h2streammaxmemsize h2streamtimeout h2tlscooldownsecs h2tlswarmupsize h2upgrade h2websockets \
    h2windowsize enableexceptionhook listencoresbucketsratio listentcpdeferaccept receivebuffersize sendbuffersize startthreads \
    threadstacksize flushmaxpipelined flushmaxthreshold httpprotocoloptions limitrequestline limitxmlrequestbody maxrangeoverlaps \
    maxrangereversals maxranges mergetrailers protocol registerhttpmethod seerequesttail allowencodedslashes addmoduleinfo bufferedlogs \
    logiotrackttfb cachefile mmapfile memcacheconnttl redisconnpoolttl redistimeout dumpioinput dumpiooutput identitychecktimeout \
    buffersize directorycheckhandler authncachecontext authncacheenable authncacheprovidefor authncachesocache authncachetimeout \
    balancerpersist balancerinherit balancergrowth proxyiobuffersize proxyreceivebuffersize proxy100continue proxybadheader \
    proxymaxforwards proxystatus proxyhctpsize proxywebsocketfallbacktoproxyhttp ";

/// What Apache itself only knows on Windows, NetWare or Solaris, or when it is built to look into the server.
const NOT_ON_LINUX: &str = " isapiappendlogtoerrors isapiappendlogtoquery isapicachefile isapifakeasync isapilognotsupported \
    isapireadaheadbuffer nwssltrustedcerts nwsslupgradeable securelisten maxthreads dtraceprivileges privilegesmode vhostcgiprivs \
    vhostgroup vhostprivs vhostsecure vhostuser gprofdir example scriptinterpretersource ";

/// What `translate` looks at in its own places.
pub(super) const DONE: &str = " rewriteengine rewritebase rewritecond rewriterule rewriteoptions secruleengine accessfilename customlog transferlog logformat directoryindex redirect redirectmatch redirectpermanent redirecttemp alias aliasmatch errordocument \
     virtualhost listen serverroot servername serveralias documentroot h2earlyhints sslengine sslcertificatefile \
    sslcertificatekeyfile sslcertificatechainfile sslverifyclient sslcacertificatefile sslcacertificatepath \
    sslcarevocationcheck sslcarevocationfile sslcarevocationpath define undefine header requestheader \
    expiresactive expiresdefault expiresbytype limitrequestbody dav timeout keepalivetimeout addtype adddefaultcharset \
    directory directorymatch files filesmatch location locationmatch require requireall requireany requirenone \
    order allow deny allowoverride allowoverridelist options \
    addoutputfilterbytype addoutputfilter setoutputfilter setenv setenvif setenvifnocase browsermatch browsermatchnocase \
    limit limitexcept allowmethods sslrequiressl unsetenv passenv satisfy authtype authname authuserfile authgroupfile authbasicprovider \
    proxypass proxypassreverse proxypassreversecookiedomain proxypassreversecookiepath proxypreservehost \
    proxyrequests proxysourceaddress proxytimeout proxyerroroverride proxyvia proxyaddheaders sslproxyengine sslproxyverify \
    sslproxycacertificatefile sslproxycacertificatepath sslproxymachinecertificatefile sslproxycheckpeername \
    sslproxycheckpeercn sslproxycheckpeerexpire sslproxycarevocationcheck sslproxycarevocationfile sslproxycarevocationpath \
    remoteipheader remoteipinternalproxy remoteipinternalproxylist remoteiptrustedproxy remoteiptrustedproxylist remoteipproxyprotocol \
    stricthostcheck gracefulshutdowntimeout proxyhcexpr proxyhctemplate ";

/// What is about the messages of the server itself.
const MESSAGES: &str = " errorlog errorlogformat loglevel ";

/// A site of Apache, with the addresses it answers at.
struct Host<'a> {
    line: &'a Line,
    lines: &'a [Line],
    ports: Vec<(Option<String>, u16)>,
    names: Vec<Word>,
    tls: bool,
    /// It takes what nobody else wants, because it comes first on its port.
    first: bool,
    /// The server in front says who comes, with the PROXY protocol.
    told: bool,
}

impl Host<'_> {
    /// It answers at the usual port of all addresses, and nowhere else.
    fn is_usual(&self) -> bool {
        !self.told && self.ports.iter().all(|port| *port == (None, if self.tls { 443 } else { 80 }))
    }

    fn has(&self, name: &Word) -> bool {
        self.names.iter().any(|one| one.text == name.text)
    }
}

/// Whether a site with HTTPS can write this name alone, so that jetgate sends people there from port 80.
fn is_plain(name: &Word, hosts: &[Host]) -> bool {
    let is_taken = |host: &Host| !host.tls && host.names.iter().any(|one| one.text == name.text || covers(one, name));
    !name.text.starts_with('~') && is_public(&name.text) && !hosts.iter().any(is_taken)
}

/// Whether the first name, which has signs for other ones, fits everything that the second one fits.
fn covers(wide: &Word, name: &Word) -> bool {
    if wide.text == name.text || name.text.starts_with('~') {
        return false;
    }
    match (wide.text.strip_prefix('~'), wide.text.strip_prefix('*')) {
        // A `*` may stand for nothing and for more than one sign. With `?` only one of them fits.
        (Some(pattern), _) => Pattern::new(pattern, false)
            .is_ok_and(|pattern| ["", "\u{1}\u{1}"].iter().all(|signs| pattern.is_match(name.text.replace('*', signs).as_bytes()))),
        (_, Some(end)) => name.text.ends_with(end),
        _ => false,
    }
}

/// Whether one of these lines or of those inside them is like this.
fn has_line(lines: &[Line], is_one: &dyn Fn(&Line) -> bool) -> bool {
    lines.iter().any(|line| is_one(line) || line.block.as_deref().is_some_and(|inner| has_line(inner, is_one)))
}

pub struct Sites<'a> {
    pub said: Translated,
    sources: &'a Sources,
    main: &'a [Line],
    /// What stands anywhere in the file. Each of its lines can ask, so the answers are found once.
    has: parts::Anywhere,
    /// The variables that a line goes by.
    read: HashSet<String>,
    /// Names that got their answer, which is given once.
    told: HashSet<String>,
    by_itself: Vec<At>,
    for_tls: Vec<At>,
    messages: Vec<At>,
    /// Variables that only old browsers need.
    for_old: Vec<At>,
    /// The lines `log-format` that go above the sites.
    formats: Vec<Line>,
    /// The maps that say what a variable is.
    maps: Vec<Line>,
    /// Whether one of them goes by the address that was asked for.
    asks: bool,
    groups: Vec<groups::Group<'a>>,
    /// The addresses that `ProxyPass` keeps from applications.
    kept: Vec<String>,
}

/// The lines with this name.
fn all<'a>(lines: &'a [Line], name: &'static str) -> impl DoubleEndedIterator<Item = &'a Line> {
    lines.iter().filter(move |line| line.name() == name)
}

/// The first value of the last line with this name, which is the one that counts.
fn last<'a>(lines: &'a [Line], name: &'static str) -> Option<&'a Word> {
    all(lines, name).next_back()?.words.get(1)
}

fn values(line: &Line) -> String {
    line.words[1..].iter().map(|word| &*word.text).collect::<Vec<_>>().join(" ")
}

/// Splits `10.0.0.1:80`, `*:80`, `[::1]:80`, `80` and `*`. An address that means all of them is none.
fn address(text: &str) -> (Option<String>, Option<u16>) {
    let (address, port) = match text.rsplit_once(':') {
        Some((address, port)) if !address.contains(':') || address.ends_with(']') => (address, port),
        None if text.bytes().all(|byte| byte.is_ascii_digit()) => ("*", text),
        _ => (text, "*"),
    };
    let is_all = matches!(address, "*" | "_default_" | "0.0.0.0" | "[::]" | "");
    ((!is_all).then(|| address.to_owned()), port.parse().ok())
}

/// `https://example.com:443` as a name alone.
fn name(from: &Word) -> Word {
    let text = from.text.split_once("://").map_or(&*from.text, |(_, rest)| rest);
    let text = text.split_once(':').map_or(text, |(name, _)| name).trim_end_matches(['/', '.']).to_ascii_lowercase();
    let is_simple = !text.contains('?') && !text.strip_prefix("*.").unwrap_or(&text).contains('*');
    if is_simple {
        return word(from, text);
    }
    word(from, pattern(&text))
}

/// A name with signs for other ones, as a pattern.
fn pattern(name: &str) -> String {
    format!("~^{}$", name.replace('.', "\\.").replace('*', ".*").replace('?', "."))
}

impl<'a> Sites<'a> {
    pub fn new(sources: &'a Sources, main: &'a [Line]) -> Self {
        let mut read = HashSet::new();
        marks::read(main, &mut read);
        Self {
            said: Translated::default(),
            sources,
            main,
            has: parts::Anywhere::new(main),
            read,
            told: HashSet::new(),
            by_itself: Vec::new(),
            for_tls: Vec::new(),
            messages: Vec::new(),
            for_old: Vec::new(),
            formats: Vec::new(),
            maps: Vec::new(),
            asks: false,
            groups: Vec::new(),
            kept: Vec::new(),
        }
    }

    /// A name as the user wrote it. The lines only have it in small letters.
    fn spelled(&self, at: At) -> String {
        let line = self.sources.line(at);
        line.chars().skip(at.column as usize).take(at.length as usize).collect()
    }

    pub fn wrong(&mut self, at: At, text: impl Into<String>, fix: impl Into<String>) {
        self.said.problems.push(Problem::new(at, text, Fix::Do(fix.into())));
    }

    pub fn note(&mut self, at: At, text: impl Into<String>) {
        self.said.notes.push(Problem::note(at, text));
    }

    /// Whether this is said for the first time.
    pub fn is_new(&mut self, about: &str) -> bool {
        self.told.insert(about.to_owned())
    }

    /// The addresses that a site has. `*:80` is only as wide as the line `Listen` for that port.
    fn ports(&mut self, line: &Line) -> Vec<(Option<String>, u16)> {
        let hears: Vec<_> = all(self.main, "listen").filter_map(|line| Some(address(&line.words.get(1)?.text))).collect();
        let mut out = Vec::new();
        for word in &line.words[1..] {
            let (own, port) = address(&word.text);
            let ports: Vec<u16> = port.map_or_else(|| hears.iter().filter_map(|(_, port)| *port).collect(), |port| vec![port]);
            for port in ports {
                let here: Vec<_> = hears.iter().filter(|(_, other)| *other == Some(port)).map(|(address, _)| address.clone()).collect();
                if here.is_empty() {
                    self.note(word.at, format!("Apache does not listen on port {port}, so nobody got here. jetgate opens this port"));
                }
                if own.is_some() || here.is_empty() || here.contains(&None) {
                    out.push((own.clone(), port));
                } else {
                    out.extend(here.into_iter().map(|address| (address, port)));
                }
            }
        }
        out.dedup();
        out
    }

    fn host(&mut self, line: &'a Line, lines: &'a [Line], ports: Vec<(Option<String>, u16)>) -> Host<'a> {
        let own = all(lines, "servername").next_back().or_else(|| all(self.main, "servername").next_back());
        let mut names: Vec<Word> = Vec::new();
        for from in own.into_iter().chain(all(lines, "serveralias")).flat_map(|line| &line.words[1..]) {
            let name = name(from);
            if !names.iter().any(|other| other.text == name.text) {
                names.push(name);
            }
        }
        let engine = last(lines, "sslengine").or_else(|| last(self.main, "sslengine")).map(|word| word.text.to_ascii_lowercase());
        let has_certificate = last(lines, "sslcertificatefile").is_some();
        let tls = engine.map_or(has_certificate && ports.iter().any(|(_, port)| *port == 443), |engine| engine == "on");
        Host { line, lines, ports, names, tls, first: false, told: false }
    }

    /// All sites, and the main server for the ports where no other one answers.
    fn hosts(&mut self) -> Vec<Host<'a>> {
        let main = self.main;
        let mut hosts = Vec::new();
        for line in all(main, "virtualhost") {
            let ports = self.ports(line);
            hosts.push(self.host(line, line.block.as_deref().unwrap_or_default(), ports));
        }
        let mut seen = HashSet::new();
        for host in &mut hosts {
            let comes_first = host.ports.iter().filter(|port| seen.insert((*port).clone())).count() > 0;
            host.first = comes_first && (host.names.is_empty() || !self.is_strict(host.lines));
        }
        self.taken(&mut hosts);
        let files = all(main, htaccess::MAIN).next().and_then(|line| line.block.as_deref()).unwrap_or_default();
        for line in all(main, "listen") {
            let Some((own, Some(port))) = line.words.get(1).map(|word| address(&word.text)) else { continue };
            if hosts.iter().any(|host| host.ports.iter().any(|(_, other)| *other == port)) {
                continue;
            }
            match last(main, "documentroot") {
                Some(_) if port != 443 || last(main, "sslengine").is_some() => {
                    let mut host = self.host(line, files, vec![(own, port)]);
                    host.first = true;
                    hosts.push(host);
                }
                _ => self.note(line.at(), format!("no site answers on port {port}, so jetgate leaves it closed")),
            }
        }
        let told: Vec<_> = hosts.iter().map(|host| fronts::is_told(host, &hosts, main)).collect();
        hosts.iter_mut().zip(told).for_each(|(host, told)| host.told = told);
        hosts
    }

    /// Apache takes the first site with a name that fits, also by `*`. jetgate looks for the exact name first, so a later site loses such a name.
    fn taken(&mut self, hosts: &mut [Host]) {
        for at in 1..hosts.len() {
            let (before, rest) = hosts.split_at_mut(at);
            let (host, mut lost) = (&mut rest[0], Vec::new());
            for name in &host.names {
                let wins = |port: &(Option<String>, u16)| {
                    before.iter().filter(|one| one.ports.contains(port)).flat_map(|one| &one.names).find(|one| covers(one, name))
                };
                let winners: Vec<_> = host.ports.iter().filter_map(wins).collect();
                let Some(wide) = winners.first() else {
                    continue;
                };
                let (name_shown, wide_shown) = (self.spelled(name.at), self.spelled(wide.at));
                let text = format!(
                    "Apache gives {name_shown} to the site above that has the name {wide_shown}, because the first site that fits counts"
                );
                let fix = format!("To use this site for {name_shown}, move it above the other one");
                if winners.len() == host.ports.len() {
                    self.note(name.at, format!("{text}. jetgate does the same. {fix}"));
                    lost.push(name.text.clone());
                } else {
                    let text =
                        format!("{text}. That is so for some of the ports of this site only, and jetgate has one answer for all of them");
                    self.wrong(name.at, text, format!("{fix}, or write one <VirtualHost> for each port"));
                }
            }
            host.names.retain(|name| !lost.contains(&name.text));
            // A name such as `b.*` is a pattern here, and those are asked last, in their order. So whoever comes after it is one too.
            let near = before.iter().filter(|one| one.ports.iter().any(|port| host.ports.contains(port)));
            if near.flat_map(|one| &one.names).any(|one| one.text.starts_with('~')) {
                host.names.iter_mut().filter(|name| name.text.starts_with('*')).for_each(|name| name.text = pattern(&name.text));
            }
        }
    }

    /// A condition that goes by the address as it was sent does not see that `%2F` becomes a slash behind it. Apache answers 404 to such an
    /// address, unless a line says something else. With `NoDecode` only an application gets it.
    fn slashes(&self, host: &Host, made: &[Line]) -> Option<Line> {
        let says = last(host.lines, "allowencodedslashes").or_else(|| last(self.main, "allowencodedslashes"));
        let says = says.map(|word| word.text.to_ascii_lowercase()).unwrap_or_default();
        let asks = |line: &Line| line.name() == "if" && line.words.iter().any(|word| word.text.contains("{request}"));
        if says == "on" || !has_line(made, &asks) {
            return None;
        }
        let about = &host.line.words[0];
        let words = |all: &[&str]| all.iter().map(|text| word(about, *text)).collect::<Vec<_>>();
        let mut head = words(&["if", "{path.raw}", "~*", "%2f"]);
        if says == "nodecode" {
            let hands_on = |line: &Line| line.name() == "app";
            if made.iter().any(hands_on) {
                return None;
            }
            let blocks = made.iter().filter(|line| line.name().starts_with('/') && line.block.iter().flatten().any(hands_on));
            let start = |word: &Word| match word.text.strip_suffix('*') {
                Some(start) => quoted(start),
                None => format!("{}$", quoted(&word.text)),
            };
            let apps: Vec<_> = blocks.flat_map(|line| line.words.iter().map(start)).collect();
            if !apps.is_empty() {
                head.extend(words(&["and", "{path}", "!~", &format!("^(?:{})", apps.join("|"))]));
            }
        }
        Some(block(head, vec![make(host.line, "respond", words(&["404"]))]))
    }

    /// `NAME` has HTTPS, and sends people there from port 80. `http://NAME` and `https://NAME` have only one of them.
    fn head(&mut self, host: &Host, hosts: &[Host], out: &mut Vec<Line>) -> Vec<Word> {
        let here = &host.line.words[0];
        let mut names = Vec::new();
        if host.is_usual() {
            for name in &host.names {
                let start = if !host.tls {
                    "http://"
                } else if is_plain(name, hosts) {
                    ""
                } else {
                    "https://"
                };
                names.push(word(name, format!("{start}{}", name.text)));
            }
            if host.first {
                names.push(word(here, if host.tls { "https://*" } else { "http://*" }));
            }
        } else {
            for (address, port) in &host.ports {
                let address = address.as_ref().map_or_else(|| port.to_string(), |address| format!("{address}:{port}"));
                let flags = [(host.tls, "tls"), (host.told, "proxy"), (host.first, "default")];
                let flags = flags.into_iter().filter(|(is_on, _)| *is_on).map(|(_, flag)| word(here, flag));
                out.push(make(host.line, "listen", std::iter::once(word(here, address)).chain(flags).collect()));
            }
            names = host.names.clone();
            if names.is_empty() && host.first {
                names.push(word(here, "*"));
            }
        }
        let commas = names.len().saturating_sub(1);
        names.iter_mut().take(commas).for_each(|name| name.comma = true);
        names
    }

    fn certificate(&mut self, host: &Host, out: &mut Vec<Line>) {
        let of = |name| if all(host.lines, name).next().is_some() { all(host.lines, name) } else { all(self.main, name) };
        let files: Vec<_> = of("sslcertificatefile").filter_map(|line| line.words.get(1)).collect();
        let keys: Vec<_> = of("sslcertificatekeyfile").filter_map(|line| line.words.get(1)).collect();
        let chain = of("sslcertificatechainfile").filter_map(|line| line.words.get(1)).next();
        let can_get = !host.names.is_empty() && host.names.iter().all(|name| !name.text.contains(['*', '~']) && is_public(&name.text));
        for (at, file) in files.iter().enumerate() {
            if is_fetched(&file.text) && can_get {
                self.note(file.at, "jetgate gets and renews this certificate by itself, so nothing else has to do it any more");
                return;
            }
            let key = keys.get(at).unwrap_or(file);
            out.push(make(host.line, "certificate", vec![self.path(file), self.path(key)]));
        }
        if let (Some(chain), Some(file)) = (chain, files.first()) {
            self.wrong(
                chain.at,
                format!("jetgate reads a certificate and its chain from one file, and here the chain is in {}", chain.text),
                format!(
                    "Put both into one file: cat {} {} > {}.full. Write that file as SSLCertificateFile, and take out this line.",
                    file.text, chain.text, file.text
                ),
            );
        }
    }

    /// Which certificates visitors need, as far as the whole site needs them.
    fn visitors(&mut self, host: &Host<'a>, out: &mut Vec<Line>) {
        let places = [host.lines, self.main];
        let of = |name| places.into_iter().find_map(|lines| last(lines, name));
        let is = |asked: &Word, text: &str| asked.text.eq_ignore_ascii_case(text);
        let Some(asked) = of("sslverifyclient").filter(|asked| !is(asked, "none")) else { return };
        if !is(asked, "require") && !is(asked, "optional") {
            let text = "jetgate lets in nobody with a certificate that it could not check";
            return self.wrong(
                asked.at,
                text,
                "Write SSLVerifyClient optional, with the certificate of the authority in SSLCACertificateFile",
            );
        }
        let Some(file) = of("sslcacertificatefile") else {
            let text = "jetgate reads the certificates of authorities from one file, and no line names it";
            return self.wrong(asked.at, text, "Put them into one file, and write SSLCACertificateFile with its path");
        };
        let mut words = vec![self.path(file)];
        words.extend(is(asked, "optional").then(|| word(asked, "optional")));
        words.extend(self.revoked(["SSLCARevocationCheck", "SSLCARevocationFile", "SSLCARevocationPath"], places));
        out.push(make(host.line, "client-certificates", words));
    }

    /// The words for lists of revoked certificates. Apache looks at them only if a line says so.
    pub fn revoked(&mut self, names: [&'static str; 3], places: [&'a [Line]; 2]) -> Vec<Word> {
        let of = |name: &str| places.into_iter().find_map(|lines| lines.iter().rfind(|line| line.name().eq_ignore_ascii_case(name)));
        let [check, file, folder] = names;
        let Some(asked) = of(check).filter(|line| line.words.get(1).is_some_and(|word| !word.text.eq_ignore_ascii_case("none"))) else {
            return Vec::new();
        };
        let (text, fix) = if !values(asked).eq_ignore_ascii_case("chain") {
            let text = format!("jetgate looks for each certificate of the chain in the lists, and \"{}\" asks for less", self.shown(asked));
            (text, format!("Write {check} chain, and put a list of each authority into the file"))
        } else if let Some(folder) = of(folder) {
            let text = format!("jetgate reads lists of revoked certificates from one file, and \"{}\" names a folder", self.shown(folder));
            (text, format!("Put the lists into one file, and write {file} with its path"))
        } else if let Some(lists) = of(file).and_then(|line| line.words.get(1)) {
            return vec![word(lists, "revoked"), self.path(lists)];
        } else {
            ("no line names the file with the lists of revoked certificates".to_owned(), format!("Write {file} with its path"))
        };
        self.once(asked.at(), text, Some(&fix));
        Vec::new()
    }

    /// A path without `/` at its start belongs below the folder of `ServerRoot`.
    pub fn path(&mut self, from: &Word) -> Word {
        if from.text.starts_with('/') {
            return word(from, crate::value::plain(&usual::clean(&from.text)));
        }
        match last(self.main, "serverroot") {
            Some(root) => word(from, crate::value::plain(&usual::clean(&format!("{}/{}", root.text, from.text)))),
            None => {
                let text = format!("nothing says in which folder {} is", from.text);
                self.wrong(from.at, text, format!("Write the whole path, such as /etc/apache2/{}", from.text));
                from.clone()
            }
        }
    }

    /// Says why a line stays out: it has no meaning here, it comes later, or nobody knows it.
    fn other(&mut self, line: &'a Line) {
        let name = line.name();
        if is_in(logins::NAMES, name) || matches!(name, "satisfy" | "limit" | "limitexcept" | "allowmethods" | "sslrequiressl") {
            let text = format!("\"{}\" stands outside of a section, where Apache does not know it", self.shown(line));
            return self.wrong(line.at(), text, "Write it into the <Directory> or <Location> that it is about");
        }
        // The reader makes names with a space itself.
        if is_in(DONE, name) || name.contains(' ') || proxy::is_open(line) || groups::is_about_one(line) {
            return;
        }
        if parts::about(line).is_some() || php::is_about(line) {
            return;
        }
        if php::is_worker(line) {
            return self.worker(line);
        }
        // Rules of `<Proxy>`, which `sections` reads.
        if name == "proxy" && line.words.get(1).is_some_and(|about| about.text.starts_with('/')) {
            return;
        }
        // jetgate runs no program because of the ending of a name.
        if name == "removehandler" {
            return self.by_itself.push(line.at());
        }
        if self.usual(line) {
            return;
        }
        if name == "xbithack" {
            if !values(line).eq_ignore_ascii_case("off") {
                self.once(
                    line.at(),
                    "XBitHack fills in pages by the rights of their files, and jetgate goes by the names".to_owned(),
                    Some("Give these pages an ending of their own, and write: AddOutputFilter INCLUDES .shtml"),
                );
            }
            return;
        }
        if name == "sethandler" && values(line).eq_ignore_ascii_case("balancer-manager") {
            let text = "jetgate has no page that shows and changes the servers of a balancer".to_owned();
            let fix = "Take the section out. \"jetgate pause\" takes a server out for a while, and in our own language the line \"metrics\" \
                shows how all servers are";
            return self.once(line.at(), text, Some(fix));
        }
        if name.starts_with("remoteip") {
            return self.fronts_left(line);
        }
        if name == "serverpath" {
            // A site found by the start of the path, for browsers that do not send its name.
            return self.for_old.push(line.at());
        }
        if name == "error" {
            let text = format!("the file says itself that something is not right: {}", values(line));
            return self.wrong(line.at(), text, "Apache does not start either while this line counts. Do what it says, or take it out");
        }
        if is_in(NOT_ON_LINUX, name) {
            let text = format!("Apache does not know \"{}\" on Linux either", self.shown(line));
            return self.once(line.at(), text, Some("Take the line out"));
        }
        if is_in(BY_ITSELF, name) {
            self.by_itself.push(line.at());
        } else if is_in(MESSAGES, name) {
            self.messages.push(line.at());
        } else if name.starts_with("ssl") && !LATER.iter().any(|(_, names)| names.iter().any(|one| one.eq_ignore_ascii_case(name))) {
            self.for_tls.push(line.at());
        } else if name.starts_with("sec") {
            if self.is_new("rules outside of a file") {
                self.wrong(
                    line.at(),
                    "jetgate reads the rules of ModSecurity only from files of their own",
                    "Write the lines that begin with Sec into a file, and name it in this place: Include /etc/apache2/rules.conf",
                );
            }
        } else if name == "ifmodule" {
            if self.is_new(&format!("ifmodule {}", values(line))) {
                self.note(line.at(), format!("the module {} is not loaded, so what stands in here does nothing", values(line)));
            }
        } else {
            let later = LATER.iter().find_map(|(why, names)| Some((why, names.iter().find(|one| one.eq_ignore_ascii_case(name))?)));
            let shown = |name: &str| match (&line.block, values(line)) {
                (Some(_), values) => format!("<{name} {values}>"),
                (None, values) => format!("{name} {values}"),
            };
            if !self.is_new(name) {
                return;
            }
            match later {
                Some((why, name)) => self.wrong(
                    line.at(),
                    format!("this version cannot translate \"{}\" yet", shown(name)),
                    format!("{why}. Write the sites in our own language for now. See all words with: jetgate words"),
                ),
                None => self.wrong(
                    line.at(),
                    format!("jetgate does not know \"{}\", so what it does would be missing", shown(&self.spelled(line.at()))),
                    match without(line, INSTEAD) {
                        Fix::Do(text) => text,
                        _ => "Take the line out if it is a slip. If you can do without it, write \"# jetgate: skip\" above it.".to_owned(),
                    },
                ),
            }
        }
    }

    /// What the lines of ModSecurity say about the whole server or about one site.
    fn firewall(&mut self, lines: &'a [Line], out: &mut Vec<Line>) {
        let is_main = std::ptr::eq(lines, self.main);
        let is_about = |line: &&'a Line| matches!(line.name(), "secruleengine" | RULES);
        let Some(first) = lines.iter().find(is_about) else {
            if is_main {
                // Requests were not checked before. The first step shows what would be refused, and refuses nothing.
                let at = Word { at: lines.first().map(Line::at).unwrap_or_default(), ..Word::default() };
                let remarks = vec![
                    "Apache did not check requests here. Now everything is checked, and what looks like an attack is".to_owned(),
                    "written to the log but still let through. When the log is clean, take this line out.".to_owned(),
                ];
                out.push(Line { words: vec![word(&at, "rules"), word(&at, "watch")], block: None, remarks });
            }
            return;
        };
        // The last word about it counts, and a site begins with what holds for all of them.
        let above = if is_main { &[][..] } else { self.main };
        let (mut files, mut says, mut in_files) = (Vec::new(), None, "");
        for line in above.iter().chain(lines).filter(is_about) {
            if line.name() == RULES {
                files.extend(line.words.get(1).cloned());
                if let Some(engine) = line.words.get(2).filter(|engine| !engine.text.is_empty()) {
                    (says, in_files) = (Some(engine), &engine.text);
                }
            } else {
                says = line.words.get(1);
            }
        }
        let says = says.map_or(String::new(), |word| word.text.to_lowercase());
        if says == "on" && !files.is_empty() && in_files != "on" {
            let text = "the firewall goes by the files with the rules, and they do not say \"SecRuleEngine On\"";
            return self.wrong(first.at(), text, "Write SecRuleEngine On into the first of these files, and take it out here");
        }
        let start = match &*says {
            "off" => vec!["off"],
            "detectiononly" => vec!["watch"],
            _ if files.is_empty() => vec!["on"],
            _ => Vec::new(),
        };
        if says == "off" {
            files.clear();
        }
        let words = start.into_iter().map(|text| word(&first.words[0], text)).chain(files.iter().map(|file| word(file, &*file.text)));
        out.push(make(first, "rules", words.collect()));
    }

    pub fn translate(&mut self) {
        let mut hosts = self.hosts();
        self.leave_out_ways_to_https(&mut hosts);
        self.balancers(&hosts);
        let mut top = Vec::new();
        self.settings(self.main, &mut top);
        self.ending(&mut top);
        self.firewall(self.main, &mut top);
        let mut shared = Vec::new();
        self.sections(self.main, (self.main, &[]), None, &mut shared);
        let every_site_asks = std::mem::take(&mut self.asks);
        let mut sites = Vec::new();
        for host in &hosts {
            let mut lines = Vec::new();
            let names = self.head(host, &hosts, &mut lines);
            if names.is_empty() {
                self.note(host.line.at(), "this site has no name, and another one takes what is left: nobody can reach it");
                continue;
            }
            if host.tls {
                self.certificate(host, &mut lines);
                self.visitors(host, &mut lines);
            }
            let start = lines.len();
            self.settings(host.lines, &mut lines);
            if !std::ptr::eq(host.lines, self.main) {
                self.firewall(host.lines, &mut lines);
            }
            let apps = self.apps(host.lines);
            self.kept.clear();
            let site = last(host.lines, "documentroot").or_else(|| last(self.main, "documentroot"));
            let site = site.map(|root| self.path(root).text.trim_end_matches('/').to_owned()).unwrap_or_default();
            // The lines of the main server stand outside of all blocks.
            let rules = if host.line.name() == "virtualhost" { host.lines } else { self.main };
            let first = self.server_rules(rules, &site);
            // Nobody gets to the files of a site that sends everybody away.
            if let Some(mut blocks) = self.ways(host.lines, &apps, &mut lines) {
                let behind_ways = lines.len();
                // An application for all addresses takes the place of the files.
                let root = last(host.lines, "documentroot").or_else(|| last(self.main, "documentroot"));
                let root = root.filter(|_| !apps.is_for_all()).map(|root| self.path(root));
                blocks.extend(apps.blocks);
                let folder = root.as_ref().map(|root| root.text.trim_end_matches('/').to_owned());
                lines.extend(root.map(|root| make(host.line, "files", vec![root])));
                self.kept(host.lines, &mut lines);
                let mut own = Vec::new();
                for line in self.main {
                    self.filled_in(line, (host.lines, None), &mut own);
                }
                if !std::ptr::eq(host.lines, self.main) {
                    self.sections(host.lines, (host.lines, &[]), None, &mut own);
                }
                let all: Vec<_> = shared.iter().chain(&own).collect();
                // Apache leads away with `Redirect` before it looks into a folder.
                let steps = self.rewrites(&all, folder.as_deref(), &blocks);
                lines.splice(behind_ways..behind_ways, steps);
                self.merge(&all, folder.clone(), blocks, host.line, &mut lines);
                self.no_source(host.line, folder.as_deref(), &top, &mut lines);
                self.unused(&own);
            }
            lines.splice(start..start, first);
            if let Some(line) = self.slashes(host, &lines[start..]) {
                lines.insert(start, line);
            }
            if std::mem::take(&mut self.asks) || every_site_asks {
                // `{path}` becomes the file that was found, or the page of an error, before the answer goes out.
                let about = &host.line.words[0];
                lines.insert(start, make(host.line, "set", vec![word(about, marks::ASKED), word(about, "{path}")]));
            }
            if host.first && !host.names.is_empty() {
                self.said.first_by_chance.push(host.line.at());
            }
            sites.push(Line { words: names, block: Some(lines), remarks: host.line.remarks.clone() });
        }
        self.unused(&shared);
        let formats = self.formats();
        self.said.lines = std::mem::take(&mut self.maps);
        self.said.lines.extend(formats);
        self.said.lines.extend(top);
        self.said.lines.extend(sites);
        for (lines, why) in [
            (std::mem::take(&mut self.by_itself), "jetgate does this by itself or has no use for it"),
            (std::mem::take(&mut self.for_tls), "TLS is safe here without these lines"),
            (std::mem::take(&mut self.messages), "jetgate writes its messages where the system collects them"),
            (std::mem::take(&mut self.for_old), "only browsers from before 2010 need this"),
        ] {
            let mut names: Vec<_> = lines.iter().map(|at| self.spelled(*at)).collect();
            names.sort_unstable();
            names.dedup();
            if let Some(at) = lines.first() {
                self.note(*at, format!("{why}: {}", names.join(", ")));
            }
        }
    }

    /// The lines that mean the same above the sites and in one of them.
    fn settings(&mut self, lines: &'a [Line], out: &mut Vec<Line>) {
        self.fronts(lines, out);
        // An explicit On in a virtual host overrides Off in the main file.
        let mut hints = None;
        for line in all(lines, "h2earlyhints") {
            let value = values(line).to_ascii_lowercase();
            if matches!(value.as_str(), "on" | "off") {
                hints = Some(make(line, "early-hints", vec![word(&line.words[1], value)]));
            } else {
                self.wrong(
                    line.at(),
                    format!("expected On or Off in \"{}\"", self.shown(line)),
                    "Write H2EarlyHints On to send early hints, or H2EarlyHints Off to leave them out",
                );
            }
        }
        out.extend(hints);
        self.logs(lines, out);
        self.answers(lines, Asker { what: "about a header", site: lines, around: &[], is_early: false }, out);
        self.pages(lines, out);
        let around = [self.main];
        self.smaller(lines, if std::ptr::eq(lines, self.main) { &[] } else { &around }, out);
        self.marks(lines);
        for line in lines {
            self.other(line);
        }
    }
}
