//! Certificates that the server gets and renews by itself. One thread orders them, and the workers answer when an issuer checks a name.
mod files;
mod list;
mod local;

pub use files::{Files, Stamp, stamp};
pub use list::{list, numbers};
pub use local::{authority, root};

use crate::{clock, faults, say, setup::Live};
use certificates::{Control, Dns, DnsHost, Event, Issuer, Settings, Wanted, Way, covers, run};
use config::{
    model::{self, Certificate, Config},
    tree::At,
};
use local::Local;
use std::{
    collections::HashMap,
    env,
    fs::{self, DirBuilder, File},
    io,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{self, Path},
    process,
    sync::{Arc, Mutex, PoisonError},
    thread,
    time::Duration,
};
use tls::rustls::{RootCertStore, pki_types::CertificateDer};

pub use config::containers::state;

/// One certificate that is wanted, and what has become of it.
struct Order {
    wanted: Wanted,
    /// The numbers of the sites that show it.
    sites: Vec<usize>,
    /// Those in use and their names. There are several until there is one for all names.
    shown: Vec<(Vec<String>, tls::Certificate)>,
    /// The last problem that was said.
    said: String,
}

/// What keeps names from having a good certificate, for whoever asks.
#[derive(Default)]
pub struct Troubles {
    /// Why there is no new one for a name, and when the next try is.
    orders: Mutex<HashMap<String, (String, u64)>>,
    /// Why the files that somebody else writes cannot be used, by the number of the site.
    files: Mutex<HashMap<usize, String>>,
}

impl Troubles {
    fn of_name(&self, name: &str) -> Option<String> {
        let orders = self.orders.lock().unwrap_or_else(PoisonError::into_inner);
        let (why, again) = orders.get(name)?;
        Some(if *again > 0 { format!("{why} Next try: {}.", clock::date(*again)) } else { why.clone() })
    }

    fn of_site(&self, site: usize) -> Option<String> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner).get(&site).cloned()
    }

    fn note_files(&self, sites: &[usize], why: Option<&str>) {
        let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        for &site in sites {
            match why {
                Some(why) => _ = files.insert(site, why.to_owned()),
                None => _ = files.remove(&site),
            }
        }
    }
}

struct Keeper {
    live: Arc<Live>,
    orders: Vec<Order>,
}

/// A thread that gets something from others for as long as the server runs, such as certificates.
pub struct Running {
    pub control: Arc<Control>,
    pub thread: thread::JoinHandle<()>,
}

impl Running {
    /// It ends within a second, and nobody has to wait for it.
    pub fn stop(&self) {
        self.control.stop();
    }
}

/// Uses the certificates that are stored, and starts the thread that gets the others and renews all of them. The one from `before`
/// has to end first, because they write to the same folder.
pub fn start(live: Arc<Live>, base: &Path, before: Option<Running>) -> Option<Running> {
    before.iter().for_each(Running::stop);
    let is_start = before.is_none();
    let mut local = Local::new(&live);
    local.iter_mut().for_each(Local::look);
    let mut keeper = Keeper::new(live, base);
    if keeper.orders.is_empty() {
        let mut local = local?;
        let control = Arc::<Control>::default();
        let own = control.clone();
        let thread = thread::spawn(move || {
            before.into_iter().for_each(|before| _ = before.thread.join());
            local.keep(&own);
        });
        return Some(Running { control, thread });
    }
    let wanted: Vec<_> = keeper.orders.iter().map(|order| order.wanted.clone()).collect();
    let answers = keeper.live.ports.answers.clone();
    let state = state();
    let folder = path::absolute(state.join("certificates")).unwrap_or_else(|_| state.join("certificates"));
    let roots = roots();
    let settings =
        |control| Settings { folder: folder.clone(), roots: roots.clone(), control, clock: Box::new(|| clock::since_1970() / 1000) };
    // A run that is stopped before it begins only tells what is stored.
    let stopped = Arc::new(Control::default());
    stopped.stop();
    run(&settings(stopped), &wanted, &answers, |place, event| keeper.take(place, event, true));
    for Order { wanted, sites, .. } in keeper.orders.iter().filter(|order| is_start && order.shown.is_empty()) {
        let from = wanted.issuer.directory.split('/').nth(2).unwrap_or_default();
        say::info!(
            "{}: waiting for the certificate from {from}. Until it is here, {}.",
            wanted.names.join(", "),
            meanwhile(&keeper.live.config, sites)
        );
    }
    let control = Arc::<Control>::default();
    let settings = settings(control.clone());
    let thread = thread::spawn(move || {
        // It has to renew also while the others wait for their issuer.
        let own = Arc::<Control>::default();
        let stopper = own.clone();
        let house = local.map(|mut local| thread::spawn(move || local.keep(&stopper)));
        before.into_iter().for_each(|before| _ = before.thread.join());
        wait_for(&settings.folder, &settings.control, |why| {
            say::warning!("{why}");
            keeper.orders.iter().for_each(|order| keeper.note(&order.wanted.names, why, 0));
        });
        let mut look = || run(&settings, &wanted, &answers, |place, event| keeper.take(place, event, false));
        faults::again(&mut look, |pause| _ = settings.control.wait(pause));
        own.stop();
        house.into_iter().for_each(|house| _ = house.join());
    });
    Some(Running { control, thread })
}

/// What visitors get as long as there is no certificate for these sites.
fn meanwhile(config: &Config, sites: &[usize]) -> &'static str {
    let is_website = |site: &usize| *site < config.sites.len();
    match (sites.iter().any(is_website), sites.iter().all(is_website)) {
        (_, true) => "visitors get the site with http:// only",
        (true, _) => "visitors get the website with http:// only, and nobody gets in with tls://",
        _ => "nobody gets in",
    }
}

impl Keeper {
    /// Each site gets a certificate. Those on several ports that share a name share the certificate too.
    fn new(live: Arc<Live>, base: &Path) -> Self {
        // The second one has the order that each name belongs to.
        let (mut orders, mut places): (Vec<Order>, HashMap<String, usize>) = Default::default();
        for (number, tls) in live.config.all_tls() {
            let Certificate::Automatic { issuer, names, files } = &tls.certificate else { continue };
            let place = names.iter().find_map(|name| places.get(name)).copied().unwrap_or(orders.len());
            if place == orders.len() {
                let issuer = issuer_from(&live.config.issuers[*issuer], base);
                let wanted = Wanted { names: Vec::new(), issuer, profile: None, files: Vec::new() };
                orders.push(Order { wanted, sites: Vec::new(), shown: Vec::new(), said: String::new() });
            }
            orders[place].sites.push(number);
            for pair in files {
                let pair = pair.below(base);
                let pair = (pair.chain, pair.key, pair.password);
                let known = &mut orders[place].wanted.files;
                if !known.contains(&pair) {
                    known.push(pair);
                }
            }
            for name in names {
                places.entry(name.clone()).or_insert_with(|| {
                    orders[place].wanted.names.push(name.clone());
                    place
                });
            }
        }
        Self { live, orders }
    }

    /// Keeps what has gone wrong for whoever asks.
    fn note(&self, names: &[String], why: &str, again: u64) {
        let mut orders = self.live.ports.troubles.orders.lock().unwrap_or_else(PoisonError::into_inner);
        orders.extend(names.iter().map(|name| (name.clone(), (why.to_owned(), again))));
    }

    /// Has the workers use what is new for this order. At the start nothing is said, because the thread tells all of it once more.
    fn take(&mut self, place: usize, event: Event, is_start: bool) {
        match &event {
            Event::Ready { names, .. } => {
                // The certificate may have the names of other orders too, and those have their own troubles.
                let (orders, own) = (&self.live.ports.troubles.orders, &self.orders[place].wanted.names);
                let mut orders = orders.lock().unwrap_or_else(PoisonError::into_inner);
                orders.retain(|name, _| !(own.contains(name) && covers(names, name)));
            }
            Event::Failed { names, why, again } => self.note(names, why, *again),
            Event::Proof(answer) => return self.live.mates.iter().for_each(|mates| mates.hand_on(answer)),
            Event::Left(why) => return say::warning!("{why}"),
        }
        let order = &mut self.orders[place];
        match event {
            Event::Ready { names, chain, key, until } => {
                if order.shown.iter().any(|(_, shown)| shown.chain() == chain) {
                    return;
                }
                let certificate = match tls::Certificate::from_der(chain, &key) {
                    Ok(certificate) => certificate,
                    Err(problem) => return say::error!("{}: the new certificate cannot be used. {problem}", names.join(", ")),
                };
                let (names, mut lacks): (Vec<_>, Vec<_>) = order.wanted.names.iter().cloned().partition(|name| covers(&names, name));
                order.shown.retain(|(names, _)| {
                    let before = lacks.len();
                    lacks.retain(|name| !covers(names, name));
                    lacks.len() < before
                });
                order.shown.insert(0, (names.clone(), certificate));
                let shown: Vec<_> = order.shown.iter().map(|(_, certificate)| certificate.clone()).collect();
                order.sites.iter().for_each(|&site| self.live.ports.renew(site, &shown, lacks.clone()));
                order.said.clear();
                if !is_start {
                    say::info!("{}: the certificate is here and in use. It is good until {}.", names.join(", "), clock::date(until));
                }
            }
            Event::Failed { names, why, again } if !is_start => {
                let problem = format!("{}: {why}", names.join(", "));
                if order.said != problem {
                    say::error!("{problem} Next try: {}.", clock::date(again));
                    order.said = problem;
                }
            }
            Event::Failed { .. } | Event::Proof(_) | Event::Left(_) => {}
        }
    }
}

fn issuer_from(issuer: &model::Issuer, base: &Path) -> Issuer {
    let usual = Issuer::default();
    // The test server does not know the accounts that others have made.
    let staging = usual.staging.filter(|_| issuer.url == usual.directory && issuer.account.is_none());
    let dns = issuer.dns.as_ref().map(|dns| match dns {
        model::Dns::Run(program) => Way::Run(base.join(program)),
        model::Dns::Token(host, token) => {
            let host = match host {
                model::DnsHost::Cloudflare => DnsHost::Cloudflare,
                model::DnsHost::Hetzner => DnsHost::Hetzner,
                model::DnsHost::DigitalOcean => DnsHost::DigitalOcean,
            };
            Way::Token { host, token: base.join(token), api: None }
        }
        model::Dns::Route53(key) => Way::Route53 { key: base.join(key), api: None },
        model::Dns::Update(server, key) => Way::Update { server: server.clone(), key: base.join(key) },
    });
    let dns = dns.map(|way| Dns { way, seen_at: None });
    Issuer { directory: issuer.url.clone(), staging, email: issuer.email.clone(), binding: issuer.account.clone(), dns }
}

/// Says why a file with a secret is of no use as it is: nobody can read it, or everybody can.
fn closed(what: &str, path: &Path, advice: &str) -> Option<String> {
    let mode = File::open(path).and_then(|file| Ok(file.metadata()?.permissions().mode()));
    let path = path.display();
    match mode {
        Err(e) => Some(format!("the {what} {path} cannot be read: {e}. {advice}")),
        Ok(mode) if mode & 0o007 == 0 => None,
        Ok(_) => Some(format!("every user of this machine can open the {what} {path}. Close it with \"chmod 600 {path}\".")),
    }
}

/// What keeps those that change the DNS from doing it. Without this look it would show only at the first order.
pub fn complain(config: &Config, base: &Path, place: &dyn Fn(At) -> String) -> Vec<String> {
    let complain = |issuer: &model::Issuer| {
        let why = match issuer.dns.as_ref()? {
            model::Dns::Run(program) => {
                let (about, path) = (fs::metadata(base.join(program)), base.join(program));
                let path = path.display();
                match about {
                    Err(e) => format!("the program {path} cannot be found: {e}. Write the path of the program that changes the DNS."),
                    Ok(about) if about.is_file() && about.permissions().mode() & 0o111 != 0 => return None,
                    Ok(_) => format!("{path} cannot be run. Write the path of a program, or allow it with \"chmod 755 {path}\"."),
                }
            }
            model::Dns::Token(host, token) => {
                closed("token", &base.join(token), &format!("Make a token at {host:?} and write it into this file."))?
            }
            model::Dns::Route53(key) => {
                let advice = "Make an access key in the console of AWS and write it into this file, in the form of ~/.aws/credentials.";
                closed("key", &base.join(key), advice)?
            }
            model::Dns::Update(_, key) => {
                let path = base.join(key);
                closed("key", &path, &format!("Make one with \"tsig-keygen acme > {}\", also for the DNS server.", path.display()))?
            }
        };
        Some(format!("{}: {why}", place(issuer.at)))
    };
    config.issuers.iter().filter_map(complain).collect()
}

/// Authorities that this machine trusts besides the public ones, for an issuer of one's own. Many programs read the same variable.
pub fn roots() -> Vec<CertificateDer<'static>> {
    let Some(file) = env::var_os("SSL_CERT_FILE").filter(|file| !file.is_empty()) else { return Vec::new() };
    let mut roots = tls::authorities(Path::new(&file)).unwrap_or_else(|problem| {
        say::warning!("SSL_CERT_FILE: {problem}");
        Vec::new()
    });
    roots.retain(|root| RootCertStore::empty().add(root.clone()).is_ok());
    roots
}

/// Comes back once the folder can be written, or nobody wants anything any more. Until then, it says once why not.
fn wait_for(folder: &Path, control: &Control, say: impl Fn(&str)) {
    let mut is_said = false;
    while let Err(error) = try_to_write(folder) {
        if !is_said {
            let place = folder.display();
            say(&format!(
                "No certificate can be ordered, because {place} cannot be written: {error}. Start jetgate as root, or with JETGATE_STATE=FOLDER for a folder of its own."
            ));
        }
        is_said = true;
        if control.wait(Duration::from_secs(60)) {
            return;
        }
    }
}

fn try_to_write(folder: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(folder)?;
    let file = folder.join(format!("try-{}", process::id()));
    fs::write(&file, "")?;
    fs::remove_file(file)
}
