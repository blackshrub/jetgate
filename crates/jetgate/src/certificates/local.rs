//! Certificates that this machine gives itself, for names that are only known here or in its network. No other server is asked.
use super::state;
use crate::{clock, say, setup::Live};
use certificates::{Authority, Control};
use config::model::Certificate;
use std::{
    fs, io,
    path::{self, PathBuf},
    process, slice,
    sync::{Arc, PoisonError},
    time::Duration,
};

fn folder() -> PathBuf {
    let folder = state().join("authority");
    path::absolute(&folder).unwrap_or(folder)
}

/// The certificate that devices have to trust, if there is one.
pub fn root() -> Result<Option<String>, String> {
    let path = folder().join("root.pem");
    match fs::read_to_string(&path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{} cannot be read: {e}\n", path.display())),
    }
}

/// The names that this machine vouches for, and in the lines below the certificate that devices have to trust.
pub fn authority(live: &Live) -> Result<String, String> {
    let own = live.config.all_tls().filter_map(|(_, tls)| match &tls.certificate {
        Certificate::Local { names } => Some(names),
        _ => None,
    });
    let names: Vec<_> = own.flatten().map(String::as_str).collect();
    if names.is_empty() {
        return Err(UNUSED.to_owned());
    }
    let root = root()?.ok_or("This machine could not make its certificates. The reason stands in: jetgate certificates\n")?;
    Ok(format!("{}\n{root}", names.join(" ")))
}

/// Nobody has to trust anything then.
const UNUSED: &str = "No site here has a certificate that this machine makes itself, so there is nothing to trust. Names such as
shop.localhost and nas.lan get one if they begin with https:// in the configuration, as in: https://shop.localhost
Then take that over with: jetgate reload
";

pub struct Local {
    live: Arc<Live>,
    /// The numbers of the sites and their names.
    sites: Vec<(usize, Vec<String>)>,
    /// From when until when nothing has to be done.
    good: (u64, u64),
    /// The last problem that was said.
    said: String,
}

impl Local {
    /// Nothing if no site has such a name.
    pub fn new(live: &Arc<Live>) -> Option<Self> {
        let sites = live.config.all_tls().filter_map(|(number, tls)| match &tls.certificate {
            Certificate::Local { names } => Some((number, names.clone())),
            _ => None,
        });
        let sites: Vec<_> = sites.collect();
        (!sites.is_empty()).then(|| Self { live: live.clone(), sites, good: (0, 0), said: String::new() })
    }

    /// Gives each site a new certificate if it is time.
    pub fn look(&mut self) {
        let now = clock::since_1970() / 1000;
        if (self.good.0..self.good.1).contains(&now) {
            return;
        }
        let result = self.give(now);
        let mut troubles = self.live.ports.troubles.orders.lock().unwrap_or_else(PoisonError::into_inner);
        let names = self.sites.iter().flat_map(|(_, names)| names);
        match result {
            Ok(good) => {
                names.for_each(|name| _ = troubles.remove(name));
                (self.good, self.said) = (good, String::new());
            }
            Err(why) => {
                troubles.extend(names.clone().map(|name| (name.clone(), (why.clone(), 0))));
                if self.said != why {
                    let names: Vec<_> = names.map(String::as_str).collect();
                    say::error!("{}: this machine cannot make the certificate. {why} jetgate tries again every minute.", names.join(", "));
                    self.said = why;
                }
            }
        }
    }

    fn give(&self, now: u64) -> Result<(u64, u64), String> {
        let folder = folder();
        let machine = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        let authority = Authority::open(&folder, machine.trim(), now)?;
        if authority.is_new {
            let how = match process::id() {
                1 => "install what this prints: docker exec NAME jetgate trust show",
                _ => "run: sudo jetgate trust",
            };
            say::info!(
                "jetgate now signs the certificates for local names such as shop.localhost itself. To stop the warnings of browsers, {how}"
            );
        }
        if let Some(begins) = authority.begins {
            say::warning!(
                "The clock of this machine says {}, but its authority for local names begins on {}. jetgate keeps this authority, so that the devices that trust it go on trusting it. Set the clock if it is wrong. If it is right, the clock was wrong when the authority was made: delete the folder {}, run: jetgate reload, and then: sudo jetgate trust",
                clock::date(now),
                clock::date(begins),
                folder.display()
            );
        }
        let mut good = (0, u64::MAX);
        for (site, names) in &self.sites {
            let leaf = authority.give(names, now)?;
            let certificate = tls::Certificate::from_der(leaf.chain, &leaf.key).map_err(|problem| problem.to_string())?;
            self.live.ports.renew(*site, slice::from_ref(&certificate), Vec::new());
            good = (good.0.max(leaf.from), good.1.min(leaf.renewal));
        }
        Ok(good)
    }

    /// Renews them until the work is to end.
    pub fn keep(&mut self, control: &Control) {
        while !control.wait(Duration::from_secs(60)) {
            self.look();
        }
    }
}
