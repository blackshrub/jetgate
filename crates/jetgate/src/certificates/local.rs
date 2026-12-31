//! Certificates that this machine gives itself, for names that are only known here or in its network. No other server is asked.
use super::state;
use crate::{clock, say, setup::Live};
use certificates::{Authority, Control};
use config::model::Certificate;
use std::{fs, path, slice, sync::Arc, sync::PoisonError, time::Duration};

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
        let folder = state().join("authority");
        let folder = path::absolute(&folder).unwrap_or(folder);
        let machine = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        let authority = Authority::open(&folder, machine.trim(), now)?;
        if authority.is_new {
            let root = folder.join("root.pem");
            say::info!(
                "This machine now gives certificates for names in its own network. A browser accepts them once it trusts {}.",
                root.display()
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
