//! The DNS of domains at the companies that host it, each over its own API.

use crate::{Control, client::Client};
use plain::named;
use std::{
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};
use tokens::json::{Value, quote};

/// Hetzner makes a change after its answer. This is how often it is asked whether it is done, and the time between.
pub(crate) const TRIES: usize = 20;
const PAUSE: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsHost {
    Cloudflare,
    Hetzner,
    DigitalOcean,
}

use DnsHost::{Cloudflare, DigitalOcean, Hetzner};

impl fmt::Display for DnsHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// The account that a token opens.
pub struct Account {
    host: DnsHost,
    client: Client,
    api: String,
    token: String,
    file: PathBuf,
}

/// Where a record is. It has no number if the answer that names it was lost.
pub struct Place {
    pub(crate) path: String,
    /// At Hetzner a record has no number, and its value stands here.
    pub(crate) id: Option<String>,
}

impl Account {
    /// Reads the token from its file each time, so that a new one counts at once.
    pub fn new(host: DnsHost, file: &Path, api: Option<&str>, control: Arc<Control>) -> Result<Self, String> {
        let path = file.display();
        let token =
            named::read_to_string(Path::new(file)).map_err(|error| format!("The token of {host} cannot be read from {path}: {error}."))?;
        let token = token.trim().to_string();
        if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(format!("{path} has to hold the token of {host} and nothing else."));
        }
        let usual = match host {
            Cloudflare => "https://api.cloudflare.com/client/v4",
            Hetzner => "https://api.hetzner.cloud/v1",
            DigitalOcean => "https://api.digitalocean.com/v2",
        };
        Ok(Self { host, client: Client::new(&[], control)?, api: api.unwrap_or(usual).to_string(), token, file: file.to_owned() })
    }

    /// `place` is set as soon as there may be a record.
    pub fn add(&self, domain: &str, name: &str, value: &str, place: &mut Option<Place>) -> Result<(), String> {
        let (zone, above) = self.zone_of(domain)?;
        // Hetzner and DigitalOcean want the name without that of the zone.
        let short = name.strip_suffix(above).map_or(name, |name| name.trim_end_matches('.'));
        let path = match self.host {
            Cloudflare => format!("/zones/{zone}/dns_records"),
            Hetzner => format!("/zones/{zone}/rrsets/{short}/TXT"),
            DigitalOcean => format!("/domains/{zone}/records"),
        };
        let id = match self.host {
            Cloudflare => {
                let record = format!(r#"{{"type":"TXT","name":{},"content":{},"ttl":60}}"#, quote(name), quote(value));
                let place = place.insert(Place { path, id: None });
                id_of(self.ask("POST", &place.path, &record)?.get("result").get("id"))
            }
            DigitalOcean => {
                let record = format!(r#"{{"type":"TXT","name":{},"data":{},"ttl":60}}"#, quote(short), quote(value));
                let place = place.insert(Place { path, id: None });
                id_of(self.ask("POST", &place.path, &record)?.get("domain_record").get("id"))
            }
            Hetzner => {
                // All values of a name have one lifetime there. If somebody else has set it, another one is refused.
                let lifetime = match self.send("GET", &path, "") {
                    Ok(set) => set.get("rrset").get("ttl").number(),
                    Err((404, _)) => Some(60),
                    Err((_, why)) => return Err(why),
                };
                let lifetime = lifetime.map_or_else(String::new, |seconds| format!(r#""ttl":{seconds},"#));
                let text = format!("\"{value}\"");
                let place = place.insert(Place { path, id: None });
                let records = format!(r#"{{{lifetime}"records":[{{"value":{}}}]}}"#, quote(&text));
                self.act(&format!("{}/actions/add_records", place.path), &records)?;
                Some(text)
            }
        };
        if let Some(place) = place {
            place.id = id;
        }
        Ok(())
    }

    /// Takes one value away. Others under the same name stay.
    pub fn remove(&self, name: &str, value: &str, place: &Place) -> Result<(), String> {
        let path = &place.path;
        let id = if let Some(id) = &place.id {
            id.clone()
        } else {
            let question = match self.host {
                Cloudflare => format!("{path}?type=TXT&name={name}"),
                Hetzner => path.clone(),
                DigitalOcean => format!("{path}?type=TXT&name={name}&per_page=200"),
            };
            // The mistake that lost the number has been told already.
            let Ok(answer) = self.ask("GET", &question, "") else { return Ok(()) };
            let (records, text, id) = match self.host {
                Cloudflare => (answer.get("result"), "content", "id"),
                Hetzner => (answer.get("rrset").get("records"), "value", "value"),
                DigitalOcean => (answer.get("domain_records"), "data", "id"),
            };
            let is_ours = |record: &&Value| record.get(text).text().is_some_and(|text| text.trim_matches('"') == value);
            let Some(id) = records.list().iter().find(is_ours).and_then(|record| id_of(record.get(id))) else { return Ok(()) };
            id
        };
        if self.host == Hetzner {
            let records = format!(r#"{{"records":[{{"value":{}}}]}}"#, quote(&id));
            if !self.act(&format!("{path}/actions/remove_records"), &records)? {
                return Err("Hetzner has not confirmed the removal yet.".to_owned());
            }
            return Ok(());
        }
        self.ask("DELETE", &format!("{path}/{id}"), "").map(drop)
    }

    /// The zone of a name has this name, or one of those above it. Returns what the API calls it, and its name.
    fn zone_of<'a>(&self, domain: &'a str) -> Result<(String, &'a str), String> {
        let mut name = domain;
        while let Some((_, above)) = name.split_once('.') {
            let list = if self.host == Hetzner { "zones" } else { "result" };
            let zone = match self.host {
                Cloudflare | Hetzner => {
                    let zones = self.ask("GET", &format!("/zones?name={name}"), "")?;
                    zones.get(list).list().first().and_then(|zone| id_of(zone.get("id")))
                }
                DigitalOcean => match self.send("GET", &format!("/domains/{name}"), "") {
                    Ok(_) => Some(name.to_string()),
                    Err((404, _)) => None,
                    Err((_, why)) => return Err(why),
                },
            };
            if let Some(zone) = zone {
                return Ok((zone, name));
            }
            name = above;
        }
        Err(format!("{} has no zone for {domain} that this token may read.", self.host))
    }

    /// Whether Hetzner has confirmed the change. For an addition the name servers can still confirm it later.
    fn act(&self, path: &str, json: &str) -> Result<bool, String> {
        let mut tries = 0..TRIES;
        let mut answer = loop {
            match self.send("POST", path, json) {
                Err((409 | 423, _)) if tries.next().is_some() => thread::sleep(PAUSE),
                answer => break answer.map_err(|(_, why)| why)?,
            }
        };
        loop {
            let action = answer.get("action");
            match (action.get("status").text(), id_of(action.get("id"))) {
                (Some("error"), _) => return Err(format!("Hetzner has not made the change: {}", self.reason(action))),
                (Some("running"), Some(id)) if tries.next().is_some() => {
                    thread::sleep(PAUSE);
                    answer = self.ask("GET", &format!("/zones/actions/{id}"), "")?;
                }
                (Some("success"), _) => return Ok(true),
                _ => return Ok(false),
            }
        }
    }

    fn ask(&self, method: &str, path: &str, json: &str) -> Result<Value, String> {
        self.send(method, path, json).map_err(|(_, why)| why)
    }

    /// The answer to a request. A refusal comes with its status, which is 0 if there was no answer.
    fn send(&self, method: &str, path: &str, json: &str) -> Result<Value, (u16, String)> {
        let (url, token) = (format!("{}{path}", self.api), format!("Bearer {}", self.token));
        let answer = self.client.call(method, &url, "application/json", &[("Authorization", &token)], json);
        let (status, body) = answer.map_err(|why| (0, why))?;
        let answer = Value::read(&body).unwrap_or(Value::Null);
        if (200..300).contains(&status) && (self.host != Cloudflare || answer.get("success") == &Value::Bool(true)) {
            return Ok(answer);
        }
        // With this number Cloudflare says that the token does not even have the form of one.
        let is_no_token = answer.get("errors").list().iter().any(|error| error.get("code").number() == Some(6003));
        let look = match status {
            401 | 403 => format!(" Check the token in {} and its permissions.", self.file.display()),
            _ if is_no_token => format!(" Check the token in {}.", self.file.display()),
            _ => String::new(),
        };
        let reason = self.reason(&answer);
        Err((status, format!("{} refuses {method} {path} (status {status}): {}.{look}", self.host, reason.trim_end_matches('.'))))
    }

    /// Why something was refused. Cloudflare has a list of reasons, Hetzner one, and with DigitalOcean it is the answer itself.
    fn reason(&self, answer: &Value) -> String {
        let reasons = answer.get("errors").list().iter().chain([answer.get("error"), answer]);
        let why: Vec<_> = reasons.filter_map(|reason| reason.get("message").text()).collect();
        let why = why.join(", ").replace(&self.token, "...").replace(char::is_control, " ");
        if why.is_empty() { "it gives no reason.".to_string() } else { why }
    }
}

/// Some number their records, others name them.
fn id_of(value: &Value) -> Option<String> {
    value.text().map(str::to_string).or_else(|| value.number().map(|number| number.to_string()))
}
