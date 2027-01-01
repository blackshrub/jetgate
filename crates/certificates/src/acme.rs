//! Orders certificates from an issuer (RFC 8555) and asks it when to renew them (RFC 9773).
use crate::{
    Answers, Control, Event, Issuer,
    client::{Answer, Client},
    der::{Certificate, Key},
    json::{Value, quote},
    text::{base64url, from_base64, from_date, from_pem},
};
use crate::{
    der::covers,
    dns::{Dns, Records},
};
use aws_lc_rs::{
    digest::{SHA256, digest},
    hmac,
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use rustls::{
    crypto::aws_lc_rs::default_provider,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::CertifiedKey,
};
use std::{
    net::IpAddr,
    slice,
    sync::Arc,
    time::{Duration, Instant},
};

/// How long an issuer may take to check a name or to write a certificate.
const PATIENCE: Duration = Duration::from_secs(180);
/// How long a whole order may take, without the time until the DNS shows a record. The certificates of other issuers wait for it.
const WHOLE: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 900 });

/// Why there is no certificate, in plain words for the owner of the server.
#[derive(Debug, Default)]
pub struct Problem {
    /// The names that it is about. Empty if it is about all of them.
    pub names: Vec<String>,
    pub why: String,
    /// Seconds that the issuer wants to be left alone.
    pub wait: u64,
}

impl<T: Into<String>> From<T> for Problem {
    fn from(why: T) -> Self {
        Self { why: why.into(), ..Self::default() }
    }
}

/// A new certificate with the ones that lead to an authority, and its key.
pub struct Issued {
    pub chain: Vec<Vec<u8>>,
    pub key: PrivateKeyDer<'static>,
}

/// An account at an issuer, with the connection to it.
pub struct Account {
    client: Client,
    control: Arc<Control>,
    /// The way to prove names in the DNS, if they are proven there.
    pub dns: Option<Dns>,
    /// What messages call the issuer.
    issuer: String,
    directory: Value,
    key: EcdsaKeyPair,
    /// The address of the account. Empty until the issuer has given one.
    url: String,
    nonce: Option<String>,
    /// When the order has to be done.
    end: Instant,
}

/// A name that the issuer could not check.
struct Refused {
    name: String,
    kind: String,
    detail: String,
}

impl Refused {
    /// Whether the other way to prove the name can still work.
    fn has_another_way(&self) -> bool {
        !self.is_unknown() && !matches!(self.kind.as_str(), "dns" | "caa" | "rateLimited" | "rejectedIdentifier")
    }

    fn is_unknown(&self) -> bool {
        self.detail.contains("NXDOMAIN") || self.detail.contains("no valid A") || self.detail.contains("ould not resolve")
    }

    /// Cause and cure.
    fn explain(&self, issuer: &str, ports: &str) -> String {
        let Self { name, kind, detail } = self;
        // Many texts of issuers begin with the address that they tried.
        let tried = detail.split_once(": ").and_then(|(address, _)| address.parse::<IpAddr>().ok());
        let tried = tried.map(|address| format!(" at {address}")).unwrap_or_default();
        match kind.as_str() {
            _ if self.is_unknown() => format!("{name} has no address in DNS yet. Add an A or AAAA record that points to this server."),
            "dns" => format!("The DNS of {name} gives no proper answer. Ask whoever runs it. {issuer} says: {detail}"),
            "caa" => format!("The DNS of {name} does not allow certificates of {issuer}. Add it to the CAA record or remove the record."),
            "connection" => {
                format!("{issuer} could not reach {name}{tried} on port {ports}. Is the port open, and is that the address of this server?")
            }
            "unauthorized" | "incorrectResponse" | "tls" => {
                format!("Another server answered for {name}{tried}. Change its A and AAAA records to the addresses of this server.")
            }
            "rejectedIdentifier" => format!("{issuer} gives no certificate for {name}: {detail}"),
            _ => format!("{issuer} could not check {name}: {detail}"),
        }
    }
}

/// The answers that wait for the issuer. They are gone when the order is through or has failed.
struct Proofs<'a> {
    answers: &'a Answers,
    tokens: Vec<String>,
    names: Vec<String>,
}

impl Drop for Proofs<'_> {
    fn drop(&mut self) {
        self.answers.remove(&self.tokens, &self.names);
    }
}

/// A request with its signature, in the form that issuers want.
fn signed(head: &str, payload: &str, sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>) -> Result<String, Problem> {
    let (head, payload) = (base64url(head.as_bytes()), base64url(payload.as_bytes()));
    let signature = sign(format!("{head}.{payload}").as_bytes()).ok_or("The key of the account could not sign.")?;
    Ok(format!("{{\"protected\":\"{head}\",\"payload\":\"{payload}\",\"signature\":\"{}\"}}", base64url(&signature)))
}

/// The name that an issuer asks for over TLS: an address is turned around like in DNS (RFC 8738).
fn server_name(name: &str) -> String {
    match name.parse() {
        Ok(IpAddr::V4(address)) => {
            let [a, b, c, d] = address.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        Ok(IpAddr::V6(address)) => {
            let digits: String = address.octets().iter().rev().map(|byte| format!("{:x}.{:x}.", byte & 15, byte >> 4)).collect();
            format!("{digits}ip6.arpa")
        }
        Err(_) => name.to_string(),
    }
}

impl Account {
    /// Opens the account that belongs to this key. The issuer makes one if there is none.
    pub fn open(mut client: Client, control: Arc<Control>, issuer: &Issuer, key: &[u8]) -> Result<Self, Problem> {
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, key).map_err(|_| "The key of the account is broken.")?;
        let answer = client.send("GET", &issuer.directory, None)?;
        let place = issuer.directory.split('/').nth(2).unwrap_or_default();
        let name = if place.ends_with(".letsencrypt.org") { "Let's Encrypt" } else { place }.to_string();
        let directory = Value::read(&answer.body).filter(|directory| answer.status == 200 && directory.get("newOrder").text().is_some());
        let directory =
            directory.ok_or_else(|| format!("{} is not the address of an issuer, or it has a problem of its own.", issuer.directory))?;
        let mut account = Self {
            client,
            control,
            dns: issuer.dns.clone(),
            issuer: name,
            directory,
            key,
            url: String::new(),
            nonce: None,
            end: Instant::now() + WHOLE,
        };
        let url = account.place("newAccount")?;
        let mut wish = String::from("{\"termsOfServiceAgreed\":true");
        if let Some(email) = &issuer.email {
            wish.push_str(&format!(",\"contact\":[{}]", quote(&format!("mailto:{email}"))));
        }
        if let Some((id, secret)) = &issuer.binding {
            let secret = from_base64(secret).ok_or("The key for the account at the issuer is not base64. Copy it again.")?;
            let head = format!("{{\"alg\":\"HS256\",\"kid\":{},\"url\":{}}}", quote(id), quote(&url));
            let sign = |text: &[u8]| Some(hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &secret), text).as_ref().to_vec());
            wish.push_str(&format!(",\"externalAccountBinding\":{}", signed(&head, &account.public(), sign)?));
        }
        wish.push('}');
        account.url = account.post(&url, &wish)?.location.ok_or_else(|| format!("{} gave no account.", account.issuer))?;
        Ok(account)
    }

    /// Where the issuer takes this kind of request.
    fn place(&self, what: &str) -> Result<String, Problem> {
        Ok(self.directory.get(what).text().ok_or_else(|| format!("{} does not say where it takes {what}.", self.issuer))?.to_string())
    }

    /// The public key, written the way its fingerprint needs it (RFC 7638).
    fn public(&self) -> String {
        let (x, y) = self.key.public_key().as_ref()[1..].split_at(32);
        format!("{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}", base64url(x), base64url(y))
    }

    /// Sends a signed request. An empty one only asks for what is there.
    fn post(&mut self, url: &str, payload: &str) -> Result<Answer, Problem> {
        for _ in 0..8 {
            if Instant::now() > self.end {
                return Err(format!("{} did not finish within {} minutes.", self.issuer, WHOLE.as_secs() / 60).into());
            }
            let nonce = match self.nonce.take() {
                Some(nonce) => nonce,
                None => {
                    let answer = self.client.send("HEAD", &self.place("newNonce")?, None)?;
                    answer.nonce.ok_or_else(|| format!("{} takes no requests right now.", self.issuer))?
                }
            };
            let who = if self.url.is_empty() { format!("\"jwk\":{}", self.public()) } else { format!("\"kid\":{}", quote(&self.url)) };
            let head = format!("{{\"alg\":\"ES256\",{who},\"nonce\":{},\"url\":{}}}", quote(&nonce), quote(url));
            let sign = |text: &[u8]| Some(self.key.sign(&SystemRandom::new(), text).ok()?.as_ref().to_vec());
            let mut answer = self.client.send("POST", url, Some(&signed(&head, payload, sign)?))?;
            self.nonce = answer.nonce.take();
            if answer.status < 400 {
                return Ok(answer);
            }
            let error = Value::read(&answer.body).unwrap_or(Value::Null);
            if kind(&error) != "badNonce" {
                return Err(self.problem(&error, &answer));
            }
        }
        Err(format!("{} takes no requests right now.", self.issuer).into())
    }

    /// Why the issuer refused a request.
    fn problem(&self, error: &Value, answer: &Answer) -> Problem {
        let issuer = &self.issuer;
        let detail = error.get("detail").text().unwrap_or("no reason given");
        let mut refused = error.get("subproblems").list().iter().filter_map(|error| {
            let name = error.get("identifier").get("value").text()?.to_string();
            Some(Refused { name, kind: kind(error).to_string(), detail: error.get("detail").text().unwrap_or(detail).to_string() })
        });
        if let Some(first) = refused.next() {
            let why = first.explain(issuer, "80");
            return Problem { names: std::iter::once(first).chain(refused).map(|refused| refused.name).collect(), why, wait: 0 };
        }
        let why = match kind(error) {
            "rateLimited" => format!("{issuer} has a limit for how often it is asked, and it is reached. It says: {detail}"),
            "externalAccountRequired" => {
                format!("{issuer} wants an account that was made on its website. Add the ID and the key that it shows there.")
            }
            "userActionRequired" => {
                format!("{issuer} has new terms. Read and accept them at {}.", answer.link("terms-of-service").unwrap_or("its website"))
            }
            "invalidContact" | "unsupportedContact" => format!("{issuer} does not accept the e-mail address. It says: {detail}"),
            _ if answer.status >= 500 => {
                format!("{issuer} has a problem of its own (status {}). There is nothing to do here.", answer.status)
            }
            _ => format!("{issuer} refused the request. It says: {detail}"),
        };
        Problem { why, wait: answer.wait.unwrap_or(0), ..Problem::default() }
    }

    /// Asks again and again until the thing has one of these states.
    fn poll(&mut self, url: &str, states: &[&str]) -> Result<Value, Problem> {
        let (end, mut pause) = (Instant::now() + PATIENCE, Duration::from_millis(250));
        loop {
            let answer = self.post(url, "")?;
            let value = Value::read(&answer.body).unwrap_or(Value::Null);
            if value.get("status").text().is_some_and(|state| states.contains(&state)) {
                return Ok(value);
            }
            if Instant::now() > end {
                return Err(format!("{} did not decide within {} minutes.", self.issuer, PATIENCE.as_secs() / 60).into());
            }
            if self.control.wait(answer.wait.map_or(pause, |wait| Duration::from_secs(wait.clamp(1, 60)))) {
                return Err("The server is stopping.".into());
            }
            pause = (pause * 2).min(Duration::from_secs(5));
        }
    }

    /// Gets one certificate for all these names. `replaces` is the one that it takes the place of.
    pub fn order(
        &mut self,
        names: &[String],
        profile: Option<&str>,
        replaces: Option<&str>,
        answers: &Answers,
        now: u64,
        tell: &mut dyn FnMut(Event),
    ) -> Result<Issued, Problem> {
        // An issuer refuses a name that a star in the same order stands for.
        let has_star = |name: &String| names.iter().any(|star| star != name && covers(slice::from_ref(star), name));
        let names: Vec<String> = names.iter().filter(|name| !has_star(name)).cloned().collect();
        let names = &names[..];
        let addresses = names.iter().any(|name| name.parse::<IpAddr>().is_ok());
        let short = addresses && self.directory.get("meta").get("profiles").get("shortlived") != &Value::Null;
        let identifiers = names.iter().map(|name| {
            let kind = if name.parse::<IpAddr>().is_ok() { "ip" } else { "dns" };
            format!("{{\"type\":\"{kind}\",\"value\":{}}}", quote(name))
        });
        let mut wish = format!("{{\"identifiers\":[{}]", identifiers.collect::<Vec<_>>().join(","));
        // Let's Encrypt gives certificates for addresses only for a few days.
        if let Some(profile) = profile.or(short.then_some("shortlived")) {
            wish.push_str(&format!(",\"profile\":{}", quote(profile)));
        }
        self.end = Instant::now() + WHOLE;
        let place = self.place("newOrder")?;
        let mut replaces = replaces.filter(|_| self.directory.get("renewalInfo").text().is_some());
        // What could not be proven over HTTP is proven over TLS. That needs a new order.
        let mut over_tls: Vec<Refused> = Vec::new();
        loop {
            let replaced = replaces.map(|id| format!(",\"replaces\":{}", quote(id))).unwrap_or_default();
            let answer = match self.post(&place, &format!("{wish}{replaced}}}")) {
                // The issuer may not know the old one any more, or has replaced it already.
                Err(problem) if replaces.is_some() && problem.wait == 0 => {
                    replaces = None;
                    continue;
                }
                other => other?,
            };
            let url = answer.location.ok_or_else(|| format!("{} gave no address for the order.", self.issuer))?;
            let order = Value::read(&answer.body).unwrap_or(Value::Null);
            let mut refused = self.prove(&order, names, &over_tls, answers, now, tell)?;
            if refused.is_empty() {
                return self.finish(&url, names);
            }
            let is_new = |refused: &Refused| {
                self.dns.is_none() && refused.has_another_way() && over_tls.iter().all(|earlier| earlier.name != refused.name)
            };
            if refused.iter().all(is_new) {
                over_tls.append(&mut refused);
                continue;
            }
            refused.retain(|refused| !is_new(refused));
            // The first attempt tells more than the second.
            let tell = |refused: &Refused| match over_tls.iter().find(|earlier| earlier.name == refused.name) {
                _ if self.dns.is_some() && refused.kind != "caa" => {
                    format!("{} did not accept the record in the DNS of {}: {}", self.issuer, refused.name, refused.detail)
                }
                Some(earlier) => earlier.explain(&self.issuer, "80 or 443"),
                None => refused.explain(&self.issuer, "80"),
            };
            let mut why: Vec<_> = refused.iter().map(tell).collect();
            why.dedup();
            return Err(Problem { why: why.join(" "), names: refused.into_iter().map(|refused| refused.name).collect(), wait: 0 });
        }
    }

    /// Shows the issuer that the names of the order lead to this server. Gives back those where it did not see it.
    #[allow(clippy::too_many_arguments)]
    fn prove(
        &mut self,
        order: &Value,
        names: &[String],
        over_tls: &[Refused],
        answers: &Answers,
        now: u64,
        tell: &mut dyn FnMut(Event),
    ) -> Result<Vec<Refused>, Problem> {
        let (dns, control) = (self.dns.clone(), self.control.clone());
        let mut records = dns.as_ref().map(|dns| Records::new(dns, &control));
        let proven = self.prove_with(records.as_mut(), order, names, over_tls, answers, now, tell);
        records.iter_mut().flat_map(Records::remove).for_each(|why| tell(Event::Left(why)));
        proven
    }

    /// The same with these records in the DNS, if names are proven there.
    #[allow(clippy::too_many_arguments)]
    fn prove_with(
        &mut self,
        mut records: Option<&mut Records>,
        order: &Value,
        names: &[String],
        over_tls: &[Refused],
        answers: &Answers,
        now: u64,
        tell: &mut dyn FnMut(Event),
    ) -> Result<Vec<Refused>, Problem> {
        let thumb = base64url(digest(&SHA256, self.public().as_bytes()).as_ref());
        let mut proofs = Proofs { answers, tokens: Vec::new(), names: Vec::new() };
        let (mut started, mut shown) = (Vec::new(), Vec::new());
        let checks = order.get("authorizations").list();
        if checks.len() > names.len() {
            return Err(format!("{} wants {} proofs for {} names.", self.issuer, checks.len(), names.len()).into());
        }
        for url in checks.iter().filter_map(Value::text) {
            let check = Value::read(&self.post(url, "")?.body).unwrap_or(Value::Null);
            if check.get("status").text() == Some("valid") {
                continue;
            }
            let asked = check.get("identifier").get("value").text().unwrap_or_default();
            let asked = if check.get("wildcard") == &Value::Bool(true) { format!("*.{asked}") } else { asked.to_string() };
            // The issuer does not decide which record this server writes: from here on it is the name of the configuration.
            let is_asked = |name: &&String| match (name.parse::<IpAddr>(), asked.parse::<IpAddr>()) {
                (Ok(own), Ok(asked)) => own == asked,
                _ => name.eq_ignore_ascii_case(&asked),
            };
            let Some(name) = names.iter().find(is_asked).cloned() else {
                let why = format!("{} wants a proof for {asked:?}, which was not ordered. Nothing was changed for it.", self.issuer);
                return Err(why.into());
            };
            let domain = name.strip_prefix("*.").unwrap_or(&name);
            let records = records.as_deref_mut().filter(|_| domain.parse::<IpAddr>().is_err());
            let find = |kind: &str| check.get("challenges").list().iter().find(|challenge| challenge.get("type").text() == Some(kind));
            let (http, tls) = (find("http-01"), find("tls-alpn-01"));
            let failed = over_tls.iter().any(|earlier| earlier.name == name);
            let challenge = match records {
                Some(_) => find("dns-01"),
                None if failed => tls.or(http),
                None => http.or(tls),
            };
            let Some(challenge) = challenge else {
                let why = match records {
                    Some(_) => format!("{} does not check {name} over DNS.", self.issuer),
                    None => format!("{} checks {name} only over DNS. Add \"dns\" to the line \"certificates\".", self.issuer),
                };
                return Err(Problem { names: vec![name], why, wait: 0 });
            };
            let (Some(token), Some(answer_at)) = (challenge.get("token").text(), challenge.get("url").text()) else {
                return Err(format!("{} asks for a proof that this server does not know.", self.issuer).into());
            };
            let authorization = format!("{token}.{thumb}");
            if let Some(records) = records {
                let value = base64url(digest(&SHA256, authorization.as_bytes()).as_ref());
                records.add(domain, value).map_err(|why| Problem { names: vec![name.clone()], why, wait: 0 })?;
                shown.push((name.clone(), url.to_string(), answer_at.to_string()));
                continue;
            }
            if challenge.get("type").text() == Some("http-01") {
                proofs.tokens.push(token.to_string());
                answers.add_token(token, authorization.clone());
                tell(Event::Proof(authorization));
            } else {
                let key = Key::new()?;
                let certificate = key.challenge(&name, &authorization, now)?;
                let key = key.pkcs8.try_into().map_err(|_| "The new key is broken.")?;
                let key = default_provider().key_provider.load_private_key(key).map_err(|error| error.to_string())?;
                proofs.names.push(server_name(&name));
                // `CertifiedKey::from_der` refuses certificates with the mark that the issuer looks for.
                answers.add_name(server_name(&name), Arc::new(CertifiedKey::new(vec![certificate.into()], key)));
            }
            self.post(answer_at, "{}")?;
            started.push((name, url.to_string()));
        }
        if let Some(records) = &records {
            let start = Instant::now();
            records.wait()?;
            self.end += start.elapsed();
        }
        for (name, url, answer_at) in shown {
            self.post(&answer_at, "{}")?;
            started.push((name, url));
        }
        let mut refused = Vec::new();
        for (name, url) in started {
            let check = self.poll(&url, &["valid", "invalid", "deactivated", "expired", "revoked"])?;
            if check.get("status").text() != Some("valid") {
                let error =
                    check.get("challenges").list().iter().map(|challenge| challenge.get("error")).find(|error| **error != Value::Null);
                let error = error.unwrap_or(&Value::Null);
                let detail = error.get("detail").text().unwrap_or("no reason given").to_string();
                refused.push(Refused { name, kind: kind(error).to_string(), detail });
            }
        }
        Ok(refused)
    }

    /// Sends the public key for a proven order and fetches the certificate.
    fn finish(&mut self, url: &str, names: &[String]) -> Result<Issued, Problem> {
        let key = Key::new()?;
        let mut order = self.poll(url, &["ready", "valid", "invalid"])?;
        if order.get("status").text() == Some("ready") {
            let finalize = order.get("finalize").text().unwrap_or_default().to_string();
            self.post(&finalize, &format!("{{\"csr\":\"{}\"}}", base64url(&key.request(names)?)))?;
            order = self.poll(url, &["valid", "invalid"])?;
        }
        let Some(place) = order.get("certificate").text().filter(|_| order.get("status").text() == Some("valid")) else {
            return Err(self.problem(order.get("error"), &Answer::default()));
        };
        let answer = self.post(place, "")?;
        let chain = std::str::from_utf8(&answer.body).ok().and_then(|text| from_pem("CERTIFICATE", text)).unwrap_or_default();
        let certificate = chain.first().and_then(|first| Certificate::read(first));
        if !certificate.is_some_and(|certificate| names.iter().all(|name| covers(&certificate.names, name))) {
            return Err(format!("{} sent something else than the certificate for {}.", self.issuer, names.join(", ")).into());
        }
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.pkcs8));
        // What does not fit must not take the place of the certificate that is in use.
        let parts = chain.iter().cloned().map(Into::into).collect();
        CertifiedKey::from_der(parts, key.clone_key(), &default_provider())
            .map_err(|error| format!("The certificate from {} does not fit the key that it was ordered for: {error}.", self.issuer))?;
        Ok(Issued { chain, key })
    }

    /// When the issuer wants a certificate to be renewed, from and until, and after how many seconds to ask again.
    pub fn renewal(&mut self, id: &str) -> Option<(u64, u64, u64)> {
        let url = format!("{}/{id}", self.directory.get("renewalInfo").text()?.trim_end_matches('/'));
        let answer = self.client.send("GET", &url, None).ok().filter(|answer| answer.status == 200)?;
        let info = Value::read(&answer.body)?;
        let date = |name: &str| from_date(info.get("suggestedWindow").get(name).text()?);
        let (from, until) = (date("start")?, date("end")?);
        (from <= until).then_some((from, until, answer.wait.unwrap_or(21600).clamp(60, 86400)))
    }
}

/// `dns` of `urn:ietf:params:acme:error:dns`.
fn kind(error: &Value) -> &str {
    error.get("type").text().and_then(|kind| kind.rsplit(':').next()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(kind: &str, detail: &str) -> String {
        Refused { name: "example.com".into(), kind: kind.into(), detail: detail.into() }.explain("Let's Encrypt", "80")
    }

    #[test]
    fn problems_say_cause_and_cure() {
        let unknown = "example.com has no address in DNS yet. Add an A or AAAA record that points to this server.";
        assert_eq!(
            said("dns", "DNS problem: NXDOMAIN looking up A for example.com - check that a DNS record exists for this domain"),
            unknown
        );
        assert_eq!(said("dns", "no valid A records found for example.com; no valid AAAA records found for example.com"), unknown);
        assert_eq!(
            said(
                "connection",
                "203.0.113.9: Fetching http://example.com/.well-known/acme-challenge/x: Timeout during connect (likely firewall problem)"
            ),
            "Let's Encrypt could not reach example.com at 203.0.113.9 on port 80. Is the port open, and is that the address of this server?"
        );
        assert_eq!(
            said("unauthorized", "203.0.113.9: Invalid response from http://example.com/.well-known/acme-challenge/x: 404"),
            "Another server answered for example.com at 203.0.113.9. Change its A and AAAA records to the addresses of this server."
        );
        assert!(
            said("dns", "DNS problem: SERVFAIL looking up A for example.com").starts_with("The DNS of example.com gives no proper answer.")
        );
        assert!(said("new", "Something new").ends_with("could not check example.com: Something new"));
    }

    #[test]
    fn addresses_are_turned_around() {
        assert_eq!(server_name("192.0.2.7"), "7.2.0.192.in-addr.arpa");
        assert_eq!(server_name("2001:db8::7"), "7.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa");
        assert_eq!(server_name("example.com"), "example.com");
    }
}
