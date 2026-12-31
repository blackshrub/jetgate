//! The ways to somebody: Telegram, a hook, a mail.
use crate::{
    mail::Mail,
    message::{Message, clean},
};
use aws_lc_rs::{digest, hmac};
use certificates::{Client, Control};
use rustls::pki_types::CertificateDer;
use std::{sync::Arc, time::Duration};
use tokens::{
    issuer::is_safe,
    json::{Value, quote},
};

/// For one try, from the search for the address to the last answer.
const LIMIT: Duration = Duration::from_secs(10);

/// Why a message has not arrived.
#[derive(Debug, PartialEq)]
pub enum Failure {
    /// It is worth another try, not before so many seconds if the other side names them.
    Again { why: String, wait: Option<u64> },
    /// The server stops, and nothing had left yet.
    Stopped,
    /// The server stops, and the other side may have the message or not.
    Unsure,
}

/// The mistake, whether the other side may have the message, and the seconds that it asks to wait.
type Trouble = (String, bool, Option<u64>);

pub(crate) enum Kind {
    Telegram { chat: String, token: String, api: String },
    Hook { url: String, secret: Option<hmac::Key> },
    Mail(Mail),
}

/// One address, with the secret that it needs. No text that comes out of here holds that secret.
pub struct Way {
    name: String,
    pub(crate) kind: Kind,
    client: Client,
    control: Arc<Control>,
    pub(crate) limit: Duration,
}

impl Way {
    /// `chat` is the number of the chat or the @name of a channel, `token` what the file of the bot holds.
    pub fn telegram(chat: &str, token: &str) -> Result<Self, String> {
        let token = token.trim();
        let is_number = chat.strip_prefix('-').unwrap_or(chat).bytes().all(|byte| byte.is_ascii_digit()) && chat.len() > 1;
        let is_name = chat.strip_prefix('@').is_some_and(|name| !name.is_empty() && name.bytes().all(is_word));
        if !is_number && !is_name {
            return Err(format!("{chat:?} is no chat of Telegram. Write its number, such as 123456789, or the @name of a channel."));
        }
        if !token.contains(':') || !token.bytes().all(|byte| is_word(byte) || b":-".contains(&byte)) {
            return Err("The file does not hold the token of a bot, such as 123456:ABC-DEF. The bot @BotFather shows it.".to_string());
        }
        let api = "https://api.telegram.org".to_string();
        Self::new(format!("telegram {chat}"), Kind::Telegram { chat: chat.to_string(), token: token.to_string(), api })
    }

    /// With a secret every message is signed.
    pub fn hook(url: &str, secret: Option<&str>) -> Result<Self, String> {
        if !is_safe(url) {
            return Err("The address of a hook has to begin with https://. Only this machine itself is reached with http://.".to_string());
        }
        let secret = secret.map(str::trim);
        if secret == Some("") {
            return Err("The file with the secret of the hook is empty.".to_string());
        }
        let host = url.split(['/', '?']).nth(2).unwrap_or_default();
        // The path is often the secret itself, so only its checksum tells two hooks of one host apart.
        let sum = hex(&digest::digest(&digest::SHA256, url.as_bytes()).as_ref()[..4]);
        let secret = secret.map(|secret| hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()));
        Self::new(format!("hook {host} {sum}"), Kind::Hook { url: url.to_string(), secret })
    }

    /// `through` is `smtps://NAME@HOST` or `smtp://NAME@HOST`, with a port if it is not the usual one.
    pub fn mail(to: &str, through: &str, password: Option<&str>) -> Result<Self, String> {
        Self::new(format!("mail {to}"), Kind::Mail(Mail::new(to, through, password)?))
    }

    fn new(name: String, kind: Kind) -> Result<Self, String> {
        let control = Arc::new(Control::default());
        Ok(Self { name, kind, client: Client::new(&[], control.clone())?, control, limit: LIMIT })
    }

    /// Trusts these authorities too, besides those that browsers trust.
    pub fn trusting(mut self, roots: &[CertificateDer<'static>]) -> Result<Self, String> {
        self.client = Client::new(roots, self.control.clone())?;
        Ok(self)
    }

    /// What a log and the state file call it. It holds no secret.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Ends a try that is under way, and every later one.
    pub fn stop(&self) {
        self.control.stop();
    }

    /// One try. It takes 10 seconds at most.
    pub fn send(&self, message: &Message) -> Result<(), Failure> {
        let result = match &self.kind {
            Kind::Telegram { chat, token, api } => {
                let json = format!("{{\"chat_id\":{},\"text\":{}}}", quote(chat), quote(&message.text()));
                self.post(&format!("{api}/bot{token}/sendMessage"), &[], &json)
                    .map_err(|(why, sent, wait)| (why.replace(token, "..."), sent, wait))
            }
            Kind::Hook { url, secret } => {
                let json = message.json();
                let sign = |key: &hmac::Key| format!("sha256={}", hex(hmac::sign(key, json.as_bytes()).as_ref()));
                let signature = secret.as_ref().map(sign);
                let headers: Vec<_> = signature.iter().map(|value| ("jetgate-signature", value.as_str())).collect();
                self.post(url, &headers, &json)
            }
            Kind::Mail(mail) => {
                let mut sent = false;
                mail.send(&self.client, self.limit, message, &mut sent).map_err(|why| (why, sent, None))
            }
        };
        result.map_err(|(why, sent, wait)| match (self.control.stopped(), sent) {
            (false, _) => Failure::Again { why, wait },
            (true, false) => Failure::Stopped,
            (true, true) => Failure::Unsure,
        })
    }

    fn post(&self, url: &str, headers: &[(&str, &str)], json: &str) -> Result<(), Trouble> {
        let answer = self.client.deliver(url, headers, json, self.limit).map_err(|why| (why, false, None))?;
        let (status, wait, body) = answer.map_err(|why| (why, true, None))?;
        if (200..300).contains(&status) {
            return Ok(());
        }
        let host = url.split('/').nth(2).unwrap_or_default();
        // Telegram says in the body what is wrong and how long to wait. What a hook says there may be anything.
        let body = Value::read(&body).filter(|_| matches!(self.kind, Kind::Telegram { .. })).unwrap_or(Value::Null);
        let said = body.get("description").text().map(|text| format!(": {}", clean(text))).unwrap_or_default();
        Err((format!("{host} answered with status {status}{said}."), false, body.get("parameters").get("retry_after").number().or(wait)))
    }
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
