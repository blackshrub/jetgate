//! The DNS of domains at Amazon Route 53. It wants signed requests, speaks XML, and has all values of a name in one record set.

use crate::{Control, client::Client, hosts::Place, text::to_digits};
use aws_lc_rs::{
    digest::{SHA256, digest},
    hmac,
};
use plain::named;
use std::{
    iter,
    path::Path,
    sync::Arc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// How often a change is tried that others were faster with, and a request that came too early.
const TRIES: u32 = 5;
/// The first pause after a request that came too early. Each one after it is longer by as much.
const PAUSE: Duration = Duration::from_millis(500);
/// The code of a refusal when the record set is not, or no longer, what the change says it is.
const CHANGED: &str = "InvalidChangeBatch";

/// The account that a key opens.
pub struct Route53 {
    client: Client,
    api: String,
    key: Key,
}

struct Key {
    id: String,
    secret: String,
    /// Keys that are good for a few hours have this too.
    token: Option<String>,
}

/// The values that a name has, as they stand there: in quotes.
struct Set {
    lifetime: u32,
    values: Vec<String>,
}

impl Route53 {
    pub fn new(file: &Path, api: Option<&str>, control: Arc<Control>) -> Result<Self, String> {
        let api = api.unwrap_or("https://route53.amazonaws.com").to_string();
        Ok(Self { key: Key::read(file)?, client: Client::new(&[], control)?, api })
    }

    /// `place` is set as soon as there may be a record.
    pub fn add(&self, domain: &str, name: &str, value: &str, place: &mut Option<Place>) -> Result<(), String> {
        let path = self.zone_of(domain)?;
        let set = self.read(&path, name)?;
        let place = place.insert(Place { path, id: None });
        self.change(&place.path, name, value, true, set)
    }

    /// Takes one value away. Others under the same name stay.
    pub fn remove(&self, name: &str, value: &str, place: &Place) -> Result<(), String> {
        self.change(&place.path, name, value, false, self.read(&place.path, name)?)
    }

    /// Replaces the whole set in one step. That is refused if somebody has changed it since it was read, so no value of others gets lost.
    fn change(&self, path: &str, name: &str, value: &str, is_wanted: bool, mut set: Set) -> Result<(), String> {
        let value = format!("\"{value}\"");
        let mut tries = 1..TRIES;
        while set.values.contains(&value) != is_wanted {
            let mut values = set.values.clone();
            if is_wanted {
                values.push(value.clone());
            } else {
                values.retain(|other| *other != value);
            }
            let changes = [("DELETE", &set.values), ("CREATE", &values)].map(|(action, values)| set.xml(action, name, values)).concat();
            let batch = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                 <ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\">\
                 <ChangeBatch><Changes>{changes}</Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"
            );
            match self.send("POST", &format!("{path}/"), &batch) {
                Err((code, _)) if code == CHANGED && tries.next().is_some() => set = self.read(path, name)?,
                answer => return answer.map(drop).map_err(|(_, why)| why),
            }
        }
        Ok(())
    }

    fn read(&self, path: &str, name: &str) -> Result<Set, String> {
        let answer = self.ask(&format!("{path}?maxitems=1&name={name}&type=TXT"))?;
        // If there is no such set, the answer has the next one.
        let is_ours = |set: &&str| is_name(set, name) && first(set, "Type") == Some("TXT");
        let Some(set) = all(&answer, "ResourceRecordSet").find(is_ours) else {
            return Ok(Set { lifetime: 60, values: Vec::new() });
        };
        let lifetime = first(set, "TTL").filter(|_| first(set, "SetIdentifier").is_none()).and_then(|seconds| seconds.parse().ok());
        let why = || format!("The TXT record {name} at Amazon Route 53 is an alias or has a routing policy, so it was not changed.");
        Ok(Set { lifetime: lifetime.ok_or_else(why)?, values: all(set, "Value").map(plain).collect() })
    }

    /// The zone of a name has this name, or one of those above it. Returns the path of its records.
    fn zone_of(&self, domain: &str) -> Result<String, String> {
        let mut name = domain;
        while let Some((_, above)) = name.split_once('.') {
            // The list begins with the zones of this name. There can be several, and no issuer sees the private ones.
            let zones = self.ask(&format!("/hostedzonesbyname?dnsname={name}&maxitems=100"))?;
            let is_ours = |zone: &&str| is_name(zone, name) && first(zone, "PrivateZone") != Some("true");
            if let Some(id) = all(&zones, "HostedZone").find(is_ours).and_then(|zone| first(zone, "Id")) {
                return Ok(format!("/hostedzone/{}/rrset", id.trim_start_matches("/hostedzone/")));
            }
            name = above;
        }
        Err(format!("Amazon Route 53 has no public zone for {domain} that this key may read."))
    }

    fn ask(&self, path: &str) -> Result<String, String> {
        self.send("GET", path, "").map_err(|(_, why)| why)
    }

    /// The answer to a request. A refusal comes with its code, which is empty if there was no answer.
    fn send(&self, method: &str, path: &str, xml: &str) -> Result<String, (String, String)> {
        let url = format!("{}/2013-04-01{path}", self.api);
        let mut tries = 1..TRIES;
        loop {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
            let headers = self.key.sign("route53", &to_digits(now), method, &url, xml);
            let headers: Vec<_> = headers.iter().map(|(name, value)| (*name, value.as_str())).collect();
            let answer = self.client.call(method, &url, "text/xml", &headers, xml);
            let (status, body) = answer.map_err(|why| (String::new(), why))?;
            let answer = String::from_utf8_lossy(&body).into_owned();
            if (200..300).contains(&status) {
                return Ok(answer);
            }
            // Some refusals have no code, and the outermost element has its name.
            let code = first(&answer, "Code").or_else(|| root(&answer)).unwrap_or_default();
            // An account may send five requests in a second, and change a zone once at a time.
            if (code == "PriorRequestNotComplete" || code.starts_with("Throttling"))
                && let Some(count) = tries.next()
            {
                thread::sleep(PAUSE * count);
                continue;
            }
            let why = format!("Amazon Route 53 refuses {method} {path} (status {status}): {}", self.reason(&answer));
            return Err((code.to_string(), why));
        }
    }

    /// Why something was refused. After a wrong signature the answer repeats parts of the request.
    fn reason(&self, answer: &str) -> String {
        let mut why = all(answer, "Message").map(plain).collect::<Vec<_>>().join(", ");
        for secret in [&self.key.secret, &self.key.id].into_iter().chain(&self.key.token) {
            why = why.replace(secret, "...");
        }
        let why = why.replace(char::is_control, " ");
        if why.is_empty() { "it gives no reason.".to_string() } else { why }
    }
}

impl Set {
    /// One step of a change. A set without values does not exist.
    fn xml(&self, action: &str, name: &str, values: &[String]) -> String {
        if values.is_empty() {
            return String::new();
        }
        let escaped = |value: &String| value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let record = |value| format!("<ResourceRecord><Value>{}</Value></ResourceRecord>", escaped(value));
        let records: String = values.iter().map(record).collect();
        format!(
            "<Change><Action>{action}</Action><ResourceRecordSet><Name>{name}</Name><Type>TXT</Type><TTL>{}</TTL>\
             <ResourceRecords>{records}</ResourceRecords></ResourceRecordSet></Change>",
            self.lifetime
        )
    }
}

impl Key {
    /// Reads the file anew each time, so that a new key counts at once. No error message repeats what stands in it.
    fn read(file: &Path) -> Result<Self, String> {
        const NAMES: [&str; 3] = ["aws_access_key_id", "aws_secret_access_key", "aws_session_token"];
        let path = file.display();
        let text = named::read_to_string(Path::new(file))
            .map_err(|error| format!("The key of Amazon Route 53 cannot be read from {path}: {error}."))?;
        let (mut found, mut has_begun) = ([None, None, None], false);
        for (number, line) in (1..).zip(text.lines().map(str::trim)) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') {
                if has_begun {
                    return Err(format!("{path} has two profiles. Give jetgate a file with one of them."));
                }
            } else {
                let (name, value) = line.split_once('=').ok_or_else(|| format!("Line {number} of {path} is not NAME = VALUE."))?;
                let (name, value) = (name.trim(), value.trim());
                if let Some(at) = NAMES.iter().position(|known| *known == name) {
                    if !value.bytes().all(|byte| byte.is_ascii_graphic()) {
                        return Err(format!("Line {number} of {path} has a character that is in no key."));
                    }
                    if found[at].replace(value.to_string()).is_some() {
                        return Err(format!("{path} has {name} twice."));
                    }
                }
            }
            has_begun = true;
        }
        let [id, secret, token] = found.map(|value| value.filter(|value| !value.is_empty()));
        let missing = |at: usize| format!("{path} has no {}.", NAMES[at]);
        Ok(Self { id: id.ok_or_else(|| missing(0))?, secret: secret.ok_or_else(|| missing(1))?, token })
    }

    /// The headers that show whose request this is (Signature Version 4). Names and values of the query need no escapes here.
    fn sign(&self, service: &str, now: &str, method: &str, url: &str, body: &str) -> Vec<(&'static str, String)> {
        let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let mut query: Vec<_> = query.split('&').collect();
        query.sort_by_key(|part| part.split_once('='));
        let (day, time) = now.split_at(8);
        let now = format!("{day}T{time}");
        let (mut names, mut token) = ("host;x-amz-date", String::new());
        if let Some(value) = &self.token {
            (names, token) = ("host;x-amz-date;x-amz-security-token", format!("x-amz-security-token:{value}\n"));
        }
        let hash = |text: &str| hex(digest(&SHA256, text.as_bytes()).as_ref());
        let query = query.join("&");
        let request = format!("{method}\n{path}\n{query}\nhost:{host}\nx-amz-date:{now}\n{token}\n{names}\n{}", hash(body));
        let scope = format!("{day}/us-east-1/{service}/aws4_request");
        let text = format!("AWS4-HMAC-SHA256\n{now}\n{scope}\n{}", hash(&request));
        let mac = |key: Vec<u8>, text: &str| hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &key), text.as_bytes()).as_ref().to_vec();
        let key = scope.split('/').fold(format!("AWS4{}", self.secret).into_bytes(), mac);
        let signature = hex(&mac(key, &text));
        let who = format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}", self.id);
        let token = self.token.iter().map(|token| ("X-Amz-Security-Token", token.clone()));
        [("Authorization", who), ("X-Amz-Date", now)].into_iter().chain(token).collect()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What stands in each element with this name. None that is asked for here has another of its own name inside.
fn all<'a>(xml: &'a str, name: &str) -> impl Iterator<Item = &'a str> + use<'a> {
    let (open, close, mut rest) = (format!("<{name}"), format!("</{name}>"), xml);
    iter::from_fn(move || {
        loop {
            rest = rest.split_once(open.as_str())?.1;
            // `<Values>` is not `<Value>`.
            if rest.starts_with(|next: char| next == '>' || next.is_ascii_whitespace()) {
                let (inside, after) = rest.split_once('>')?.1.split_once(close.as_str())?;
                rest = after;
                return Some(inside);
            }
        }
    })
}

fn first<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    all(xml, name).next()
}

/// The name of the outermost element.
fn root(xml: &str) -> Option<&str> {
    let element = xml.split('<').find(|part| part.starts_with(|first: char| first.is_ascii_alphabetic()))?;
    element.split(|next: char| next == '>' || next.is_ascii_whitespace()).next()
}

/// Whether a zone or a set has this name. There it ends with a dot.
fn is_name(xml: &str, name: &str) -> bool {
    first(xml, "Name").is_some_and(|text| text.trim_end_matches('.').eq_ignore_ascii_case(name))
}

fn plain(text: &str) -> String {
    let text = text.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'");
    text.replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{Dns, Records, Way};
    use std::{
        fs,
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
    };

    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

    #[test]
    fn requests_are_signed_as_amazon_shows_it() {
        // From the test suite of Amazon for Signature Version 4: get-vanilla-query-order-key-case and post-sts-header-before.
        let mut key = Key { id: "AKIDEXAMPLE".into(), secret: SECRET.into(), token: None };
        let (now, url) = ("20150830123600Z", "https://example.amazonaws.com/");
        let headers = key.sign("service", now, "GET", &format!("{url}?Param2=value2&Param1=value1"), "");
        let who = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date";
        let signature = "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500";
        assert_eq!(headers[0], ("Authorization", format!("{who}, Signature={signature}")));
        assert_eq!(headers[1..], [("X-Amz-Date", "20150830T123600Z".to_string())]);

        let token = "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7\
                     mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+\
                     xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==";
        key.token = Some(token.to_string());
        let headers = key.sign("service", now, "POST", url, "");
        let signature = "85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead";
        assert_eq!(headers[0], ("Authorization", format!("{who};x-amz-security-token, Signature={signature}")));
        assert_eq!(headers[2], ("X-Amz-Security-Token", token.to_string()));
    }

    #[test]
    fn a_file_with_one_key_is_read_and_others_are_told_without_it() {
        let file = std::env::temp_dir().join(format!("jetgate-route53-{}-key", std::process::id()));
        let read = |text: &str| {
            fs::write(&file, text).unwrap();
            Key::read(&file).map(|key| (key.id, key.secret, key.token)).map_err(|why| why.replace(&file.display().to_string(), "FILE"))
        };
        let good = "# for jetgate\n\n[default]\naws_access_key_id = ID\naws_secret_access_key=top=secret\nregion = eu-west-1\n";
        assert_eq!(read(good), Ok(("ID".into(), "top=secret".into(), None)));
        assert_eq!(read(&format!("{good}aws_session_token = to/ken\r\n")).unwrap().2.as_deref(), Some("to/ken"));
        let wrong = [
            (format!("{good}[other]\naws_access_key_id = ID2\n"), "FILE has two profiles. Give jetgate a file with one of them."),
            (format!("{good}aws_access_key_id = ID2\n"), "FILE has aws_access_key_id twice."),
            (format!("{good}top secret"), "Line 7 of FILE is not NAME = VALUE."),
            ("aws_secret_access_key = top secret".into(), "Line 1 of FILE has a character that is in no key."),
            ("aws_secret_access_key = top".into(), "FILE has no aws_access_key_id."),
            ("aws_access_key_id = ID\naws_secret_access_key =".into(), "FILE has no aws_secret_access_key."),
        ];
        for (text, why) in wrong {
            assert_eq!(read(&text), Err(why.to_string()));
        }
        fs::remove_file(&file).unwrap();
        assert!(read_error(&file).starts_with("The key of Amazon Route 53 cannot be read from "));
    }

    fn read_error(file: &Path) -> String {
        Key::read(file).err().unwrap()
    }

    /// Gives these answers, one request after the other. An answer without a status is one that gets lost.
    fn answering(answers: Vec<(&'static str, String)>) -> (String, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let asked = thread::spawn(move || {
            let answer = |(status, body): (&str, String)| {
                let (mut socket, mut request) = (BufReader::new(listener.accept().unwrap().0), String::new());
                while !request.ends_with("\r\n\r\n") {
                    assert!(socket.read_line(&mut request).unwrap() > 0);
                }
                for header in
                    ["Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/", "X-Amz-Date: 20", "X-Amz-Security-Token: to/ken\r\n"]
                {
                    assert!(request.contains(&format!("\r\n{header}")), "{request}");
                }
                let length = request.split_once("Content-Length: ").unwrap().1.split_once("\r\n").unwrap().0.parse().unwrap();
                let mut xml = vec![0; length];
                socket.read_exact(&mut xml).unwrap();
                if !status.is_empty() {
                    let answer = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                    socket.get_mut().write_all(answer.as_bytes()).unwrap();
                }
                let line = request.split_once(" HTTP/1.1").unwrap().0.replace("/2013-04-01", "");
                format!("{line} {}", String::from_utf8(xml).unwrap()).trim_end().to_string()
            };
            answers.into_iter().map(answer).collect()
        });
        (api, asked)
    }

    /// Adds a record for www.example.com and removes it. Returns both results and what the API was asked.
    fn change(name: &str, answers: Vec<(&'static str, String)>) -> (Result<(), String>, Vec<String>, Vec<String>) {
        let key = std::env::temp_dir().join(format!("jetgate-route53-{}-{name}", std::process::id()));
        fs::write(&key, format!("aws_access_key_id=AKIDEXAMPLE\naws_secret_access_key={SECRET}\naws_session_token=to/ken\n")).unwrap();
        let (api, asked) = answering(answers);
        let (dns, control) = (Dns { way: Way::Route53 { key: key.clone(), api: Some(api) }, seen_at: None }, Arc::default());
        let mut records = Records::new(&dns, &control);
        let added = records.add("www.example.com", "abc".to_string());
        // The record goes also when the server stops.
        control.stop();
        let left = records.remove();
        fs::remove_file(key).unwrap();
        (added, left, asked.join().unwrap())
    }

    const HEAD: &str = "<?xml version=\"1.0\"?>\n";
    const SET: &str = "GET /hostedzone/Z1/rrset?maxitems=1&name=_acme-challenge.www.example.com&type=TXT";

    fn zones(zones: &[(&str, &str, bool)]) -> (&'static str, String) {
        let zone = |(id, name, is_private): &(&str, &str, bool)| {
            let config = format!("<Config><Comment>&lt;Name&gt;</Comment><PrivateZone>{is_private}</PrivateZone></Config>");
            format!("<HostedZone><Id>/hostedzone/{id}</Id><Name>{name}.</Name>{config}</HostedZone>")
        };
        let zones: String = zones.iter().map(zone).collect();
        let kind = "ListHostedZonesByNameResponse";
        ("200 OK", format!("{HEAD}<{kind} xmlns=\"x\"><HostedZones>{zones}</HostedZones><MaxItems>100</MaxItems></{kind}>"))
    }

    /// The two answers that lead to the zone of example.com.
    fn way() -> [(&'static str, String); 2] {
        [zones(&[("Z0", "zebra.org", false)]), zones(&[("Z1", "example.com", false)])]
    }

    fn set(name: &str, values: &[&str]) -> (&'static str, String) {
        let values: String = values.iter().map(|value| format!("<ResourceRecord><Value>{value}</Value></ResourceRecord>")).collect();
        let set = format!("<Name>{name}.</Name><Type>TXT</Type><TTL>300</TTL><ResourceRecords>{values}</ResourceRecords>");
        let kind = "ListResourceRecordSetsResponse";
        let sets = format!("<ResourceRecordSets><ResourceRecordSet>{set}</ResourceRecordSet></ResourceRecordSets>");
        ("200 OK", format!("{HEAD}<{kind} xmlns=\"x\">{sets}<IsTruncated>false</IsTruncated></{kind}>"))
    }

    fn ours(values: &[&str]) -> (&'static str, String) {
        set("_acme-challenge.www.example.com", values)
    }

    fn done() -> (&'static str, String) {
        let info = "<ChangeInfo><Id>/change/C1</Id><Status>PENDING</Status></ChangeInfo>";
        ("200 OK", format!("{HEAD}<ChangeResourceRecordSetsResponse>{info}</ChangeResourceRecordSetsResponse>"))
    }

    fn refused(status: &'static str, code: &str, why: &str) -> (&'static str, String) {
        let error = format!("<Error><Type>Sender</Type><Code>{code}</Code><Message>{why}</Message></Error>");
        (status, format!("{HEAD}<ErrorResponse xmlns=\"x\">{error}<RequestId>1</RequestId></ErrorResponse>"))
    }

    /// The steps of a change, in short.
    fn steps(asked: &str) -> Vec<String> {
        assert!(asked.starts_with("POST /hostedzone/Z1/rrset/ <?xml "), "{asked}");
        let step = |step| {
            assert!(is_name(step, "_acme-challenge.www.example.com"));
            let values: Vec<_> = all(step, "Value").collect();
            format!("{} {} {}", first(step, "Action").unwrap(), first(step, "TTL").unwrap(), values.join(" "))
        };
        all(asked, "Change").map(step).collect()
    }

    #[test]
    fn a_record_comes_and_goes() {
        // The first list of records has only one of another name.
        let [no, yes] = way();
        let (added, left, asked) = change("good", vec![no, yes, set("zoo.example.com", &["\"x\""]), done(), ours(&["\"abc\""]), done()]);
        assert_eq!((added, left), (Ok(()), Vec::new()));
        let zones = ["www.example.com", "example.com"].map(|name| format!("GET /hostedzonesbyname?dnsname={name}&maxitems=100"));
        assert_eq!(asked[..3], [zones[0].as_str(), &zones[1], SET]);
        let create = "POST /hostedzone/Z1/rrset/ <?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                      <ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes>\
                      <Change><Action>CREATE</Action><ResourceRecordSet><Name>_acme-challenge.www.example.com</Name><Type>TXT</Type>\
                      <TTL>60</TTL><ResourceRecords><ResourceRecord><Value>\"abc\"</Value></ResourceRecord></ResourceRecords>\
                      </ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>";
        assert_eq!(asked[3..5], [create, SET]);
        // It goes as it stands there, with the lifetime that somebody has given it since.
        assert_eq!(steps(&asked[5]), [r#"DELETE 300 "abc""#]);
    }

    #[test]
    fn values_of_others_stay() {
        let [no, yes] = way();
        let both = ours(&["&quot;a&amp;b&quot; \"c\"", "\"abc\""]);
        let (added, left, asked) = change("others", vec![no, yes, ours(&["&quot;a&amp;b&quot; \"c\""]), done(), both, done()]);
        assert_eq!((added, left), (Ok(()), Vec::new()));
        let (other, both) = (r#"300 "a&amp;b" "c""#, r#"300 "a&amp;b" "c" "abc""#);
        assert_eq!(steps(&asked[3]), [format!("DELETE {other}"), format!("CREATE {both}")]);
        assert_eq!(steps(&asked[5]), [format!("DELETE {both}"), format!("CREATE {other}")]);

        // Somebody has changed the set between the question and the change, and both forms of that refusal are known.
        let [no, yes] = way();
        let form = format!("{HEAD}<InvalidChangeBatch xmlns=\"x\"><Messages><Message>Not found</Message></Messages></InvalidChangeBatch>");
        let answers = vec![
            no,
            yes,
            ours(&["\"one\""]),
            refused("400 Bad Request", CHANGED, "[Tried to delete]"),
            ours(&["\"one\"", "\"two\""]),
            done(),
            ours(&["\"one\"", "\"two\"", "\"abc\""]),
            ("400 Bad Request", form),
            ours(&["\"two\"", "\"abc\""]),
            done(),
        ];
        let (added, left, asked) = change("between", answers);
        assert_eq!((added, left), (Ok(()), Vec::new()));
        assert_eq!(steps(&asked[3]), [r#"DELETE 300 "one""#, r#"CREATE 300 "one" "abc""#]);
        assert_eq!(steps(&asked[5]), [r#"DELETE 300 "one" "two""#, r#"CREATE 300 "one" "two" "abc""#]);
        assert_eq!(steps(&asked[9]), [r#"DELETE 300 "two" "abc""#, r#"CREATE 300 "two""#]);
    }

    #[test]
    fn a_record_goes_also_after_a_lost_answer() {
        let [no, yes] = way();
        let (added, left, asked) =
            change("lost", vec![no, yes, set("zoo.example.com", &[]), ("", String::new()), ours(&["\"abc\""]), done()]);
        assert!(added.unwrap_err().starts_with("The record _acme-challenge.www.example.com could not be added. "));
        assert_eq!((left, steps(&asked[5])), (Vec::new(), vec![r#"DELETE 300 "abc""#.to_string()]));
    }

    #[test]
    fn a_change_that_is_refused_each_time_ends() {
        let mut answers = way().to_vec();
        for _ in 0..TRIES {
            answers.extend([set("zoo.example.com", &[]), refused("400 Bad Request", CHANGED, "It has a CNAME")]);
        }
        answers.push(set("zoo.example.com", &[]));
        let (added, left, _) = change("never", answers);
        assert!(added.unwrap_err().ends_with("Amazon Route 53 refuses POST /hostedzone/Z1/rrset/ (status 400): It has a CNAME"));
        assert_eq!(left, Vec::<String>::new());
    }

    #[test]
    fn a_request_that_came_too_early_is_sent_again() {
        let [no, yes] = way();
        let busy = refused("400 Bad Request", "PriorRequestNotComplete", "Wait");
        let early = ("400 Bad Request", format!("{HEAD}<ThrottlingException>\n  <Message>Rate</Message>\n</ThrottlingException>"));
        let answers = vec![no, early, yes, ours(&["\"x\""]), busy, done(), ours(&["\"x\""])];
        let (added, left, asked) = change("early", answers);
        assert_eq!((added, left), (Ok(()), Vec::new()));
        assert_eq!((&asked[1], &asked[4]), (&asked[2], &asked[5]));
    }

    #[test]
    fn a_refusal_is_told_without_the_key() {
        let why = format!("No &apos;AKIDEXAMPLE&apos;\n{SECRET} to/ken");
        let (added, left, _) = change("closed", vec![refused("403 Forbidden", "SignatureDoesNotMatch", &why)]);
        let told = "(status 403): No '...' ... ...";
        let path = "/hostedzonesbyname?dnsname=www.example.com&maxitems=100";
        assert!(added.unwrap_err().ends_with(&format!("Amazon Route 53 refuses GET {path} {told}")));
        assert_eq!(left, Vec::<String>::new());

        let [no, yes] = way();
        let denied = refused("403 Forbidden", "AccessDenied", &why);
        let (added, left, _) = change("stays", vec![no, yes, set("zoo.example.com", &[]), done(), ours(&["\"abc\""]), denied]);
        assert_eq!(added, Ok(()));
        let why = format!("Amazon Route 53 refuses POST /hostedzone/Z1/rrset/ {told}");
        assert_eq!(left, [format!("Check the DNS record _acme-challenge.www.example.com and remove it if it is still there. {why}")]);
    }

    #[test]
    fn only_public_zones_and_simple_records_count() {
        let hidden = || zones(&[("Z8", "www.example.com", true), ("Z9", "www.example.com", true)]);
        let split = zones(&[("Z7", "example.com", true), ("Z1", "EXAMPLE.com", false)]);
        let (status, text) = ours(&["\"x\""]);
        let policy = text.replace("<TTL>", "<SetIdentifier>a</SetIdentifier><Weight>1</Weight><TTL>");
        let (added, left, asked) = change("private", vec![hidden(), split, (status, policy)]);
        assert_eq!(asked[2], SET);
        assert!(added.unwrap_err().ends_with(" is an alias or has a routing policy, so it was not changed."));
        assert_eq!(left, Vec::<String>::new());

        let (added, ..) = change("none", vec![hidden(), zones(&[])]);
        assert!(added.unwrap_err().ends_with("Amazon Route 53 has no public zone for www.example.com that this key may read."));
    }
}
