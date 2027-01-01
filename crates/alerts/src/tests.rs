use super::*;
use crate::{
    mail::{header, stuffed},
    way::Kind,
};
use certificates::from_base64;
use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::PrivateKeyDer};
use std::{
    io::{BufRead, BufReader, Read},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    sync::{
        atomic::{AtomicU64, Ordering::SeqCst},
        mpsc::{self, Receiver},
    },
    time::{Duration, Instant},
};

const START: u64 = 1_798_527_600; // 2026-12-29 07:00:00 UTC

struct Place {
    path: PathBuf,
    time: Arc<AtomicU64>,
}

impl Place {
    fn new(name: &str) -> Self {
        let folder = std::env::temp_dir().join(format!("alerts-{}-{name}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        Self { path: folder.join("alerts"), time: Arc::new(AtomicU64::new(START)) }
    }

    fn open(&self) -> Arc<Alerts> {
        let time = self.time.clone();
        Arc::new(Alerts::open(&self.path, "web1", Box::new(move || time.load(SeqCst))))
    }

    fn at(&self, seconds: u64) {
        self.time.store(START + seconds, SeqCst);
    }

    /// The titles of what leaves now to one address, all of which arrives.
    fn told(&self, alerts: &Alerts, seconds: u64) -> Vec<String> {
        self.at(seconds);
        let messages = alerts.due(&["a"]);
        messages.iter().for_each(|message| alerts.done(message, Ok(())));
        messages.iter().map(Message::title).collect()
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.path.parent().unwrap());
    }
}

fn again(wait: Option<u64>) -> Result<(), Failure> {
    Err(Failure::Again { why: "It is closed.".to_string(), wait })
}

#[test]
fn a_trouble_is_told_once_and_its_end_once() {
    let place = Place::new("once");
    let alerts = place.open();
    alerts.begins("app shop", "The application shop\r\ndoes not\u{202e} answer.", "jetgate apps");
    assert!(place.told(&alerts, 29).is_empty());
    alerts.begins("app shop", "Something else.", "");
    assert_eq!(place.told(&alerts, 30), ["web1: The application shop  does not  answer."]);
    alerts.begins("app shop", "Something else.", "");
    assert!(place.told(&alerts, 500).is_empty());
    // Back for a moment, which is no end.
    alerts.ends("app shop");
    place.at(510);
    alerts.begins("app shop", "", "");
    assert!(place.told(&alerts, 600).is_empty());
    alerts.ends("app shop");
    alerts.ends("app shop");
    alerts.ends("nothing");
    assert!(place.told(&alerts, 629).is_empty());
    assert_eq!(place.told(&alerts, 630), ["web1: Over: The application shop  does not  answer."]);
    assert!(place.told(&alerts, 9000).is_empty());
    assert!(alerts.said().is_empty());
}

#[test]
fn a_confirmed_recovery_waiting_for_a_batch_survives_the_next_outage() {
    let place = Place::new("recovery");
    let alerts = place.open();
    alerts.begins("a", "First.", "");
    assert_eq!(place.told(&alerts, 30), ["web1: First."]);
    place.at(100);
    alerts.ends("a");
    place.at(125);
    alerts.begins("b", "Other.", "");
    assert!(place.told(&alerts, 130).is_empty());
    place.at(145);
    alerts.begins("a", "Second.", "");
    alerts.begins("a", "Duplicate.", "");
    assert_eq!(place.told(&alerts, 155), ["web1: Troubles: 1 new, 1 over"]);
    assert_eq!(place.told(&alerts, 175), ["web1: Second."]);
}

#[test]
fn a_corrected_start_survives_a_restart() {
    let place = Place::new("clock");
    let alerts = place.open();
    place.at(4000);
    alerts.begins("a", "A.", "");
    assert!(place.told(&alerts, 4000).is_empty());
    assert!(place.told(&alerts, 400).is_empty());
    drop(alerts);
    place.at(425);
    let alerts = place.open();
    assert!(place.told(&alerts, 425).is_empty());
    assert_eq!(place.told(&alerts, 430), ["web1: A."]);
}

#[test]
fn a_restart_keeps_the_corrected_times_of_deliveries() {
    let place = Place::new("delivery-clock");
    let alerts = place.open();
    // Only the delivery times move back. Correcting a notice as well would save the queue anyway.
    for i in 0..MOST {
        place.at(i as u64);
        alerts.once(&format!("k{i}"), "Notice.", "");
        assert_eq!(place.told(&alerts, 4000 + i as u64), ["web1: Notice."]);
    }
    assert!(place.told(&alerts, 400).is_empty());
    assert!(alerts.said().is_empty());
    drop(alerts);
    place.at(400 + WINDOW - 1);
    let alerts = place.open();
    alerts.once("update", "Update available.", "");
    assert!(place.told(&alerts, 400 + WINDOW - 1).is_empty());
    assert_eq!(place.told(&alerts, 400 + WINDOW), ["web1: Update available."]);
}

#[test]
fn a_new_message_can_leave_when_the_address_has_room_again() {
    let place = Place::new("waiting-clock");
    let alerts = place.open();
    for i in 0..MOST {
        let now = 86_400 + i as u64;
        place.at(now);
        alerts.once(&format!("k{i}"), "Notice.", "");
        assert_eq!(place.told(&alerts, now), ["web1: Notice."]);
    }
    let now = 86_400 + MOST as u64;
    place.at(now);
    alerts.once("more", "One more.", "");
    assert!(place.told(&alerts, now).is_empty());
    assert!(place.told(&alerts, 10).is_empty());
    assert!(alerts.said().is_empty());
    drop(alerts);
    let alerts = place.open();
    assert!(place.told(&alerts, 10 + WINDOW - 1).is_empty());
    assert_eq!(place.told(&alerts, 10 + WINDOW), ["web1: One more."]);
    assert!(place.told(&alerts, now).is_empty());
}

#[test]
fn a_restart_keeps_the_corrected_time_of_a_retry() {
    let place = Place::new("retry-clock");
    let alerts = place.open();
    alerts.once("a", "Notice.", "");
    place.at(4000);
    alerts.done(&alerts.due(&["a"])[0], again(Some(LONGEST_PAUSE)));
    assert!(place.told(&alerts, 400).is_empty());
    assert!(alerts.said().is_empty());
    drop(alerts);
    place.at(400 + LONGEST_PAUSE);
    let alerts = place.open();
    assert_eq!(place.told(&alerts, 400 + LONGEST_PAUSE), ["web1: Notice."]);
}

#[test]
fn a_short_trouble_is_none_but_one_that_nobody_looked_at_is() {
    let place = Place::new("short");
    let alerts = place.open();
    alerts.begins("a", "A.", "");
    place.at(20);
    alerts.ends("a");
    assert!(place.told(&alerts, 45).is_empty() && place.told(&alerts, 60).is_empty());
    // It lasted 40 seconds, and nothing was sent for a while.
    alerts.begins("b", "B.", "");
    place.at(100);
    alerts.ends("b");
    assert_eq!(place.told(&alerts, 200), ["web1: Troubles: 1 new, 1 over"]);
    // Without an address nothing counts as told.
    alerts.begins("c", "C.", "");
    place.at(300);
    assert!(alerts.due(&[]).is_empty());
    assert_eq!(place.told(&alerts, 301), ["web1: C."]);
    // The clock is set back by an hour.
    place.at(4000);
    alerts.begins("d", "D.", "");
    assert!(place.told(&alerts, 400).is_empty());
    assert_eq!(place.told(&alerts, 430), ["web1: D."]);
}

#[test]
fn what_comes_together_is_one_message() {
    let place = Place::new("together");
    let alerts = place.open();
    for (at, key) in [(0, "a"), (10, "b"), (25, "c")] {
        place.at(at);
        alerts.begins(key, &format!("The disk {key} is full."), "jetgate disks");
    }
    assert!(place.told(&alerts, 54).is_empty());
    place.at(55);
    let messages = alerts.due(&["a"]);
    assert_eq!(messages.len(), 1);
    let text = messages[0].text();
    assert!(text.starts_with("web1: Troubles: 3 new\n- The disk a is full. (since 2026-12-29 07:00:00 UTC)\n- The disk b"), "{text}");
    assert!(text.ends_with("07:00:25 UTC)\nTo see more: jetgate disks"), "{text}");
    let json = Value::read(messages[0].json().as_bytes()).unwrap();
    assert_eq!((json.get("key").text(), json.get("since").text()), (Some("a"), Some("2026-12-29T07:00:00Z")));
    assert_eq!((json.get("more").list().len(), json.get("server").text()), (2, Some("web1")));
}

#[test]
fn many_troubles_fit_into_one_message() {
    let place = Place::new("many");
    let alerts = place.open();
    (0..500).for_each(|at| alerts.begins(&format!("k{at}"), &"\u{1f600}".repeat(400), ""));
    place.at(30);
    let message = alerts.due(&["a"]).remove(0);
    assert_eq!((message.notes.len(), message.left_out, message.title()), (200, 300, "web1: 500 changes".to_string()));
    let text = message.text();
    assert!(text.encode_utf16().count() < 4096 && text.ends_with(" more."), "{text}");
}

#[test]
fn a_long_command_survives_a_restart_whole_or_is_left_out() {
    let place = Place::new("long-command");
    let alerts = place.open();
    let path = format!("/var/log/{}/{}/access.log", "a".repeat(150), "b".repeat(150));
    alerts.once("one", "First.", &"\u{1f600}".repeat(2049));
    alerts.begins("two", &"x".repeat(301), &format!(" tail\t{path}\n"));
    alerts.once("three", "Third.", "jetgate disks");
    assert!(alerts.due(&["a"]).is_empty());
    place.at(30);
    alerts.done(&alerts.due(&["a"])[0], again(None));
    drop(alerts);

    place.at(90);
    let message = place.open().due(&["a"]).remove(0);
    assert!(message.notes[0].see.is_empty());
    assert_eq!(message.notes[1].text, format!("{}...", "x".repeat(300)));
    assert!(message.text().ends_with(&format!("\nTo see more: tail {path}, jetgate disks")));
}

#[test]
fn commands_fit_together_with_the_list() {
    for (name, letter) in [("letters", "b"), ("two-units", "\u{1f600}")] {
        let place = Place::new(name);
        let alerts = place.open();
        for n in 0..10 {
            let command = format!("jetgate inspect {n} {}", letter.repeat(280));
            alerts.begins(&format!("site{n}"), &"a".repeat(250), &command);
        }
        place.at(30);
        let message = alerts.due(&["a"]).remove(0);
        let text = message.text();
        assert!(text.encode_utf16().count() <= 4096);
        let (_, commands) = text.split_once("\nTo see more: ").unwrap();
        assert!(commands.split(", ").all(|command| message.notes.iter().any(|note| note.see == command)));
        assert_eq!(message.notes.len(), 10);
    }
}

#[test]
fn a_restart_repeats_nothing_and_loses_nothing() {
    let place = Place::new("restart");
    let alerts = place.open();
    alerts.begins("a", "A \"quoted\" one.", "jetgate apps");
    alerts.once("version 1.1", "Version 1.1 is out.", "");
    assert_eq!(place.told(&alerts, 30), ["web1: Troubles: 1 new, 1 for information"]);
    let mode = fs::metadata(&place.path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let alerts = place.open();
    alerts.begins("a", "A.", "");
    alerts.once("version 1.1", "Version 1.1 is out.", "");
    assert!(place.told(&alerts, 100).is_empty());
    alerts.ends("a");
    assert!(place.told(&alerts, 110).is_empty());
    let alerts = place.open();
    assert_eq!(place.told(&alerts, 130), ["web1: Over: A \"quoted\" one."]);
    // What is gone from the configuration ends without a message.
    alerts.begins("b", "B.", "");
    assert_eq!(place.told(&alerts, 160), ["web1: B."]);
    alerts.keep(|key| key != "b");
    alerts.ends("b");
    assert!(place.told(&alerts, 300).is_empty() && place.open().said().is_empty());
}

#[test]
fn a_crash_between_two_messages_repeats_none_and_says_which_is_unsure() {
    let place = Place::new("crash");
    let alerts = place.open();
    alerts.begins("a", "A.", "");
    place.at(30);
    let messages = alerts.due(&["one", "two", "three"]);
    assert_eq!(messages.len(), 3);
    alerts.done(&messages[0], Ok(()));
    alerts.done(&messages[2], again(None));
    // Here the server ends, with the message to "two" on its way.
    let alerts = place.open();
    let said = alerts.said();
    assert!(said.len() == 1 && said[0].contains("on its way to two") && said[0].ends_with("web1: A."), "{said:?}");
    place.at(90);
    let messages = alerts.due(&["one", "two", "three"]);
    assert_eq!(messages.iter().map(|message| message.to.as_str()).collect::<Vec<_>>(), ["three"]);
    // A stop in order: what had not left yet leaves after the start.
    alerts.done(&messages[0], Err(Failure::Stopped));
    let alerts = place.open();
    assert!(alerts.said().is_empty());
    let messages = alerts.due(&["one", "two", "three"]);
    assert_eq!(messages.len(), 1);
    alerts.done(&messages[0], Err(Failure::Unsure));
    assert!(alerts.said()[0].contains("on its way to three"));
    assert!(place.open().due(&["one", "two", "three"]).is_empty());
}

#[test]
fn a_broken_file_or_a_full_disk_holds_no_message_back() {
    let place = Place::new("broken");
    fs::write(&place.path, "{\"next\":7}\nrubbish\n{\"trouble\":\"a\"}\n{\"message\":1}\n").unwrap();
    let alerts = place.open();
    assert!(alerts.said()[0].starts_with("3 lines of "));
    let gone = Place { path: place.path.with_file_name("none").join("alerts"), time: place.time.clone() };
    let alerts = gone.open();
    alerts.begins("disk", "The disk is full.", "");
    assert_eq!(gone.told(&alerts, 30), ["web1: The disk is full."]);
    assert!(gone.told(&alerts, 31).is_empty());
    let said = alerts.said();
    assert!(said.len() == 1 && said[0].contains("cannot be written"), "{said:?}");
}

#[test]
fn a_message_is_tried_five_times_and_then_said() {
    let place = Place::new("tries");
    let mut alerts = place.open();
    alerts.begins("a", "A.", "");
    let mut at = 30;
    for (wait, pause) in [(None, 60), (Some(400), 400), (Some(5), 900), (None, 3600)] {
        place.at(at);
        alerts.done(&alerts.due(&["a"])[0], again(wait));
        // The tries go on where they were.
        alerts = place.open();
        at += pause;
        place.at(at - 1);
        assert!(alerts.due(&["a"]).is_empty() && alerts.said().is_empty());
    }
    place.at(at);
    alerts.done(&alerts.due(&["a"])[0], again(None));
    assert_eq!(alerts.said(), ["A message did not reach a in 5 tries. It is closed. The message: web1: A."]);
    assert!(place.told(&alerts, at + 9000).is_empty());
    // An address that goes away takes its messages with it, but not in silence.
    alerts.begins("b", "B.", "");
    place.at(at + 9030);
    alerts.done(&alerts.due(&["a"])[0], again(None));
    alerts.due(&["b"]);
    assert!(alerts.said()[0].contains("no longer names a"));
}

#[test]
fn too_many_messages_become_one_with_their_number() {
    let place = Place::new("flood");
    let alerts = place.open();
    let mut told = Vec::new();
    // A new trouble every 31 seconds, so each one is a message of its own.
    for at in 0..15 {
        place.at(at * 31);
        alerts.begins(&format!("k{at}"), &format!("Trouble {at}."), "");
        told.extend(place.told(&alerts, at * 31 + 30));
    }
    assert_eq!(told.len(), 10);
    assert!(place.told(&alerts, 629).is_empty());
    place.at(630);
    let messages = alerts.due(&["a"]);
    assert_eq!((messages.len(), messages[0].notes.len(), messages[0].held), (1, 5, 5));
    assert!(messages[0].text().contains("\n5 messages were held back and are together in this one."));
}

/// Answers every connection with this text once a whole request is there, and hands out what was asked.
fn http(answer: &'static str) -> (String, Receiver<(String, String)>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (place, (send, asked)) = (listener.local_addr().unwrap(), mpsc::channel());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let (mut stream, mut head, mut length) = (BufReader::new(stream.unwrap()), String::new(), 0);
            while !head.ends_with("\r\n\r\n") && stream.read_line(&mut head).unwrap() > 0 {
                let last = head.lines().last().unwrap_or_default();
                length = last.strip_prefix("Content-Length: ").map_or(length, |length| length.parse().unwrap());
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            if !answer.is_empty() {
                stream.get_mut().write_all(answer.as_bytes()).unwrap();
            }
            let _ = send.send((head, String::from_utf8(body).unwrap()));
            if answer.is_empty() {
                // Never an answer. It ends when the other side does.
                let _ = stream.read(&mut [0]);
            }
        }
    });
    (format!("http://{place}"), asked)
}

#[test]
fn telegram_says_how_long_to_wait_and_no_text_holds_the_token() {
    let body = r#"{"ok":false,"description":"Too Many Requests for 12:se-cret","parameters":{"retry_after":400}}"#;
    let (place, asked) = http(Box::leak(format!("HTTP/1.1 429 Slow\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_boxed_str()));
    let mut way = Way::telegram("-100123", "12:se-cret\n").unwrap();
    let Kind::Telegram { api, .. } = &mut way.kind else { panic!() };
    *api = place;
    let (files, way) = (Place::new("telegram"), Arc::new(way));
    let alerts = files.open();
    alerts.begins("a", "<b>A</b>\nB", "");
    files.at(30);
    alerts.round(std::slice::from_ref(&way)).into_iter().for_each(|thread| thread.join().unwrap());
    let (head, json) = asked.recv().unwrap();
    assert!(head.starts_with("POST /bot12:se-cret/sendMessage HTTP/1.1\r\n") && head.contains("Content-Type: application/json\r\n"));
    let json = Value::read(json.as_bytes()).unwrap();
    assert_eq!(json.get("chat_id").text(), Some("-100123"));
    assert_eq!(json.get("text").text(), Some("web1: <b>A</b> B\nSince 2026-12-29 07:00:00 UTC."));
    let kept = fs::read_to_string(&files.path).unwrap();
    assert!(kept.contains(&format!("\"tries\":1,\"due\":{}", START + 430)) && !kept.contains("se-cret"), "{kept}");
    let Err(Failure::Again { why, wait }) = way.send(&Message::test("web1", START)) else { panic!() };
    assert!(why.ends_with("answered with status 429: Too Many Requests for ....") && wait == Some(400), "{why}");
    for (chat, token) in [("me", "1:a"), ("", "1:a"), ("12", "1:a/../b"), ("12", "secret")] {
        let error = Way::telegram(chat, token).err().unwrap();
        assert!(!error.contains(token), "{error}");
    }
}

#[test]
fn a_hook_is_signed_and_a_slow_one_holds_nobody_up() {
    let (slow, _asked) = http("");
    let (quick, asked) = http("HTTP/1.1 204 Done\r\n\r\n");
    let mut dead = Way::hook(&format!("{slow}/se-cret"), None).unwrap();
    dead.limit = Duration::from_millis(1500);
    let good = Way::hook(&format!("{quick}/in?x=1"), Some("key\n")).unwrap();
    let (files, ways) = (Place::new("hook"), [Arc::new(dead), Arc::new(good)]);
    let (alerts, began) = (files.open(), Instant::now());
    alerts.begins("a", "A.", "");
    files.at(30);
    let mut threads = alerts.round(&ways);
    let (head, json) = asked.recv_timeout(Duration::from_millis(1400)).unwrap();
    assert!(began.elapsed() < Duration::from_millis(1400) && !threads[0].is_finished());
    threads.pop().unwrap().join().unwrap();
    // The slow one is not asked a second time meanwhile, and the quick one gets the next message.
    alerts.ends("a");
    files.at(60);
    alerts.round(&ways);
    let (_, second) = asked.recv_timeout(Duration::from_millis(1400)).unwrap();
    assert!(second.contains("\"state\":\"ends\"") && second.contains("\"until\":\"2026-12-29T07:00:30Z\""), "{second}");
    let signature = head.lines().find_map(|line| line.strip_prefix("jetgate-signature: sha256=")).unwrap();
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, b"key");
    let bytes: Vec<_> = (0..32).map(|at| u8::from_str_radix(&signature[2 * at..2 * at + 2], 16).unwrap()).collect();
    aws_lc_rs::hmac::verify(&key, json.as_bytes(), &bytes).unwrap();
    assert_eq!(json, r#"{"state":"begins","key":"a","text":"A.","since":"2026-12-29T07:00:00Z","server":"web1"}"#);
    threads.into_iter().for_each(|thread| thread.join().unwrap());
    let kept = fs::read_to_string(&files.path).unwrap();
    assert!(kept.contains("\"tries\":1") && !kept.contains("se-cret"), "{kept}");
    // A stop in the middle of a try ends it at once, and nobody knows whether it arrived.
    let (way, began) = (ways[0].clone(), Instant::now());
    let stop = thread::spawn(move || way.send(&Message::test("web1", START)));
    thread::sleep(Duration::from_millis(300));
    ways[0].stop();
    assert_eq!(stop.join().unwrap(), Err(Failure::Unsure));
    assert_eq!(ways[0].send(&Message::test("web1", START)), Err(Failure::Stopped));
    assert!(began.elapsed() < Duration::from_millis(1400));
    for url in ["http://example.org/se-cret", "https://a b/se-cret", "https://me:se-cret@example.org/", "ftp://se-cret"] {
        assert!(!Way::hook(url, None).err().unwrap().contains("se-cret"));
    }
}

/// How a mail server of the test behaves.
#[derive(Clone, Copy, PartialEq)]
enum Post {
    WithoutTls,
    Pushes,
    Changes(&'static str),
    Encrypted(&'static str),
}

/// Takes one mail. Returns its port, its authority, and all lines that it gets, those before TLS with a `-` in front.
fn post(how: Post) -> (u16, CertificateDer, thread::JoinHandle<Vec<String>>) {
    let made = rcgen::generate_simple_self_signed(["127.0.0.1".to_string()]).unwrap();
    let (root, key) = (made.cert.der().clone(), PrivateKeyDer::try_from(made.signing_key.serialize_der()).unwrap());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap();
    let config = Arc::new(config.with_no_client_auth().with_single_cert(vec![root.clone()], key).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let work = move || {
        let (mut stream, mut lines) = (listener.accept().unwrap().0, Vec::new());
        let encrypt = |stream| StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), stream);
        if let Post::Encrypted(login) = how {
            speak(encrypt(stream), "220 hello\r\n", login, "", &mut lines);
            return lines;
        }
        let offer = if how == Post::WithoutTls { "AUTH PLAIN LOGIN" } else { "STARTTLS" };
        stream = speak(stream, "220 hello\r\n", offer, "-", &mut lines);
        if how == Post::Pushes {
            stream.write_all(b"220 go\r\n250 AUTH PLAIN\r\n").unwrap();
            let _ = stream.read(&mut [0]);
        } else if let Post::Changes(login) = how {
            stream.write_all(b"220 go\r\n").unwrap();
            speak(encrypt(stream), "", login, "", &mut lines);
        }
        lines
    };
    (port, root, thread::spawn(work))
}

type CertificateDer = rustls::pki_types::CertificateDer<'static>;

/// Answers until the connection ends or STARTTLS comes.
fn speak<S: Read + Write>(stream: S, hello: &str, offer: &str, mark: &str, lines: &mut Vec<String>) -> S {
    let mut stream = BufReader::new(stream);
    // Somebody who does not trust the certificate is gone by now.
    if stream.get_mut().write_all(hello.as_bytes()).is_err() {
        return stream.into_inner();
    }
    let (mut line, mut is_mail) = (String::new(), false);
    while stream.read_line(&mut line).unwrap_or(0) > 0 {
        let said = take(&mut line).trim_end_matches("\r\n").to_string();
        lines.push(format!("{mark}{said}"));
        is_mail &= said != ".";
        let answer = match said.split(' ').next().unwrap() {
            _ if is_mail => continue,
            "EHLO" => format!("250-me\r\n250-SIZE 1000\r\n250 {offer}\r\n"),
            "STARTTLS" => break,
            "AUTH" if said.contains("bad") || said.ends_with(&certificates::base64(b"\0bad\0se cret")) => format!("535 no {said}\r\n"),
            "AUTH" if said.starts_with("AUTH PLAIN") => "235 in\r\n".to_string(),
            "AUTH" | "bWVAZXhhbXBsZS5vcmc=" => "334 more\r\n".to_string(),
            "c2UgY3JldA==" => "235 in\r\n".to_string(),
            "DATA" => {
                is_mail = true;
                "354 go\r\n".to_string()
            }
            "QUIT" => break,
            _ => "250 good\r\n".to_string(),
        };
        stream.get_mut().write_all(answer.as_bytes()).unwrap();
    }
    stream.into_inner()
}

fn mail(how: Post, user: &str, text: &str) -> (Result<(), Failure>, Vec<String>) {
    let (port, root, server) = post(how);
    let scheme = if matches!(how, Post::Encrypted(_)) { "smtps" } else { "smtp" };
    let way = Way::mail("you@example.org", &format!("{scheme}://{user}@127.0.0.1:{port}"), Some("se cret\n")).unwrap();
    let way = way.trusting(&[root]).unwrap();
    let mut message = Message::test("web1", START);
    message.notes[0].text = text.to_string();
    let result = way.send(&message);
    (result, server.join().unwrap())
}

#[test]
fn a_mail_server_without_tls_gets_no_password_and_no_mail() {
    let (result, lines) = mail(Post::WithoutTls, "me@example.org", "A.");
    assert!(matches!(&result, Err(Failure::Again { why, .. }) if why.contains("offers no TLS")), "{result:?}");
    assert_eq!(lines, ["-EHLO web1"]);
    // Somebody in between adds an answer that TLS does not protect.
    let (result, lines) = mail(Post::Pushes, "me@example.org", "A.");
    assert!(matches!(&result, Err(Failure::Again { why, .. }) if why.contains("before TLS began")), "{result:?}");
    assert_eq!(lines, ["-EHLO web1", "-STARTTLS"]);
    // A certificate that nobody trusts.
    let (port, _, server) = post(Post::Encrypted("AUTH PLAIN"));
    let way = Way::mail("you@example.org", &format!("smtps://me@127.0.0.1:{port}"), Some("se cret")).unwrap();
    let result = way.send(&Message::test("web1", START));
    assert!(matches!(&result, Err(Failure::Again { why, .. }) if why.contains("is not trusted")), "{result:?}");
    assert!(server.join().unwrap().is_empty());
}

#[test]
fn a_mail_arrives_with_both_logins() {
    let plain = format!("AUTH PLAIN {}", certificates::base64(b"\0me@example.org\0se cret"));
    for (how, login) in [
        (Post::Changes("AUTH LOGIN PLAIN"), vec![plain.as_str()]),
        (Post::Encrypted("AUTH LOGIN"), vec!["AUTH LOGIN", "bWVAZXhhbXBsZS5vcmc=", "c2UgY3JldA=="]),
    ] {
        let (result, lines) = mail(how, "me@example.org", "The disk is full.");
        assert_eq!(result, Ok(()), "{lines:?}");
        let lines: Vec<_> = lines.iter().map(String::as_str).filter(|line| !line.starts_with('-')).collect();
        assert_eq!(lines[0], "EHLO web1");
        assert_eq!(lines[1..=login.len()], login);
        let mail = &lines[login.len() + 1..];
        assert_eq!(
            mail[..5],
            [
                "MAIL FROM:<me@example.org>",
                "RCPT TO:<you@example.org>",
                "DATA",
                "Date: 29 Dec 2026 07:00:00 +0000",
                "From: jetgate <me@example.org>"
            ]
        );
        assert_eq!(mail[6], "Subject: web1: The disk is full.");
        assert_eq!(mail[12..], ["", "web1: The disk is full.", "2026-12-29 07:00:00 UTC.", ".", "QUIT"]);
    }
    // The answer to a login may repeat it, and nobody reads that.
    let (result, _) = mail(Post::Encrypted("AUTH PLAIN"), "bad", "A.");
    assert_eq!(result, Err(Failure::Again { why: "127.0.0.1 refused the login (535).".to_string(), wait: None }));
}

#[test]
fn text_from_outside_adds_no_header_and_no_line_to_a_mail() {
    // As if nobody had cleaned the text before.
    let text = "Über.\r\n.\r\nMAIL FROM:<x@example.org>\r\nBcc: x@example.org";
    let (result, lines) = mail(Post::Encrypted("AUTH PLAIN"), "me", text);
    assert_eq!(result, Ok(()));
    assert_eq!(lines.iter().filter(|line| *line == "." || line.starts_with("Bcc") || line.starts_with("MAIL")).count(), 2, "{lines:?}");
    let body = lines.iter().skip_while(|line| !line.is_empty()).take_while(|line| *line != ".").map(String::as_str).collect::<String>();
    assert!(String::from_utf8(from_base64(&body).unwrap()).unwrap().contains("Über."));
    let (_, lines) = mail(Post::Encrypted("AUTH PLAIN"), "me", "A\n.\n..b\nBcc: x@example.org");
    assert_eq!(lines.iter().filter(|line| *line == ".").count(), 1);
    assert!(lines.contains(&"..".to_string()) && lines.contains(&"...b".to_string()), "{lines:?}");
    assert!(lines.iter().position(|line| line.starts_with("Bcc")) > lines.iter().position(String::is_empty));
    assert_eq!(stuffed(".\r\na\rb\n.c"), "..\r\na b\r\n..c\r\n");
    assert_eq!(header("a\r\nBcc: b"), "a  Bcc: b");
    assert_eq!(header("=?utf-8?B?QQ==?="), format!("=?utf-8?B?{}?=", certificates::base64(b"=?utf-8?B?QQ==?=")));
    let long = header(&"ü".repeat(100));
    assert!(long.split("\r\n ").all(|part| part.len() < 76) && long.split("\r\n ").count() > 4, "{long}");
    let server = "smtps://me@example.org";
    for (to, through, password) in [
        ("a@example.org>\r\nDATA", server, Some("se-cret")),
        ("ü@example.org", server, Some("se-cret")),
        ("a@example.org", "smtps://me:se-cret@example.org", None),
        ("a@example.org", "http://me@example.org", Some("se-cret")),
        ("a@example.org", "smtp://me@exa\r\nmple.org", Some("se-cret")),
        ("a@example.org", server, Some("se-cret\nmore")),
        ("a@example.org", server, None),
        ("a@example.org", "smtps://example.org", Some("se-cret")),
    ] {
        assert!(!Way::mail(to, through, password).err().unwrap().contains("se-cret"), "{to} {through:?}");
    }
}
