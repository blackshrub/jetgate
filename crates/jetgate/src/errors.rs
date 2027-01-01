//! What people read who get an error instead of a page: what has happened, whether it is their fault, and what to do now. A site with
//! pages of its own for errors never shows this one. Programs get it in their own form.
use crate::{
    http,
    known::{Format, Known},
};

const PAGE: &str = include_str!("errors.html");

/// The languages the built-in error pages speak. English is the fallback.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Lang {
    En,
    De,
}

impl Lang {
    const ALL: [Lang; 2] = [Lang::En, Lang::De];

    const fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::De => "de",
        }
    }

    /// The language of a tag such as `de-DE` or `de_AT`, if the pages have it.
    fn of(tag: &[u8]) -> Option<Lang> {
        let primary = tag.split(|&c| matches!(c, b'-' | b'_')).next()?.trim_ascii();
        Lang::ALL.into_iter().find(|lang| lang.code().as_bytes().eq_ignore_ascii_case(primary))
    }
}

/// The direction in which a language is written: right to left for Arabic and Hebrew, left to right for the rest.
fn direction(code: &str) -> &'static str {
    let primary = code.split(['-', '_']).next().unwrap_or(code).to_ascii_lowercase();
    match primary.as_str() {
        "ar" | "he" | "iw" => "rtl",
        _ => "ltr",
    }
}

/// The words and the links that every error page of one language uses.
struct Words {
    home: &'static str,
    again: &'static str,
    later: &'static str,
    elsewhere: &'static str,
    refused: &'static str,
    soon: &'static str,
    /// Stands before the number of the status.
    error: &'static str,
    /// For a 403 whose event was noted: with the number, the people who run the site find the cause.
    opened_noted: &'static str,
    sent_noted: &'static str,
    /// Stands before the number of the event.
    reference: &'static str,
}

const ENGLISH: Words = Words {
    home: "<p><a href=\"/\">Go to the home page</a></p>",
    again: "<p><a href=\"\">Try again</a></p>",
    later: "This is not your fault. Try again in a few minutes.",
    elsewhere: "Go back and try again, or go on from the home page.",
    refused: "The site did not accept what you sent.",
    soon: "Try again in a few minutes.",
    error: "Error",
    opened_noted: "A safety check may have stopped you by mistake. If you need this page, give the people who run the site the number \
                   below. It shows them why.",
    sent_noted: "A safety check may have stopped it by mistake. If you think so, give the people who run the site the number below. It \
                 shows them why.",
    reference: "Reference number",
};

const GERMAN: Words = Words {
    home: "<p><a href=\"/\">Zur Startseite</a></p>",
    again: "<p><a href=\"\">Erneut versuchen</a></p>",
    later: "Das ist nicht Ihr Fehler. Versuchen Sie es in ein paar Minuten erneut.",
    elsewhere: "Gehen Sie zurück und versuchen Sie es erneut, oder gehen Sie über die Startseite weiter.",
    refused: "Die Website hat nicht angenommen, was Sie gesendet haben.",
    soon: "Versuchen Sie es in ein paar Minuten erneut.",
    error: "Fehler",
    opened_noted: "Möglicherweise hat eine Sicherheitsprüfung Sie irrtümlich aufgehalten. Wenn Sie diese Seite brauchen, nennen Sie den \
                   Personen, die die Website betreiben, die Nummer unten. Sie zeigt ihnen den Grund.",
    sent_noted: "Möglicherweise hat eine Sicherheitsprüfung Sie irrtümlich aufgehalten. Wenn Sie den Eindruck haben, nennen Sie den \
                 Personen, die die Website betreiben, die Nummer unten. Sie zeigt ihnen den Grund.",
    reference: "Referenznummer",
};

const fn words(lang: Lang) -> &'static Words {
    match lang {
        Lang::En => &ENGLISH,
        Lang::De => &GERMAN,
    }
}

/// The number of an event in groups of three, as people read it out: 4 821 093. The spaces do not break a line.
pub fn grouped(event: u64) -> String {
    let digits = event.to_string();
    let mut text = String::with_capacity(digits.len() * 2);
    for (n, digit) in digits.chars().enumerate() {
        if n > 0 && (digits.len() - n).is_multiple_of(3) {
            text.push('\u{a0}');
        }
        text.push(digit);
    }
    text
}

/// What the page says about the event that was noted. Only the number: why somebody was refused is for the people who run the site.
fn noted(words: &Words, event: Option<u64>) -> String {
    event.map(|event| format!("<p>{}: <b>{}</b></p>", words.reference, grouped(event))).unwrap_or_default()
}

/// The page for somebody whose sign-in did not work, or who signs out. The words of its `link` lead `to` the place where it goes on.
pub fn signed_out(status: u16, what: &str, now: &str, link: &str, to: &str, event: Option<u64>) -> Vec<u8> {
    let to = to.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;");
    let (number, event, link) = (status.to_string(), noted(&ENGLISH, event), format!("<p><a href=\"{to}\">{link}</a></p>"));
    // The link comes last, because nothing in it stands for something else.
    let parts = [
        ("{lang}", "en"),
        ("{dir}", "ltr"),
        ("{title}", what),
        ("{what}", what),
        ("{now}", now),
        ("{error}", ENGLISH.error),
        ("{number}", number.as_str()),
        ("{event}", event.as_str()),
        ("{link}", link.as_str()),
    ];
    // Where nothing went wrong, the page names no error.
    let page = if status == 200 { PAGE.replace("<footer>{error} {number}{event}</footer>", "") } else { PAGE.to_owned() };
    parts.iter().fold(page, |page, (mark, text)| page.replace(mark, text)).into_bytes()
}

/// For somebody who wanted to open a page: what has happened, what to do now, and where a click leads. The browser asks for a name and a
/// password by itself if the answer `asks` for them.
fn opened(lang: Lang, status: u16, asks: bool) -> (&'static str, &'static str, &'static str) {
    match lang {
        Lang::En => opened_english(status, asks),
        Lang::De => opened_german(status, asks),
    }
}

fn opened_english(status: u16, asks: bool) -> (&'static str, &'static str, &'static str) {
    let w = &ENGLISH;
    match status {
        400 => (
            "The site could not read what your browser sent.",
            "Check the address for a typing mistake. If it is right, delete the cookies of this site and try again. That may log you out.",
            w.again,
        ),
        401 if asks => ("You have to log in to see this page.", "Try again, and enter your user name and your password.", w.again),
        401 => ("You have to log in to see this page.", "Log in to the site first, then open this page again.", w.home),
        403 => (
            "You do not have access to this page.",
            "A safety check may have stopped you by mistake. If you need this page, tell the people who run the site.",
            w.home,
        ),
        404 => (
            "There is no page at this address.",
            "If you typed or copied the address, check it for mistakes. If you followed a link, it is probably wrong or out of date, and that \
             is not your fault.",
            w.home,
        ),
        405 => ("This page opens only from a button or a form.", "Go back and use that.", w.home),
        408 => (
            "The site waited too long for your device.",
            "Your connection may be slow at the moment. Wait a little, then try again.",
            w.again,
        ),
        410 => ("This page has been removed.", "It will probably not come back.", w.home),
        414 => ("This address is too long.", "Start again from the home page.", w.home),
        429 => (
            "Too many visits in a short time.",
            "Wait a few minutes, then try again. If you share your connection with others, it may have been them.",
            w.again,
        ),
        431 => (
            "Your browser sent more than the site accepts.",
            "This happens when an address is very long, or when the site has stored many cookies. Start again from the home page. If that \
             fails too, delete the cookies of this site. That may log you out.",
            w.home,
        ),
        451 => ("This page is not available for legal reasons.", "The people who run the site can tell you more.", w.home),
        502 => ("The site did not answer.", w.later, w.again),
        503 => (
            "The site cannot answer right now.",
            "This is not your fault. It may be very busy or closed for maintenance. Try again in a few minutes.",
            w.again,
        ),
        504 => ("The site took too long to answer.", w.later, w.again),
        500.. => ("Something went wrong on the site.", w.later, w.again),
        _ => ("The site could not do this.", w.elsewhere, w.home),
    }
}

fn opened_german(status: u16, asks: bool) -> (&'static str, &'static str, &'static str) {
    let w = &GERMAN;
    match status {
        400 => (
            "Die Website konnte nicht lesen, was Ihr Browser gesendet hat.",
            "Prüfen Sie die Adresse auf Tippfehler. Wenn sie richtig ist, löschen Sie die Cookies dieser Website und versuchen Sie es \
             erneut. Dabei werden Sie möglicherweise abgemeldet.",
            w.again,
        ),
        401 if asks => (
            "Sie müssen sich anmelden, um diese Seite zu sehen.",
            "Versuchen Sie es erneut und geben Sie Ihren Benutzernamen und Ihr Passwort ein.",
            w.again,
        ),
        401 => (
            "Sie müssen sich anmelden, um diese Seite zu sehen.",
            "Melden Sie sich zuerst auf der Website an und öffnen Sie diese Seite dann erneut.",
            w.home,
        ),
        403 => (
            "Sie haben keinen Zugriff auf diese Seite.",
            "Möglicherweise hat eine Sicherheitsprüfung Sie irrtümlich aufgehalten. Wenn Sie diese Seite brauchen, sagen Sie es den \
             Personen, die die Website betreiben.",
            w.home,
        ),
        404 => (
            "An dieser Adresse gibt es keine Seite.",
            "Wenn Sie die Adresse eingegeben oder kopiert haben, prüfen Sie sie auf Fehler. Wenn Sie einem Link gefolgt sind, ist er \
             wahrscheinlich falsch oder veraltet, und das ist nicht Ihr Fehler.",
            w.home,
        ),
        405 => {
            ("Diese Seite öffnet sich nur über eine Schaltfläche oder ein Formular.", "Gehen Sie zurück und benutzen Sie diese.", w.home)
        }
        408 => (
            "Die Website hat zu lange auf Ihr Gerät gewartet.",
            "Ihre Verbindung ist möglicherweise gerade langsam. Warten Sie einen Augenblick und versuchen Sie es dann erneut.",
            w.again,
        ),
        410 => ("Diese Seite wurde entfernt.", "Sie wird wahrscheinlich nicht wiederkommen.", w.home),
        414 => ("Diese Adresse ist zu lang.", "Beginnen Sie erneut auf der Startseite.", w.home),
        429 => (
            "Zu viele Besuche in kurzer Zeit.",
            "Warten Sie ein paar Minuten und versuchen Sie es dann erneut. Wenn Sie sich die Verbindung mit anderen teilen, kann es an \
             ihnen gelegen haben.",
            w.again,
        ),
        431 => (
            "Ihr Browser hat mehr gesendet, als die Website annimmt.",
            "Das passiert, wenn eine Adresse sehr lang ist oder die Website viele Cookies gespeichert hat. Beginnen Sie erneut auf der \
             Startseite. Wenn das auch nicht klappt, löschen Sie die Cookies dieser Website. Dabei werden Sie möglicherweise abgemeldet.",
            w.home,
        ),
        451 => (
            "Diese Seite ist aus rechtlichen Gründen nicht verfügbar.",
            "Die Personen, die die Website betreiben, können Ihnen mehr dazu sagen.",
            w.home,
        ),
        502 => ("Die Website hat nicht geantwortet.", w.later, w.again),
        503 => (
            "Die Website kann gerade nicht antworten.",
            "Das ist nicht Ihr Fehler. Sie ist möglicherweise stark ausgelastet oder wegen Wartung geschlossen. Versuchen Sie es in ein \
             paar Minuten erneut.",
            w.again,
        ),
        504 => ("Die Website hat zu lange für eine Antwort gebraucht.", w.later, w.again),
        500.. => ("Auf der Website ist etwas schiefgegangen.", w.later, w.again),
        _ => ("Die Website konnte das nicht tun.", w.elsewhere, w.home),
    }
}

/// The same for somebody who has sent something, such as a form. They want to know first whether it has arrived.
fn sent(lang: Lang, status: u16) -> (&'static str, &'static str) {
    match lang {
        Lang::En => sent_english(status),
        Lang::De => sent_german(status),
    }
}

fn sent_english(status: u16) -> (&'static str, &'static str) {
    let w = &ENGLISH;
    match status {
        400 => (
            "The site could not read what you sent.",
            "Go back and send it again. If that does not help, delete the cookies of this site. That may log you out.",
        ),
        401 => ("You have to log in first.", "What you sent was not accepted. Log in, then send it again."),
        403 => (w.refused, "A safety check may have stopped it by mistake. If you think so, tell the people who run the site."),
        404 | 410 => ("There is no page at this address.", "What you sent was not accepted, and that is not your fault."),
        405 => ("The site cannot take what you sent.", "This is not your fault. If you need this, tell the people who run the site."),
        408 => (
            "The site waited too long for your device.",
            "What you sent did not arrive in full. Your connection may be slow at the moment. Go back and send it again.",
        ),
        413 => ("What you sent is too large.", "Go back and send something smaller."),
        429 => ("Too many visits in a short time.", "What you sent was not accepted. Wait a few minutes, then go back and send it again."),
        431 => (
            "Your browser sent more than the site accepts.",
            "What you sent was not accepted. Deleting the cookies of this site usually helps, but it may log you out.",
        ),
        451 => (w.refused, "The reason is a legal one. The people who run the site can tell you more."),
        500.. => (
            opened_english(status, false).0,
            "This is not your fault. What you sent may or may not have arrived. Before you send it again, look for a confirmation, or ask \
             the people who run the site.",
        ),
        _ => (w.refused, "Go back and check what you filled in. If it is right, tell the people who run the site."),
    }
}

fn sent_german(status: u16) -> (&'static str, &'static str) {
    let w = &GERMAN;
    match status {
        400 => (
            "Die Website konnte nicht lesen, was Sie gesendet haben.",
            "Gehen Sie zurück und senden Sie es erneut. Wenn das nicht hilft, löschen Sie die Cookies dieser Website. Dabei werden Sie \
             möglicherweise abgemeldet.",
        ),
        401 => (
            "Sie müssen sich zuerst anmelden.",
            "Was Sie gesendet haben, wurde nicht angenommen. Melden Sie sich an und senden Sie es dann erneut.",
        ),
        403 => (
            w.refused,
            "Möglicherweise hat eine Sicherheitsprüfung Sie irrtümlich aufgehalten. Wenn Sie den Eindruck haben, sagen Sie es den \
             Personen, die die Website betreiben.",
        ),
        404 | 410 => {
            ("An dieser Adresse gibt es keine Seite.", "Was Sie gesendet haben, wurde nicht angenommen, und das ist nicht Ihr Fehler.")
        }
        405 => (
            "Die Website kann nicht annehmen, was Sie gesendet haben.",
            "Das ist nicht Ihr Fehler. Wenn Sie das brauchen, sagen Sie es den Personen, die die Website betreiben.",
        ),
        408 => (
            "Die Website hat zu lange auf Ihr Gerät gewartet.",
            "Was Sie gesendet haben, ist nicht vollständig angekommen. Ihre Verbindung ist möglicherweise gerade langsam. Gehen Sie \
             zurück und senden Sie es erneut.",
        ),
        413 => ("Was Sie gesendet haben, ist zu groß.", "Gehen Sie zurück und senden Sie etwas Kleineres."),
        429 => (
            "Zu viele Besuche in kurzer Zeit.",
            "Was Sie gesendet haben, wurde nicht angenommen. Warten Sie ein paar Minuten, gehen Sie dann zurück und senden Sie es erneut.",
        ),
        431 => (
            "Ihr Browser hat mehr gesendet, als die Website annimmt.",
            "Was Sie gesendet haben, wurde nicht angenommen. Die Cookies dieser Website zu löschen hilft meist, aber dabei werden Sie \
             möglicherweise abgemeldet.",
        ),
        451 => (w.refused, "Der Grund ist rechtlicher Art. Die Personen, die die Website betreiben, können Ihnen mehr dazu sagen."),
        500.. => (
            opened_german(status, false).0,
            "Das ist nicht Ihr Fehler. Was Sie gesendet haben, ist möglicherweise angekommen oder auch nicht. Bevor Sie es erneut \
             senden, suchen Sie nach einer Bestätigung oder fragen Sie die Personen, die die Website betreiben.",
        ),
        _ => (
            w.refused,
            "Gehen Sie zurück und prüfen Sie, was Sie ausgefüllt haben. Wenn es richtig ist, sagen Sie es den Personen, die die Website \
             betreiben.",
        ),
    }
}

/// The language the visitor asks for in `Accept-Language`, by weight, or English when none of their languages is there.
fn accepted(known: &Known) -> Lang {
    pick(known.header(b"accept-language"))
}

fn pick<'a>(lists: impl Iterator<Item = &'a [u8]>) -> Lang {
    let mut named = [false; Lang::ALL.len()];
    let mut other = 0;
    let mut best = (0, Lang::En);
    for entry in lists.flat_map(|list| list.split(|&c| c == b',')) {
        let mut parts = entry.split(|&c| c == b';');
        let tag = parts.next().unwrap_or_default().trim_ascii();
        let weight = parts.find_map(|part| compress::quality(part.trim_ascii())).unwrap_or(1000);
        if tag == b"*" {
            other = other.max(weight);
        } else if let Some(lang) = Lang::of(tag) {
            named[lang as usize] = true;
            if weight > best.0 {
                best = (weight, lang);
            }
        }
    }
    // The wildcard only covers languages without a weight of their own, even when that weight is zero.
    if other > best.0
        && let Some(lang) = Lang::ALL.into_iter().find(|lang| !named[*lang as usize])
    {
        return lang;
    }
    best.1
}

/// The type and the text of an error, in the form that somebody has asked for, with the number of the `event` if it was noted.
pub fn text(known: &Known, status: u16, event: Option<u64>) -> (&'static str, String) {
    let reason = http::reason(status);
    // Behind a request that cannot be read there is mostly a browser, with cookies that have become too large.
    let format = if known.method().is_empty() { Format::Html } else { known.preferred(Format::Plain) };
    if format == Format::Html {
        return ("text/html; charset=utf-8", page(known, status, event));
    }
    if format == Format::Json {
        // RFC 9457.
        let event = event.map(|event| format!(",\"number\":\"{event}\"")).unwrap_or_default();
        return ("application/problem+json", format!("{{\"title\":\"{reason}\",\"status\":{status}{event}}}\n"));
    }
    let line = format!("{status} {reason}");
    let event = event.map(|event| format!("Reference number: {event}\n")).unwrap_or_default();
    ("text/plain; charset=utf-8", format!("{}\n{event}", line.trim_end()))
}

fn page(known: &Known, status: u16, event: Option<u64>) -> String {
    let lang = accepted(known);
    let w = words(lang);
    let (what, now, link) = if known.sends() {
        let (what, now) = sent(lang, status);
        (what, now, w.home)
    } else {
        let asks = http::values(&known.extra, b"www-authenticate").next().is_some();
        match opened(lang, status, asks) {
            // Nobody is sent to where they are.
            (what, now, link) if link == w.home && known.target() == b"/" => {
                if now == w.elsewhere {
                    (what, w.soon, w.again)
                } else {
                    (what, now, "")
                }
            }
            page => page,
        }
    };
    let now = match status {
        403 if event.is_some() && known.sends() => w.sent_noted,
        403 if event.is_some() => w.opened_noted,
        _ => now,
    };
    let (number, event) = (status.to_string(), noted(w, event));
    let parts = [
        ("{lang}", lang.code()),
        ("{dir}", direction(lang.code())),
        ("{title}", what.trim_end_matches('.')),
        ("{what}", what),
        ("{now}", now),
        ("{link}", link),
        ("{error}", w.error),
        ("{number}", &number),
        ("{event}", &event),
    ];
    parts.iter().fold(PAGE.to_owned(), |page, (name, text)| page.replacen(name, text, 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pick_one(header: &str) -> Lang {
        pick([header.as_bytes()].into_iter())
    }

    #[test]
    fn picks_the_best_language_the_pages_have() {
        assert_eq!(pick_one("de-DE,de;q=0.9,en;q=0.8"), Lang::De);
        assert_eq!(pick_one("fr;q=1, de;q=0.8"), Lang::De);
        assert_eq!(pick_one("de-AT"), Lang::De);
        assert_eq!(pick_one("de;q=0.2, en;q=0.9"), Lang::En);
        assert_eq!(pick_one("fr, es;q=0.9"), Lang::En);
        assert_eq!(pick_one("de;q=0, en;q=0.1"), Lang::En);
        assert_eq!(pick_one("fr, *;q=0.5"), Lang::En);
        assert_eq!(pick_one("en;q=0, *"), Lang::De);
        assert_eq!(pick_one("*;q=1, de;q=0.1"), Lang::En);
        assert_eq!(pick_one("*, de"), Lang::De);
        assert_eq!(pick_one("de;q=2, en"), Lang::En);
        assert_eq!(pick_one("de;q=0.9999, en;Q=0.1"), Lang::En);
        assert_eq!(pick([b"en;q=0".as_slice(), b"*;q=0.7"].into_iter()), Lang::De);
        assert_eq!(pick_one(""), Lang::En);
    }

    #[test]
    fn every_language_has_every_text() {
        let statuses = [400u16, 401, 403, 404, 405, 408, 410, 413, 414, 418, 429, 431, 451, 500, 502, 503, 504, 599];
        for lang in Lang::ALL {
            let w = words(lang);
            for text in [w.home, w.again, w.later, w.elsewhere, w.refused, w.soon, w.error, w.opened_noted, w.sent_noted, w.reference] {
                assert!(!text.is_empty(), "{lang:?} has an empty text");
            }
            for status in statuses {
                for asks in [false, true] {
                    let (what, now, link) = opened(lang, status, asks);
                    assert!(!what.is_empty() && !now.is_empty() && !link.is_empty(), "{lang:?} lacks an opened text for {status}");
                }
                let (what, now) = sent(lang, status);
                assert!(!what.is_empty() && !now.is_empty(), "{lang:?} lacks a sent text for {status}");
            }
        }
        assert_eq!((direction("ar"), direction("he"), direction("de")), ("rtl", "rtl", "ltr"));
    }

    #[test]
    fn a_number_is_read_in_groups_of_three() {
        assert_eq!([7, 821, 4821, 4_821_093].map(grouped), ["7", "821", "4\u{a0}821", "4\u{a0}821\u{a0}093"]);
    }

    #[test]
    fn a_page_names_the_number_of_its_event_and_nothing_where_there_is_none() {
        let page = |status, event| String::from_utf8(signed_out(status, "What.", "Now.", "Go", "/", event)).unwrap();
        assert!(page(403, Some(4821)).contains("<footer>Error 403<p>Reference number: <b>4\u{a0}821</b></p></footer>"));
        assert!(page(403, None).contains("<footer>Error 403</footer>"));
        assert!(!page(200, None).contains("<footer>"));
    }
}
