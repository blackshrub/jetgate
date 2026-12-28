//! What people read who get an error instead of a page: what has happened, whether it is their fault, and what to do now. A site with
//! pages of its own for errors never shows this one. Programs get it in their own form.
use crate::{http, known::Known};

const PAGE: &str = include_str!("errors.html");
const HOME: &str = "<p><a href=\"/\">Go to the home page</a></p>";
/// Asks for the same address once more. That sends nothing again, so it is only for those who have sent nothing.
const AGAIN: &str = "<p><a href=\"\">Try again</a></p>";
const LATER: &str = "This is not your fault. Try again in a few minutes.";
const ELSEWHERE: &str = "Go back and try again, or go on from the home page.";
const REFUSED: &str = "The site did not accept what you sent.";

/// The page for somebody whose sign-in did not work, or who signs out. The words of its `link` lead `to` the place where it goes on.
pub fn signed_out(status: u16, what: &str, now: &str, link: &str, to: &str) -> Vec<u8> {
    let to = to.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;");
    let (number, link) = (status.to_string(), format!("<p><a href=\"{to}\">{link}</a></p>"));
    // The link comes last, because nothing in it stands for something else.
    let parts = [("{title}", what), ("{what}", what), ("{now}", now), ("{number}", number.as_str()), ("{link}", link.as_str())];
    // Where nothing went wrong, the page names no error.
    let page = if status == 200 { PAGE.replace("<footer>Error {number}</footer>", "") } else { PAGE.to_owned() };
    parts.iter().fold(page, |page, (mark, text)| page.replace(mark, text)).into_bytes()
}

/// For somebody who wanted to open a page: what has happened, what to do now, and where a click leads. The browser asks for a name and a
/// password by itself if the answer `asks` for them.
const fn opened(status: u16, asks: bool) -> (&'static str, &'static str, &'static str) {
    match status {
        400 => (
            "The site could not read what your browser sent.",
            "Check the address for a typing mistake. If it is right, delete the cookies of this site and try again. That may log you out.",
            AGAIN,
        ),
        401 if asks => ("You have to log in to see this page.", "Try again, and enter your user name and your password.", AGAIN),
        401 => ("You have to log in to see this page.", "Log in to the site first, then open this page again.", HOME),
        403 => (
            "You do not have access to this page.",
            "A safety check may have stopped you by mistake. If you need this page, tell the people who run the site.",
            HOME,
        ),
        404 => (
            "There is no page at this address.",
            "If you typed or copied the address, check it for mistakes. If you followed a link, it is probably wrong or out of date, and that \
             is not your fault.",
            HOME,
        ),
        405 => ("This page opens only from a button or a form.", "Go back and use that.", HOME),
        408 => (
            "The site waited too long for your device.",
            "Your connection may be slow at the moment. Wait a little, then try again.",
            AGAIN,
        ),
        410 => ("This page has been removed.", "It will probably not come back.", HOME),
        414 => ("This address is too long.", "Start again from the home page.", HOME),
        429 => (
            "Too many visits in a short time.",
            "Wait a few minutes, then try again. If you share your connection with others, it may have been them.",
            AGAIN,
        ),
        431 => (
            "Your browser sent more than the site accepts.",
            "This happens when an address is very long, or when the site has stored many cookies. Start again from the home page. If that \
             fails too, delete the cookies of this site. That may log you out.",
            HOME,
        ),
        451 => ("This page is not available for legal reasons.", "The people who run the site can tell you more.", HOME),
        502 => ("The site did not answer.", LATER, AGAIN),
        503 => (
            "The site cannot answer right now.",
            "This is not your fault. It may be very busy or closed for maintenance. Try again in a few minutes.",
            AGAIN,
        ),
        504 => ("The site took too long to answer.", LATER, AGAIN),
        500.. => ("Something went wrong on the site.", LATER, AGAIN),
        _ => ("The site could not do this.", ELSEWHERE, HOME),
    }
}

/// The same for somebody who has sent something, such as a form. They want to know first whether it has arrived.
const fn sent(status: u16) -> (&'static str, &'static str) {
    match status {
        400 => (
            "The site could not read what you sent.",
            "Go back and send it again. If that does not help, delete the cookies of this site. That may log you out.",
        ),
        401 => ("You have to log in first.", "What you sent was not accepted. Log in, then send it again."),
        403 => (REFUSED, "A safety check may have stopped it by mistake. If you think so, tell the people who run the site."),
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
        451 => (REFUSED, "The reason is a legal one. The people who run the site can tell you more."),
        500.. => (
            opened(status, false).0,
            "This is not your fault. What you sent may or may not have arrived. Before you send it again, look for a confirmation, or ask \
             the people who run the site.",
        ),
        _ => (REFUSED, "Go back and check what you filled in. If it is right, tell the people who run the site."),
    }
}

/// The type and the text of an error, in the form that somebody has asked for.
pub fn text(known: &Known, status: u16) -> (&'static str, String) {
    let reason = http::reason(status);
    // Behind a request that cannot be read there is mostly a browser, with cookies that have become too large.
    if known.method().is_empty() || known.accepts(|kind| kind.eq_ignore_ascii_case(b"text/html")) {
        return ("text/html; charset=utf-8", page(known, status));
    }
    if known.accepts(|kind| kind.to_ascii_lowercase().ends_with(b"json")) {
        // RFC 9457.
        return ("application/problem+json", format!("{{\"title\":\"{reason}\",\"status\":{status}}}\n"));
    }
    let line = format!("{status} {reason}");
    ("text/plain; charset=utf-8", line.trim_end().to_owned() + "\n")
}

fn page(known: &Known, status: u16) -> String {
    let (what, now, link) = if known.sends() {
        let (what, now) = sent(status);
        (what, now, HOME)
    } else {
        let asks = http::values(&known.extra, b"www-authenticate").next().is_some();
        match opened(status, asks) {
            // Nobody is sent to where they are.
            (what, now, HOME) if known.target() == b"/" => {
                if now == ELSEWHERE {
                    (what, "Try again in a few minutes.", AGAIN)
                } else {
                    (what, now, "")
                }
            }
            page => page,
        }
    };
    let number = status.to_string();
    let parts = [("{title}", what.trim_end_matches('.')), ("{what}", what), ("{now}", now), ("{link}", link), ("{number}", &number)];
    parts.iter().fold(PAGE.to_owned(), |page, (name, text)| page.replacen(name, text, 1))
}
