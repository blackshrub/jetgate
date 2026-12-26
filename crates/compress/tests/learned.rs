//! Answers of a site that have much in common. What that is gets learned from some of them, and others are compressed with it.
mod tools;

use compress::{Coding, Common, Encoder, Then, learn};
use std::{sync::Arc, sync::LazyLock};
use tools::{noise, page, read};

const NEED: usize = 5;

/// Numbers that look like chance, and are the same each time.
struct Chance(u32);

impl Chance {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0 as usize % limit
    }

    fn word(&mut self, length: usize) -> String {
        (0..length).map(|_| char::from(b"abcdefghijklmnopqrstuvwxyzABCDEFGH0123456789"[self.below(44)])).collect()
    }
}

/// A page of a site for one visitor: with a name, a token, and a list that nobody else has.
fn answer(visitor: u32) -> Vec<u8> {
    let mut chance = Chance(visitor.wrapping_mul(0x9e37_79b1) | 1);
    let (name, token) = (chance.word(9), chance.word(40));
    let menu: String = (0..30).map(|n| format!("<li class=\"menu-item\"><a href=\"/group/{n}/\">Group number {n}</a></li>\n")).collect();
    let mut text = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"csrf\" content=\"{token}\"><title>Orders of {name}</title>\n\
         <script nonce=\"{}\">window.settings={{\"currency\":\"EUR\",\"user\":\"{name}\"}};</script></head>\n\
         <body><header><b>Hello {name}</b><ul>{menu}</ul></header><table class=\"orders\">\n",
        chance.word(20),
    );
    for _ in 0..chance.below(40) {
        let state = ["paid", "open", "shipped", "returned"][chance.below(4)];
        text += &format!(
            "<tr><td class=\"number\">{}</td><td><span class=\"badge badge-{state}\">{state}</span></td><td class=\"amount\">{}.{:02}</td></tr>\n",
            chance.below(100_000),
            chance.below(900),
            chance.below(100),
        );
    }
    text += "</table><footer><p>All prices contain the tax that has to be paid where you live.</p></footer></body></html>\n";
    text.into_bytes()
}

/// The same for whoever asks with a program.
fn list(visitor: u32) -> Vec<u8> {
    let mut chance = Chance(visitor.wrapping_mul(0x85eb_ca77) | 1);
    let one = |chance: &mut Chance| {
        format!(
            "{{\"id\":{},\"customer\":{{\"name\":\"{}\",\"city\":\"{}\"}},\"total\":{},\"paid\":{}}}",
            chance.below(1 << 24),
            chance.word(12),
            chance.word(8),
            chance.below(100_000),
            chance.below(2) == 1,
        )
    };
    let all: Vec<String> = (0..20 + chance.below(60)).map(|_| one(&mut chance)).collect();
    format!("{{\"orders\":[{}]}}", all.join(",")).into_bytes()
}

fn learned(make: fn(u32) -> Vec<u8>) -> Arc<Common> {
    Arc::new(learn(&(0..16).map(make).collect::<Vec<_>>(), NEED).expect("they have something in common"))
}

static PAGES: LazyLock<Arc<Common>> = LazyLock::new(|| learned(answer));
static LISTS: LazyLock<Arc<Common>> = LazyLock::new(|| learned(list));

fn make(encoder: &mut Encoder, common: Option<&Arc<Common>>, text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encoder.share(common.cloned());
    encoder.begin(Some(text.len() as u64));
    encoder.add(text, Then::Nothing, &mut out);
    out
}

#[test]
fn only_what_is_new_takes_room() {
    let mut encoder = Encoder::new(Coding::Gzip, 5);
    for (kind, common) in [(answer as fn(u32) -> Vec<u8>, &*PAGES), (list, &*LISTS)] {
        for visitor in 16..120 {
            let text = kind(visitor);
            let known = make(&mut encoder, Some(common), &text);
            assert!(read(Coding::Gzip, &known) == text, "visitor {visitor}");
            let new = encoder.new_bytes().unwrap();
            let usual = make(&mut encoder, None, &text);
            assert_eq!(encoder.new_bytes(), None);
            assert!(known.len() < usual.len() * 6 / 5 + 100, "visitor {visitor}: {} instead of {} bytes", known.len(), usual.len());
            assert!(new < text.len() / 2, "visitor {visitor}: {new} of {} bytes are new", text.len());
        }
    }
}

/// It is told once what the answers of a site have in common.
#[test]
fn many_answers_of_one_site() {
    let mut encoder = Encoder::new(Coding::Gzip, 5);
    encoder.share(Some(PAGES.clone()));
    for turn in 0..200 {
        let (text, mut out) = (if turn % 7 == 3 { noise(3000, turn + 1) } else { answer(turn) }, Vec::new());
        encoder.begin(Some(text.len() as u64));
        match turn % 3 {
            0 => encoder.add(&text, Then::Nothing, &mut out),
            // This one is given up.
            1 => encoder.add(&text[..2200], Then::More, &mut out),
            _ => {
                encoder.add(&text[..100], Then::Pause, &mut out);
                encoder.add(&text[100..2200], Then::Pause, &mut out);
                encoder.add(&text[2200..], Then::Nothing, &mut out);
            }
        }
        if turn % 3 != 1 {
            assert!(read(Coding::Gzip, &out) == text, "{turn}");
        }
        if turn % 3 == 0 {
            assert!(out == make(&mut Encoder::new(Coding::Gzip, 5), Some(&PAGES), &text), "{turn}");
        }
    }
}

/// A site has several kinds of pages, and each of them gets as small as if there were no others.
#[test]
fn several_kinds_of_pages() {
    let kind = |kind: u32, visitor: u32| {
        let row = |n: u32| format!("<div class=\"row k{kind} n{n}\"><b>{}</b><i>Part {} of kind {kind}</i></div>\n", n * 31 % 17, n * kind);
        let frame = (1..60).map(row).collect::<String>();
        format!("<title>Kind {kind}</title>\n{frame}<p>Visitor {}</p>\n{frame}", visitor * 7919).into_bytes()
    };
    let size = |common: Option<Common>, text: &[u8]| {
        let common = common.map(Arc::new);
        let out = make(&mut Encoder::new(Coding::Gzip, 5), common.as_ref(), text);
        assert!(read(Coding::Gzip, &out) == text);
        out.len()
    };
    for own in 1..=4 {
        let alone = learn(&(0..8).map(|visitor| kind(own, visitor)).collect::<Vec<_>>(), NEED);
        let mixed = learn(&(0..32).map(|visitor| kind(visitor % 4 + 1, visitor)).collect::<Vec<_>>(), NEED);
        let text = kind(own, 1000);
        let (alone, mixed) = (size(alone, &text), size(mixed, &text));
        assert!(mixed < alone + alone / 5, "{mixed} bytes among other kinds, {alone} alone");
    }
}

/// An encoder goes from one site to another, and to answers that nothing is known about.
#[test]
fn one_encoder_for_several_sites() {
    let other = |n: usize| {
        let rows = (0..40).map(|at| format!("<tr><td class=\"cell\">{}</td></tr>\n", (at + 1) * (n + 3) * 7919 % 10_007));
        format!("<table>\n{}</table><p>Number {n}</p>\n", rows.collect::<String>()).into_bytes()
    };
    let samples: Vec<_> = (100..124).map(other).collect();
    let sites = [Some(PAGES.clone()), learn(&samples, NEED).map(Arc::new), None];
    assert!(sites[1].is_some());
    let mut encoder = Encoder::new(Coding::Gzip, 5);
    for turn in 0..300 {
        let site = &sites[turn * turn % 3 + turn % 2];
        let text = if turn % 4 < 2 { answer(turn as u32) } else { other(turn) };
        let mut out = Vec::new();
        encoder.share(site.clone());
        encoder.begin(None);
        encoder.add(&text, Then::Nothing, &mut out);
        assert!(read(Coding::Gzip, &out) == text, "{turn}");
        assert_eq!(encoder.new_bytes().is_some(), site.is_some());
    }
}

/// Nothing says that an answer looks like those that were learned.
#[test]
fn any_text_can_follow() {
    let mut encoder = Encoder::new(Coding::Gzip, 5);
    let mut check = |name: &str, text: &[u8]| {
        for common in [&*PAGES, &*LISTS] {
            for parts in [&[][..], &[1, 2, 3000, 20_000, 0, 1, 40_000, 0, 65_535, 65_536, 7], &[2048, 2049, 9, 100_000, 5000]] {
                let (mut out, mut rest) = (Vec::new(), text);
                encoder.share(Some(common.clone()));
                encoder.begin(None);
                for &length in parts {
                    let (part, after) = rest.split_at(rest.len().min(length));
                    rest = after;
                    encoder.add(part, if length % 3 == 0 { Then::Pause } else { Then::More }, &mut out);
                }
                encoder.add(rest, Then::Nothing, &mut out);
                assert!(read(Coding::Gzip, &out) == text, "{name}, {} bytes, {} parts", text.len(), parts.len());
                assert!(out.len() < text.len() * 6 / 5 + 400, "{name}: {} bytes become {}", text.len(), out.len());
            }
        }
    };
    let long: Vec<u8> = (100..200).flat_map(answer).collect();
    for length in (0..40).chain([1000, 2047, 2048, 2049, 20_000, 130_047, 130_048, 131_071, 131_072, 131_073, 196_608, 196_609, 400_000]) {
        check("pages", &long[..length]);
        check("another page", &page(length, 7));
        check("one letter", &vec![b'a'; length]);
        check("one sign", &vec![b'<'; length]);
        check("noise", &noise(length, 9));
        check("letters of all kinds", Chance(length as u32 + 1).word(length).as_bytes());
        check("another script", "Все цены указаны с учётом налога. ".repeat(length / 60 + 1).as_bytes());
    }
}

/// Pieces come in another order, without their beginning or their end, and what they refer to is far away or was never there.
#[test]
fn torn_answers() {
    let mut encoder = Encoder::new(Coding::Gzip, 5);
    let (pages, lists): (Vec<_>, Vec<_>) = ((0..12).map(answer).collect(), (0..12).map(list).collect());
    for seed in 1..400 {
        let (mut chance, mut text) = (Chance(seed), Vec::new());
        let longest = [20, 200, 3000, 20_000][seed as usize % 4];
        let length = if seed % 16 == 3 { 300_000 } else { 30_000 };
        while text.len() < length {
            let from = &if chance.below(8) == 0 { &lists } else { &pages }[chance.below(12)];
            let start = chance.below(from.len());
            text.extend_from_slice(&from[start..from.len().min(start + 1 + chance.below(longest))]);
        }
        let common = if seed % 3 == 0 { &*LISTS } else { &*PAGES };
        assert!(read(Coding::Gzip, &make(&mut encoder, Some(common), &text)) == text, "{seed}");
    }
}

/// The length of an answer must not tell a visitor what somebody else has got before.
#[test]
fn nothing_is_left_of_other_answers() {
    let mut encoder = Encoder::new(Coding::Gzip, 5);
    let texts = [answer(50), list(51), answer(52), page(200_000, 4), answer(50), noise(9000, 1), list(51)];
    let sites = [Some(&*PAGES), None, Some(&*LISTS)];
    for turn in 0..60 {
        let (text, common) = (&texts[turn % texts.len()], sites[turn * 5 / 3 % 3]);
        let alone = make(&mut Encoder::new(Coding::Gzip, 5), common, text);
        assert!(make(&mut encoder, common, text) == alone, "turn {turn}");
    }
}

#[test]
fn answers_without_anything_in_common() {
    assert!(learn(&[""; 0], NEED).is_none());
    assert!(learn(&(0..16).map(|seed| noise(5000, seed + 1)).collect::<Vec<_>>(), NEED).is_none());
    assert!(learn(&vec![Vec::new(); 16], NEED).is_none());
    assert!(learn(&vec![b"plain words that everybody gets".to_vec(); 16], NEED).is_none());
}
