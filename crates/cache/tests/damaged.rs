//! Nothing that comes over the wire may bring the store down.
mod common;
use cache::{Ask, Found, heads};
use common::{Dice, NOW, Site};

const SOUND: &str = "Cache-Control: max-age=60, stale-if-error=\"5\", s-maxage=70\r\nVary: Accept-Encoding, Cookie\r\nAge: 3\r\n\
    Expires: Fri, 15 Jan 2027 08:01:00 GMT\r\nDate: Fri, 15 Jan 2027 08:00:30 GMT\r\nETag: \"a\"\r\nContent-Length: 4\r\n\
    X-Accel-Expires: @1800000007\r\nAccept-Encoding: gzip, br\r\nCookie: a=1; b=2\r\nConnection: close, x\r\n";

fn damage(dice: &mut Dice) -> Vec<u8> {
    let mut head = SOUND.as_bytes().to_vec();
    for _ in 0..dice.roll(6) {
        let at = dice.roll(head.len().max(1) as u64) as usize;
        if head.is_empty() {
            break;
        }
        match dice.roll(5) {
            0 => head[at] = dice.roll(256) as u8,
            1 => _ = head.remove(at),
            2 => head.insert(at, b"\r\n\0:,\"=*@ 9"[dice.roll(11) as usize]),
            3 => head.truncate(at + 1),
            _ => head.extend_from_within(at..),
        }
    }
    head
}

#[test]
fn damaged_lines_never_panic() {
    let site = Site::new(1 << 20, |settings| settings.obey_visitor = true);
    let (mut dice, mut kept) = (Dice(7), 0);
    for round in 0..60_000 {
        let (request, answer) = (damage(&mut dice), damage(&mut dice));
        let now = [NOW, NOW + round * 9000, 0, u64::MAX][dice.roll(4) as usize];
        let key = [b'/', dice.roll(20) as u8];
        let ask = Ask { method: "GET", key: &key, head: request[..].into(), settings: &site.settings };
        let page = match site.store.find(&ask, now) {
            Found::Fetch(mut fill) => {
                let more = fill.head(200, &answer, now) && fill.piece(b"body"[..].into(), now);
                if more { fill.commit(now) } else { None }
            }
            Found::Renew { fill, .. } => fill.refresh(&answer, now),
            Found::Fresh(page) | Found::Stale(page) => Some(page),
            Found::Wait(_) | Found::Behind(_) => panic!("nobody else is here, and nothing behind"),
        };
        let Some(page) = page else { continue };
        kept += 1;
        let lines = page.head().split(|byte| *byte == b'\n').count() - 1;
        assert_eq!(lines, heads::lines(page.head()).count(), "{}", page.head().escape_ascii());
        page.age(now);
    }
    assert!(kept > 1000, "{kept}");
}
