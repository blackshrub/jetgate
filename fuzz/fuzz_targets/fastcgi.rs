//! What an application answers over FastCGI, and the head that all applications write like a CGI program.
#![no_main]
use fastcgi::{End, Error, Part, Reader, head, log_line};
use jetgate_fuzz::pieces;
use libfuzzer_sys::fuzz_target;

/// Much smaller than that of the server, so that short inputs reach it.
const LIMIT: usize = 100;

fuzz_target!(|input: &[u8]| {
    let (pieces, whole) = pieces(input);
    let at_once = read(&[whole]);
    assert_eq!(at_once, read(&pieces));
    let (content, log, _) = at_once;
    assert!(!log_line(&log).contains(char::is_control), "a line that could fake another one");
    // SCGI and uwsgi send the head without records.
    for answer in [whole, &content] {
        check_head(answer, pieces[0].len().min(answer.len()));
    }
});

/// The content, the lines for the log, and how it ended.
type Answer = (Vec<u8>, Vec<u8>, Result<Option<End>, Error>);

fn read(pieces: &[&[u8]]) -> Answer {
    let (mut reader, mut content, mut log) = (Reader::default(), Vec::new(), Vec::new());
    for piece in pieces {
        let mut at = 0;
        loop {
            match reader.next(piece, &mut at) {
                Ok(Part::Content(part)) => content.extend_from_slice(&piece[part]),
                Ok(Part::Log(part)) => log.extend_from_slice(&piece[part]),
                Ok(Part::End(end)) => return (content, log, Ok(Some(end))),
                Ok(Part::More) => break,
                Err(error) => return (content, log, Err(error)),
            }
        }
        assert_eq!(at, piece.len(), "something was left");
    }
    (content, log, Ok(None))
}

fn check_head(answer: &[u8], first: usize) {
    let all = head(answer, LIMIT);
    // The server asks with every piece that comes. What it has heard once stays true.
    let early = head(&answer[..first], LIMIT);
    assert!(early == Ok(None) || early == all, "{early:?} became {all:?}");
    if let Ok(Some(head)) = all {
        assert!(head.length <= LIMIT.min(answer.len()));
        assert!((100..1000).contains(&head.status), "status {}", head.status);
        for (name, value) in head.lines() {
            assert!(!name.is_empty() && !name.contains(&b':'));
            assert!(!value.iter().any(|byte| matches!(byte, b'\r' | b'\n' | 0)), "a value that could begin another line");
        }
    }
}
