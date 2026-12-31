//! Requests that the engine of the firewall judges. A reader never finds anything without the signs that it is asked for, and a request gets the
//! same answer from a thread that has read others before.
#![no_main]
use firewall::{
    engine::{Firewall, Inspection, Purpose, Request, Verdict, Worker},
    judge::overlooked,
    program::load,
    source,
};
use jetgate_fuzz::pieces;
use libfuzzer_sys::fuzz_target;
use std::{cell::RefCell, sync::LazyLock};

static FIREWALL: LazyLock<Firewall> = LazyLock::new(|| Firewall::new(load(&source::engine()).expect("the rules of the engine")));

thread_local! {
    static USED: RefCell<(Worker, Inspection)> = RefCell::default();
}

const KINDS: [&[u8]; 5] =
    [b"application/x-www-form-urlencoded", b"application/json", b"text/xml", b"multipart/form-data; boundary=a", b"text/plain"];

fn judge(worker: &mut Worker, inspection: &mut Inspection, target: &[u8], kind: &[u8], body: &[u8]) -> Verdict {
    let head = Request {
        method: b"POST",
        target,
        protocol: b"HTTP/1.1",
        headers: &[(b"Host", b"shop.example"), (b"Content-Type", kind), (b"Cookie", target)],
        client: "203.0.113.9:40000".parse().unwrap(),
        server: "203.0.113.1:443".parse().unwrap(),
        watch: false,
        purpose: Purpose::Page,
        is_counted: false,
    };
    match FIREWALL.request_head(worker, inspection, &head) {
        Verdict::Pass => FIREWALL.request_body(worker, inspection, body),
        refused => refused,
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((&kind, input)) = input.split_first() else { return };
    let (parts, whole) = pieces(input);
    assert_eq!(overlooked(whole).count(), 0);
    let (target, body) = (parts[0], &whole[parts[0].len()..]);
    let kind = KINDS[usize::from(kind) % KINDS.len()];
    let first = judge(&mut Worker::default(), &mut Inspection::default(), target, kind, body);
    USED.with_borrow_mut(|(worker, inspection)| assert_eq!(judge(worker, inspection, target, kind, body), first));
});
