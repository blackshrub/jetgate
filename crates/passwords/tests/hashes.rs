//! Checks passwords with hashes that other programs have made.
use passwords::{Mistake, Passwords, credentials};
use std::time::{Duration, Instant};

/// Made with `openssl passwd` and with the crypt library that perl has.
const HASHES: &[(&str, &str)] = &[
    ("secret", "$2y$05$abcdefghijklmnopqrstuuOQiyCxlgf/oeuTqixKmWdcYUh4Hjl0a"),
    ("", "$2y$05$abcdefghijklmnopqrstuu0oImNDIy4flhldV9YqunRgBAePKmw7m"),
    ("pässwörd: ✓", "$2y$05$abcdefghijklmnopqrstuuBQSPSvv0s..5n.orm.nGLqt4/llIkaK"),
    ("exactly sixteen!", "$2y$05$abcdefghijklmnopqrstuuG883E9nKIeXEa9ZSzmP/tV7Znysl0H."),
    (
        "long password long password long password long password long password long password long password long password ",
        "$2y$05$abcdefghijklmnopqrstuugYSK6Qawo6PtzvqqxTxqxyfR6iCp1Jq",
    ),
    ("secret", "$2b$04$abcdefghijklmnopqrstuu2r9OfJnfCsdneAXAGHnS4UpFFP8WIrW"),
    ("secret", "$2a$06$abcdefghijklmnopqrstuuxLa0AkDDSrQ9VwNnETzOsObiucpMYgC"),
    ("secret", "$5$jetgate$NsSO5NXDL2lCvlDDRtVosYvpgd7JvquNssP.JLQNKr6"),
    ("secret", "$6$jetgate$Mnula4BU/cWFKQL5Kmucu8ypQ/ASAD48lSdg14A1S3eZba.hAiOK.N60E2/u0hUIF.PKShqxdsLxm09xeIAGt."),
    ("secret", "$5$rounds=1234$saltstringsaltst$nDv1FGwJxQ5jcNfLT70jktV1wU847AA0JGgOGcXHb87"),
    ("secret", "$6$rounds=1400$a$O6.dC90lUTpKp0h3lnWBUdUbTBRj6SV3cp7VW7t69jg4hHQsBJDnrvpHHknHays87rW2kuAqT8urxMa.iX1Ok."),
    ("secret", "$apr1$8letters$5zyNAKPXx/hGig3lHTWVp1"),
    ("secret", "$1$abc$iCQ2D3nhptRYi27fDYv2s1"),
    ("secret", "{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ="),
    ("secret", "{SSHA}gVK8WC9YyFT1gMsQHTGCgT3sSv5zYWx0"),
    ("", "$2b$04$abcdefghijklmnopqrstuubyCG3zY1GIXMyxfivm.ClDiInHzxjiq"),
    ("", "$2a$06$abcdefghijklmnopqrstuuDqVCX9YSxXQXEJE1On1Ptib/W28qLxG"),
    ("", "$5$rounds=1234$saltstringsaltst$akeUPt9zO3bAj01NCx9aOse2M.dJ74hY88XHrQ/C7z7"),
    ("", "$6$rounds=1400$a$SckPw80iBudO415/qVuf/iZpLQ04ga40Eht2XSkFqKkRU50kLCec6V9IG5BLUfhQ2Gt90CLdyV4ztUPitwxmp."),
    ("", "$apr1$8letters$OZVI/j.V4ZcI3/ti7MLcu."),
    ("", "$1$abc$Or2rbeUYTvt12aiVzMuS/."),
    ("", "{SHA}2jmj7l5rSw0yVb/vlWAYkK/YBwk="),
    ("", "{SSHA}spXRFxNal2PaKC59rnOlyn0+WxFzYWx0"),
    ("pässwörd: ✓", "$2b$04$abcdefghijklmnopqrstuuyBs.X4c/BtFdAFdBGfaFng8BHXW56vm"),
    ("pässwörd: ✓", "$2a$06$abcdefghijklmnopqrstuuXD0arJunLWh/T3WOcx1KSSc0bnNFpOO"),
    ("pässwörd: ✓", "$5$jetgate$DdvYE3CTHUdq8p3WWRwZ106wLtYtoL.LV.9kWfAYQr6"),
    ("pässwörd: ✓", "$6$jetgate$Hh3LgOGzeQIgo6iA4RzW1a.nJncDdgpQJpTfCa.X2B4VYsjUhFjBRgNhBLuERr6lPc5XLhFrCNBTdhKZVg/Vd."),
    ("pässwörd: ✓", "$5$rounds=1234$saltstringsaltst$uGHtGHu59sOrqq0yCieXKqDM8DJ6MUapTfyZU.v6Nh4"),
    ("pässwörd: ✓", "$6$rounds=1400$a$NSHRaqsNGVtTeSVIKGgr2lO60SnrlVYXD3F5lQCQJr3sbKCRDTqi/d9MG4qw20UOXrx3OzHDdTS3iQF4JyFm1/"),
    ("pässwörd: ✓", "$apr1$8letters$.f0dNPHGW9x7X70DESRmn/"),
    ("pässwörd: ✓", "$1$abc$CJzUOcFuidpsu3FwuLaaM0"),
    ("pässwörd: ✓", "{SHA}VYC7xa968gMydSo2HiuF58gvsPI="),
    ("pässwörd: ✓", "{SSHA}KyD+tVCF4UgFn7tA7Mh6tNnrBQZzYWx0"),
    ("exactly sixteen!", "$2b$04$abcdefghijklmnopqrstuuIIIyJ6hWul8tdXfYyIOW.witJlTxnNa"),
    ("exactly sixteen!", "$2a$06$abcdefghijklmnopqrstuu8hzrlPHdjmlrh9BPHHJQyorOT1i/KUa"),
    ("exactly sixteen!", "$5$jetgate$rYoX5/i5fxqdj53X0BvMGmw961v4QC0dpLNQaUq5AD7"),
    ("exactly sixteen!", "$6$jetgate$dpu6e03GfVHBZ7dP4RMvHalewgDQSfIemwM1dt2gqLICOqWSJ35XkliKobccW/QETlwtZGrvkq/DvwLkxlkYA1"),
    ("exactly sixteen!", "$5$rounds=1234$saltstringsaltst$q3PXF8EXvIiPwsI.x0EPZPosFurW880dgd4xIvhcoT."),
    ("exactly sixteen!", "$6$rounds=1400$a$fw6G98lAPxOH6xYuGGgcPYH/qDNUgS2lEVH5IS7tr/fLJVxUp55tnwkixTAzIIBsgL/e61lX8E9vYOjNpGhXn0"),
    ("exactly sixteen!", "$apr1$8letters$UU3L835ngPPKKfvHzis2r/"),
    ("exactly sixteen!", "$1$abc$wfxgS3xaVon9zDrSCZNMt1"),
    ("exactly sixteen!", "{SHA}szYQofqi8hWoEomSOorIy0pXiGI="),
    ("exactly sixteen!", "{SSHA}yzNBzkuRUlmrrjLWeoCkVBfpi4NzYWx0"),
    (
        "long password long password long password long password long password long password long password long password ",
        "$2b$04$abcdefghijklmnopqrstuuTlSWIRHXCWVriQ9.ZqK9uWkszO.Av1a",
    ),
    (
        "long password long password long password long password long password long password long password long password ",
        "$2a$06$abcdefghijklmnopqrstuu9WKjIIlx5.Ti8zsxFSTw2PqcWBa6mqK",
    ),
    (
        "long password long password long password long password long password long password long password long password ",
        "$5$jetgate$gNeFjrw24r0Ozzv6vkzdhXR9paTPLCZJM9l.nZ8RyF3",
    ),
    (
        "long password long password long password long password long password long password long password long password ",
        "$6$jetgate$TLw4PVSzq9dQPZ1iCrB/mEXVkf58xWqMMywl9CD3tNequ1Vzaop.gB.3sO5NaMoKKQhqKtjwzRBTR08kMRM.m.",
    ),
    (
        "long password long password long password long password long password long password long password long password ",
        "$5$rounds=1234$saltstringsaltst$SBcimscShpXDUPvzbOUHQAWaZTKZbsv4hkK/3Iogrd9",
    ),
    (
        "long password long password long password long password long password long password long password long password ",
        "$6$rounds=1400$a$zdhFD3VWYnHjGCNgBlakwCDc6N5KdSBah3g9cwiIFOLmD636luSOtr.H7nEUPtbtw759jD7b.35BUoZXau1IK/",
    ),
    (
        "long password long password long password long password long password long password long password long password ",
        "$apr1$8letters$b3WfqwSw5Ys4GudgJH.eT1",
    ),
    (
        "long password long password long password long password long password long password long password long password ",
        "$1$abc$rLBgZ4zTpVQMdTa7D3vdc0",
    ),
    (
        "long password long password long password long password long password long password long password long password ",
        "{SHA}s3TkOebKXDjb5yCLrMaBPUxRSl0=",
    ),
    (
        "long password long password long password long password long password long password long password long password ",
        "{SSHA}OoY9aOXDCiOnAZ+pt5QnySVsShFzYWx0",
    ),
    ("secret", "{PLAIN}secret"),
];

fn one(line: &str) -> Passwords {
    let (all, mistakes) = Passwords::read(line.as_bytes());
    assert_eq!(mistakes, [], "{line}");
    all
}

#[test]
fn hashes_of_other_programs_are_checked() {
    assert!(HASHES.len() > 50, "one of the programs has made nothing: {}", HASHES.len());
    for (password, hash) in HASHES {
        let all = one(&format!("alice:{hash}"));
        assert!(all.check(b"alice", password.as_bytes()), "{password} {hash}");
        let mut wrong = password.as_bytes().to_vec();
        wrong.insert(0, b'x');
        assert!(!all.check(b"alice", &wrong), "{password} {hash}");
        assert!(!all.check(b"bob", password.as_bytes()), "{password} {hash}");
        // The last letter of a hash counts too, but for bits that say nothing.
        let other = hash.replace(&hash[hash.len() - 4..], "abcd");
        assert!(!Passwords::read(format!("alice:{other}").as_bytes()).0.check(b"alice", password.as_bytes()), "{other}");
    }
}

#[test]
fn a_file_is_read_line_by_line() {
    let text = b"# staff\r\n\r\nalice:{PLAIN}one:Alice of the shop\r\nbob:{PLAIN}two\nalice:{PLAIN}three\n  \nlast:{PLAIN}four";
    let (all, mistakes) = Passwords::read(text);
    assert_eq!(mistakes, []);
    let is_right = |name: &str, password: &str| all.check(name.as_bytes(), password.as_bytes());
    assert!(is_right("alice", "one") && is_right("bob", "two") && is_right("last", "four"));
    assert!(!is_right("alice", "three"), "the first line with a name counts");
    assert!(!is_right("# staff", "") && !is_right("", "") && !is_right("alice", "") && !is_right("ALICE", "one"));
    assert_eq!((all.line(b"bob"), all.line(b"carol")), (Some(&b"bob:{PLAIN}two"[..]), None));
    assert!(!one("").check(b"alice", b"one"));
}

#[test]
fn a_line_that_lets_nobody_in_is_named() {
    let sum = "abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234";
    let lines = [
        ("des:rl0uE5lhgmpEQ".to_owned(), "jetgate does not know this kind of hash"),
        ("plain:secret".to_owned(), "jetgate does not know this kind of hash"),
        ("argon:$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA".to_owned(), "jetgate does not know this kind of hash"),
        ("alone".to_owned(), "there is no \":\" between a name and a hash"),
        ("cut:$2y$05$abcdefgh".to_owned(), "the hash is not complete"),
        ("low:$2y$03$".to_owned() + sum, "the hash is not complete"),
        ("slow:$2y$18$".to_owned() + sum, "one check of this hash would take longer than ten seconds"),
        ("rounds:$6$rounds=99999999$salt$".to_owned() + sum, "one check of this hash would take longer than ten seconds"),
        ("short:$6$salt$".to_owned() + sum, "the hash is not complete"),
        ("sha:{SHA}c2hvcnQ=".to_owned(), "the hash is not complete"),
    ];
    for (line, why) in lines {
        let (all, mistakes) = Passwords::read(format!("# one\n{line}\ngood:{{PLAIN}}yes\n").as_bytes());
        let name = line.split(':').next().unwrap().to_owned();
        assert!(!all.check(name.as_bytes(), b"secret") && !all.check(name.as_bytes(), b"") && all.check(b"good", b"yes"), "{line}");
        assert_eq!(mistakes, [Mistake { line: 2, name, why }]);
    }
}

#[test]
fn an_unknown_name_takes_as_long_as_a_wrong_password() {
    let hash = HASHES.iter().find(|(_, hash)| hash.starts_with("$2a$06")).unwrap().1;
    let all = one(&format!("alice:{hash}"));
    // The shortest of many tries, in turns, because others want the processor too.
    let mut least = [Duration::MAX; 3];
    for _ in 0..20 {
        let tries = [(&b"alice"[..], &b"wrong"[..]), (b"mallory", b"wrong"), (b"alice", &[b'a'; 512])];
        for (least, (name, password)) in least.iter_mut().zip(tries) {
            let start = Instant::now();
            assert!(!all.check(name, password));
            *least = start.elapsed().min(*least);
        }
    }
    let [wrong, unknown, long] = least;
    assert!(unknown > wrong / 2 && unknown < wrong * 2 && wrong > Duration::from_micros(200), "{wrong:?} {unknown:?}");
    assert!(long < wrong, "nobody has such a long password");
}

#[test]
fn the_header_has_a_name_and_a_password() {
    let read =
        |header: &str| credentials(header.as_bytes()).map(|(name, password)| [name, password].map(|part| String::from_utf8(part).unwrap()));
    let some = |name: &str, password: &str| Some([name.to_owned(), password.to_owned()]);
    assert_eq!(read("Basic YWxpY2U6c2VjcmV0"), some("alice", "secret"));
    assert_eq!(read("basic  YWxpY2U6YTpiOg== "), some("alice", "a:b:"));
    assert_eq!(read("BASIC YWxpY2U6"), some("alice", ""));
    for wrong in ["", "Basic", "Basic ", "Basic YWxpY2U=", "Basic OnNlY3JldA==", "Bearer YWxpY2U6c2VjcmV0", "Basic YWxp*2U6", "Basic YWxpY"]
    {
        assert_eq!(read(wrong), None, "{wrong}");
    }
}
