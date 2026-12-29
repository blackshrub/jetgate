//! Runs the ModSecurity language vectors. Point `SECLANG_TESTS` at a checkout of owasp-modsecurity/secrules-language-tests,
//! and `MODSECURITY_DIR` at one of owasp-modsecurity/ModSecurity.
use firewall::{operator::Operator, template::Names, transform::Transform};
use serde_json::Value;
use std::{fs, path::PathBuf};

/// The vectors of one type, `tfn` or `op`, each with the folder that paths in them start from.
fn vectors(kind: &str) -> Vec<(PathBuf, Value)> {
    let folder = |var: &str| std::env::var_os(var).map(PathBuf::from);
    let inside = if kind == "op" { "operators" } else { "transformations" };
    let folders = [
        folder("SECLANG_TESTS").map(|d| (d.join(inside), d.join(inside))),
        folder("MODSECURITY_DIR").map(|d| (d.join("test/test-cases/unit"), d.join("test"))),
    ];
    let mut all = Vec::new();
    for (folder, start) in folders.into_iter().flatten() {
        let mut files: Vec<PathBuf> = fs::read_dir(&folder).unwrap().map(|e| e.unwrap().path()).collect();
        files.retain(|p| p.extension().is_some_and(|e| e == "json"));
        files.sort();
        for f in files {
            let cases: Vec<Value> = serde_json::from_slice(&fs::read(&f).unwrap()).unwrap();
            all.extend(cases.into_iter().filter(|c| c["type"] == kind).map(|c| (start.clone(), c)));
        }
    }
    all
}

/// Turns `\xHH` and `\uHHHH` in a vector into the byte they stand for, like the ModSecurity test runner: any letter counts as
/// a digit, and the number ends at the first one that is not hexadecimal.
fn bytes(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_default().as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let digits = match s[i..] {
            [b'\\', b'x', ..] => 2,
            [b'\\', b'u', ..] => 4,
            _ => 0,
        };
        let code = s.get(i + 2..i + 2 + digits).filter(|c| digits > 0 && c.iter().all(u8::is_ascii_alphanumeric));
        if let Some(code) = code {
            out.push(code.iter().map_while(|c| (*c as char).to_digit(16)).fold(0, |v, d| v * 16 + d) as u8);
            i += 2 + digits;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

#[test]
fn transformations() {
    let (mut run, mut wrong) = (0, Vec::new());
    for (_, case) in vectors("tfn") {
        let name = case["name"].as_str().unwrap();
        let t = Transform::parse(name).unwrap_or_else(|| panic!("unknown transformation {name}"));
        let (input, want) = (bytes(&case["input"]), bytes(&case["output"]));
        let mut got = Vec::new();
        t.apply(&input, &mut got, None);
        run += 1;
        // One vector disagrees with ModSecurity's own C function, and two are older than ModSecurity 3.0.19, which goes on
        // after padding and has a vector of its own for that.
        let known: [(&[u8], &[u8]); 3] = [
            (b"\\\0  string", b"\0  string"),
            (b"VGVzdENhc2U=\0VGVzdENhc2U=", b"TestCase\x15\x19\\\xdd\x10\xd8\\\xd9"),
            (b"dzBzV==YWxlcnQoMSk=", b"w0sU\x85\xb1\x95\xc9\xd0\xa0\xc4\xa4"),
        ];
        if got != want && !known.iter().any(|(end, result)| input.ends_with(end) && got.ends_with(result)) {
            let show = |b: &[u8]| b.escape_ascii().to_string();
            wrong.push(format!("{name}: {} gave {} instead of {}", show(&input), show(&got), show(&want)));
        }
        if let Some(touches) = t.touches()
            && !touches.meets(&firewall::bytes::ByteSet::present(&input))
        {
            assert_eq!(got, input, "{name} changed a value it claims not to touch");
        }
    }
    println!("{run} transformation vectors, {} wrong", wrong.len());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn operators() {
    let (mut run, mut wrong) = (0, Vec::new());
    let mut rejected = 0;
    // The override makes the detector of ModSecurity fail, which ours cannot.
    for (folder, case) in vectors("op").into_iter().filter(|(_, c)| c.get("libinjection_override").is_none()) {
        let name = case["name"].as_str().unwrap();
        let param = case["param"].as_str().unwrap_or_default().replace("test-cases/secrules-language-tests/operators/", "");
        let result = Operator::parse(name, &param, &folder.join("x.conf"), &mut Names::default());
        if matches!(
            (name, param.as_str()),
            ("validateByteRange", "xxx") | ("ipMatch", "10.0.0.0/100") | ("verifycpf" | "verifyssn" | "verifysvnr", "(")
        ) {
            assert!(result.is_err(), "accepted invalid {name} {param:?}");
            rejected += 1;
            continue;
        }
        let op = result.unwrap_or_else(|e| panic!("{name} {param:?}: {e}"));
        let mut value = bytes(&case["input"]);
        if name == "containsWord" {
            // The vectors mean a NUL here, and their runner reads a backslash and a zero.
            value = String::from_utf8_lossy(&value).replace("\\0", "\0").into_bytes();
        }
        let got = op.matches(&value, &|_, _| {}, None);
        run += 1;
        if got != (case["ret"] == 1) {
            wrong.push(format!("{name} {param:?} on {} gave {got}", value.escape_ascii()));
        }
        if let Some(want) = case.get("output").filter(|_| got) {
            let mut first = Vec::new();
            op.matches(&value, &|_, _| {}, Some(&mut |n, text| first.extend((n == 0).then_some(text.to_vec()))));
            let want = bytes(want);
            if first != [&want[..]] {
                wrong.push(format!("{name} {param:?} on {} captured {first:?}, not {}", value.escape_ascii(), want.escape_ascii()));
            }
        }
        let need = op.need();
        let present = firewall::bytes::ByteSet::present(&value);
        let lower = value.to_ascii_lowercase();
        let met = need.sets.iter().all(|s| s.meets(&present))
            && (need.literals.is_empty() || need.literals.iter().any(|l| lower.windows(l.len()).any(|w| w == &l[..])));
        assert!(met || !got, "{name} {param:?} matched a value that does not meet its need");
    }
    println!("{run} operator vectors, {rejected} invalid parameters rejected, {} wrong", wrong.len());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
