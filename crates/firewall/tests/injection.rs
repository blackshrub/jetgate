//! The tests and samples of libinjection, read from the folder in `LIBINJECTION`.
use firewall::injection::{sqli, xss};
use std::path::{Path, PathBuf};

fn root() -> Option<PathBuf> {
    std::env::var_os("LIBINJECTION").map(PathBuf::from)
}

/// The texts of the files in `folder` whose names start with `start`.
fn files(folder: &Path, start: &str) -> Vec<Vec<u8>> {
    let mut paths: Vec<_> = std::fs::read_dir(folder).unwrap().map(|f| f.unwrap().path()).collect();
    paths.retain(|p| p.file_name().unwrap().to_str().unwrap().starts_with(start));
    assert!(!paths.is_empty(), "no {start}* in {}", folder.display());
    paths.iter().map(|p| std::fs::read(p).unwrap()).collect()
}

fn fingerprint(value: &[u8]) -> String {
    sqli::detect(value).map_or(String::new(), |f| f.iter().map(|b| char::from(*b)).filter(|c| *c != '\0').collect())
}

#[test]
fn official_fingerprints() {
    let Some(root) = root() else { return };
    let tests = files(&root.join("tests"), "test-sqli-");
    for test in &tests {
        let test = String::from_utf8_lossy(test);
        let (input, expected) = test.split_once("--INPUT--\n").unwrap().1.split_once("--EXPECTED--").unwrap();
        assert_eq!(fingerprint(input.strip_suffix('\n').unwrap_or(input).as_bytes()), expected.trim(), "{test}");
    }
    assert!(tests.len() >= 50);
}

/// The samples are attacks and texts that only look like one. The limits are those of libinjection.
#[test]
fn official_samples() {
    let Some(root) = root() else { return };
    let kinds = [("sqli-", 80_000, true, 18, false), ("false_", 100, false, 21, false), ("xss", 1_500, true, 20, true)];
    for (start, least, is_attack, limit, is_script) in kinds {
        let samples: Vec<Vec<u8>> = files(&root.join("data"), start).iter().flat_map(|f| lines(f)).collect();
        let wrong: Vec<_> = samples.iter().filter(|s| found(s, is_script) != is_attack).map(|s| s.escape_ascii().to_string()).collect();
        assert!(samples.len() >= least, "{start}: {} samples", samples.len());
        assert!(wrong.len() <= limit, "{start}: {} of {} are wrong\n{}", wrong.len(), samples.len(), wrong.join("\n"));
    }
}

fn found(value: &[u8], is_script: bool) -> bool {
    if is_script { xss::detect(value) } else { sqli::detect(value).is_some() }
}

/// The lines without comments, with `%27` and `+` decoded.
fn lines(file: &[u8]) -> Vec<Vec<u8>> {
    let lines = file.split(|b| *b == b'\n').map(|l| l.trim_ascii_end()).filter(|l| !l.is_empty() && l[0] != b'#');
    lines
        .map(|line| {
            let mut text = Vec::new();
            let mut rest = line;
            while let Some((&b, after)) = rest.split_first() {
                let code =
                    if b == b'%' { after.get(..2).and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 16).ok()) } else { None };
                text.push(code.unwrap_or(if b == b'+' { b' ' } else { b }));
                rest = &after[if code.is_some() { 2 } else { 0 }..];
            }
            text
        })
        .collect()
}
