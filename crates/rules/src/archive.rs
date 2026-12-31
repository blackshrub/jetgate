//! Unpacks a release in memory.
use compress::Unzip;

/// Bytes of a release when it is unpacked.
const MOST: usize = 50 << 20;
const BLOCK: usize = 512;

/// The files that the firewall needs and the licence, by their names in the folder of the release: those in `rules/`, and `others`.
pub fn unpack(packed: &[u8], folder: &str, others: &[&str]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let broken = || "The archive of the rules is cut off or damaged.".to_owned();
    let mut plain = Vec::new();
    Unzip::default().read(packed, |text| {
        plain.extend_from_slice(text);
        plain.len() > MOST
    });
    if plain.len() > MOST {
        return Err(format!("The archive of the rules is larger than {} MB when it is unpacked.", MOST >> 20));
    }
    let (mut rest, mut files) = (&plain[..], Vec::new());
    loop {
        let head = rest.split_off(..BLOCK).ok_or_else(broken)?;
        if head[0] == 0 {
            break;
        }
        let name = field(&head[..100]).ok_or_else(broken)?;
        let size = field(&head[124..136]).and_then(|size| usize::from_str_radix(size.trim(), 8).ok()).ok_or_else(broken)?;
        let text = rest.split_off(..size).ok_or_else(broken)?;
        rest.split_off(..size.next_multiple_of(BLOCK) - size).ok_or_else(broken)?;
        let is_file = matches!(head[156], b'0' | 0);
        if !is_file && head[156] != b'5' {
            return Err(format!("{name:?} in the archive of the rules is a link or something else that is neither a file nor a folder."));
        }
        if name.starts_with('/') || name.split('/').any(|part| part == "..") {
            return Err(format!("{name:?} in the archive of the rules leads out of its folder."));
        }
        let Some(name) = name.strip_prefix(folder).and_then(|name| name.strip_prefix('/')) else {
            return Err(format!("{name:?} in the archive of the rules is not in the folder {folder:?}."));
        };
        let is_rule = name.strip_prefix("rules/").is_some_and(|name| !name.contains('/'));
        if is_file && (is_rule || others.contains(&name)) {
            files.push((name.to_owned(), text.to_vec()));
        }
    }
    if !files.iter().any(|(name, _)| name.ends_with(".conf")) {
        return Err("The archive has no rules.".to_owned());
    }
    Ok(files)
}

/// The text of a field, which ends at the first zero.
fn field(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes.split(|byte| *byte == 0).next()?).ok()
}
