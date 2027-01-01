//! Multipart form bodies. Anything a backend could read in another way raises a flag, with the names ModSecurity uses.
use super::{Emit, Result, TOO_BIG};
use crate::vars::{Var, VarSet};
use memchr::memmem;

/// Longer lines in the headers of a part are refused.
const LONGEST_HEADER: usize = 4096;
/// So are parts with more headers. Real ones have two or three.
const MOST_HEADERS: usize = 512;

#[derive(Clone, Default, Debug)]
pub struct Report {
    /// The `MULTIPART_*` variables that are 1.
    pub flags: VarSet,
    /// 1: a line looks like a boundary and is not ours. 2: the same, and one of ours followed, so the line was content.
    pub unmatched_boundary: u8,
    /// A part gives two file names, and they differ.
    pub file_names_differ: bool,
    pub error: Option<&'static str>,
    pub files_size: usize,
    /// The size of part headers and fields.
    pub size_without_files: usize,
}

impl Report {
    fn flag(&mut self, v: Var) {
        self.flags = self.flags.with(v);
    }

    fn count(&mut self, bytes: usize, limit: usize) -> Result {
        self.size_without_files += bytes;
        if self.size_without_files > limit { Err(TOO_BIG) } else { Ok(()) }
    }

    pub fn is_strict_error(&self) -> bool {
        self.error.is_some() || self.flags != VarSet::default()
    }
}

#[derive(Default)]
struct Part {
    /// Complete header lines, folded lines joined.
    headers: Vec<Vec<u8>>,
    names: Names,
    /// Where the content starts, once the headers are read.
    content: Option<usize>,
}

/// What `Content-Disposition` says.
#[derive(Default)]
struct Names {
    name: Option<Vec<u8>>,
    filename: Option<Vec<u8>>,
    /// `filename*`, decoded.
    star: Option<Vec<u8>>,
    charset: Vec<u8>,
    language: Vec<u8>,
}

/// Reports every part to `emit`. Headers and fields may take `limit` bytes.
pub fn parse(content_type: &[u8], body: &[u8], limit: usize, emit: &mut Emit) -> Report {
    parse_with(content_type, body, limit, None, false, emit)
}

/// Beyond the file limit rules still see the sizes and names of the remaining files. `is_loose`: a boundary may have a # in it, which the standard does
/// not allow. Some programs that count visitors write one, and everybody reads it as it is.
pub fn parse_with(content_type: &[u8], body: &[u8], limit: usize, file_limit: Option<usize>, is_loose: bool, emit: &mut Emit) -> Report {
    let mut r = Report::default();
    let mut crlf = false;
    let remaining = file_limit.filter(|n| *n > 0).unwrap_or(usize::MAX);
    r.error = boundary(content_type, is_loose, &mut r).and_then(|line| read(line, body, limit, remaining, &mut crlf, &mut r, emit)).err();
    if crlf && r.flags.has(Var::MultipartLfLine) {
        r.flag(Var::MultipartCrlfLfLines);
    }
    r
}

fn read(boundary: &[u8], body: &[u8], limit: usize, mut remaining: usize, crlf: &mut bool, r: &mut Report, emit: &mut Emit) -> Result {
    let delimiter = [b"--", boundary].concat();
    let find = memmem::Finder::new(&delimiter);
    let mut part: Option<Part> = None;
    // Whether a line before the first boundary looks like one.
    let mut early = false;
    let mut at = 0;
    while at < body.len() {
        let start = at;
        at = memchr::memchr(b'\n', &body[start..]).map_or(body.len(), |n| start + n + 1);
        let line = &body[start..at];
        if let Some(rest) = line.strip_prefix(&delimiter[..]) {
            let (last, end) = rest.strip_prefix(b"--").map_or((false, rest), |end| (true, end));
            if !matches!(end, b"\r\n" | b"\n") && !(last && end.is_empty()) {
                return Err("Multipart: Invalid boundary.");
            }
            *crlf |= end == b"\r\n";
            if end == b"\n" {
                r.flag(Var::MultipartLfLine);
            }
            if let Some(p) = part.take() {
                // Only count the break before the boundary, never line breaks inside uploaded bytes.
                *crlf |= body[..start].ends_with(b"\r\n");
                finish(p, &body[..start], last && at == body.len(), limit, &mut remaining, r, emit)?;
            }
            if r.unmatched_boundary == 1 && !early {
                r.unmatched_boundary = 2;
            }
            if last {
                if at < body.len() {
                    r.flag(Var::MultipartDataAfter);
                }
                return Ok(());
            }
            part = Some(Part::default());
            continue;
        }
        let shifted = line.strip_prefix(b"--").map(|rest| skip(rest, |b| is_space(b) || b == b'"'));
        if shifted.is_some_and(|s| s.starts_with(&delimiter[2..])) {
            return Err("Multipart: Invalid boundary (quotes or whitespace).");
        }
        let hidden = find.find(line).is_some();
        if hidden {
            r.flag(Var::MultipartInvalidPart);
        }
        if hidden || shifted.is_some() {
            r.unmatched_boundary = 1;
            early |= part.is_none();
        }
        match &mut part {
            None => r.flag(Var::MultipartDataBefore),
            Some(p) if p.content.is_none() => {
                *crlf |= line.ends_with(b"\r\n");
                r.count(line.len(), limit)?;
                let read = header_line(p, line, r).and_then(|ended| {
                    if ended {
                        read_headers(p, r, emit)?;
                        p.content = Some(at);
                    }
                    Ok(())
                });
                if read.is_err() {
                    r.flag(Var::MultipartInvalidPart);
                    return read;
                }
            }
            Some(_) => {}
        }
    }
    if let Some(p) = part {
        finish(p, body, false, limit, &mut remaining, r, emit)?;
    }
    Err("Multipart: Final boundary missing.")
}

fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t'..=b'\r')
}

/// The text from the first byte on that is not to be skipped.
fn skip(s: &[u8], over: impl Fn(u8) -> bool) -> &[u8] {
    &s[s.iter().position(|b| !over(*b)).unwrap_or(s.len())..]
}

/// Reads the boundary from the content type.
fn boundary<'a>(content_type: &'a [u8], is_loose: bool, r: &mut Report) -> Result<&'a [u8]> {
    let lower = content_type.to_ascii_lowercase();
    let last_equals = memchr::memrchr(b'=', &lower).unwrap_or(0);
    let mut found = memmem::find_iter(&lower, b"boundary");
    let at = found.next().ok_or("Multipart: Boundary not found in C-T.")?;
    if found.any(|n| n < last_equals) {
        return Err("Multipart: Multiple boundary parameters in C-T.");
    }
    if !content_type[at..].starts_with(b"boundary") {
        return Err("Multipart: Invalid boundary in C-T (case sensitivity).");
    }
    if content_type[..at].trim_ascii_end().last() != Some(&b';') {
        r.flag(Var::MultipartMissingSemicolon);
    }
    let after = &content_type[at + 8..];
    let raw = skip(after, is_space).strip_prefix(b"=").ok_or("Multipart: Invalid boundary in C-T (parameter name).")?;
    let mut value = skip(raw, is_space);
    let has_space = value.len() < raw.len();
    if after[0] != b'=' || has_space {
        r.flag(Var::MultipartBoundaryWhitespace);
    }
    if let Some(quoted) = value.strip_prefix(b"\"") {
        r.flag(Var::MultipartBoundaryQuoted);
        let end = memchr::memchr(b'"', quoted).ok_or("Multipart: Invalid boundary in C-T (quote).")?;
        value = &quoted[..end];
        if skip(&quoted[end + 1..], is_space).first().is_some_and(|b| *b != b';') {
            return Err("Multipart: Invalid boundary in C-T (quote).");
        }
    } else {
        value = &value[..value.iter().position(|b| *b == b';').unwrap_or(value.len())];
        if value.trim_ascii_end().len() != value.len() {
            r.flag(Var::MultipartBoundaryWhitespace);
            value = value.trim_ascii_end();
        }
        // Outside of quotes, some backends end the value at any other character.
        if has_space || !value.iter().all(|b| b.is_ascii_alphanumeric() || b"+_-.".contains(b) || *b == b'#' && is_loose) {
            r.flag(Var::MultipartInvalidQuoting);
        }
    }
    let valid = |b: &u8| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(b) || *b == b'#' && is_loose;
    if value.is_empty() || value.len() > 70 || !value.iter().all(valid) || value.ends_with(b" ") {
        return Err("Multipart: Invalid boundary in C-T (characters).");
    }
    Ok(value)
}

/// Takes one line of the headers of a part. Returns whether it is the empty one that ends them.
fn header_line(p: &mut Part, line: &[u8], r: &mut Report) -> Result<bool> {
    if line.len() > LONGEST_HEADER {
        return Err("Multipart: Part header line over 4096 bytes long");
    }
    if line.contains(&0) {
        return Err("Multipart: Nul byte in part headers.");
    }
    let text = line.strip_suffix(b"\n").unwrap_or(line);
    let text = text.strip_suffix(b"\r").unwrap_or_else(|| {
        r.flag(Var::MultipartLfLine);
        text
    });
    if text.contains(&b'\r') {
        // Some backends end the line there.
        r.flag(Var::MultipartInvalidPart);
    }
    if text.is_empty() {
        return Ok(true);
    }
    let rest = skip(text, is_space);
    if rest.len() < text.len() {
        r.flag(Var::MultipartHeaderFolding);
        if !text[..text.len() - rest.len()].iter().all(|b| is_blank(*b)) {
            r.flag(Var::MultipartInvalidHeaderFolding);
        }
        let last = p.headers.last_mut().ok_or("Multipart: Invalid part header (folding error).")?;
        last.push(b' ');
        last.extend_from_slice(rest);
        return if last.len() > LONGEST_HEADER { Err("Multipart: Part header too long.") } else { Ok(false) };
    }
    let colon = memchr::memchr(b':', text).ok_or("Multipart: Invalid part header (colon missing)")?;
    if colon == 0 {
        return Err("Multipart: Invalid part header (header name missing).");
    }
    if !text[..colon].iter().all(u8::is_ascii_graphic) {
        return Err("Multipart: Invalid part header (contains invalid character).");
    }
    if p.headers.iter().any(|h| h.get(..=colon).is_some_and(|name| name.eq_ignore_ascii_case(&text[..=colon]))) {
        r.flag(Var::MultipartDuplicatePartHeader);
        return Err("Multipart: Duplicate part header.");
    }
    if p.headers.len() == MOST_HEADERS {
        return Err("Multipart: Too many part headers.");
    }
    p.headers.push(text.to_vec());
    Ok(false)
}

/// Reads the headers of a part when all are there.
fn read_headers(p: &mut Part, r: &mut Report, emit: &mut Emit) -> Result {
    let header = |name: &[u8]| {
        let named = |h: &&Vec<u8>| h[..name.len().min(h.len())].eq_ignore_ascii_case(name);
        p.headers.iter().find(named).map(|h| skip(&h[name.len()..], is_blank))
    };
    let names = disposition(header(b"content-disposition:").ok_or("Multipart: Part missing Content-Disposition header.")?, r, emit)?;
    let name = names.name.as_ref().filter(|n| !n.is_empty()).ok_or("Multipart: Content-Disposition header missing name field.")?;
    // Forms inside a form are not read, and some backends skip odd bytes before the type.
    let kind = skip(header(b"content-type:").unwrap_or_default(), |b| !(0x21..0x80).contains(&b));
    let ends = |b: &u8| matches!(b, b'/' | b';') || !(0x21..0x80).contains(b);
    if kind.len() >= 9 && kind[..9].eq_ignore_ascii_case(b"multipart") && kind.get(9).is_none_or(ends) {
        r.flag(Var::MultipartInvalidPart);
    }
    for filename in names.both() {
        emit(Var::MultipartFilename, name, filename)?;
    }
    if names.star.as_ref().is_some_and(|f| !f.is_empty()) {
        emit(Var::MultipartFilenameCharset, name, &names.charset)?;
        if !names.language.is_empty() {
            emit(Var::MultipartFilenameLanguage, name, &names.language)?;
        }
    }
    p.names = names;
    Ok(())
}

impl Names {
    /// The file names that are not empty, once if they are the same.
    fn both(&self) -> impl Iterator<Item = &Vec<u8>> {
        let star = self.star.iter().filter(|s| self.filename.as_ref() != Some(s));
        star.chain(&self.filename).filter(|f| !f.is_empty())
    }
}

/// Reads `form-data; name="a"; filename="b"; filename*=UTF-8''b`. The numbers in the messages are those of ModSecurity.
fn disposition(value: &[u8], r: &mut Report, emit: &mut Emit) -> Result<Names> {
    const NO_VALUE: &str = "Multipart: Invalid Content-Disposition header (-4): a parameter has no value";
    let mut names = Names::default();
    let s = value.strip_prefix(b"form-data").ok_or("Multipart: Invalid Content-Disposition header (-1): it is not form-data")?;
    let mut s = skip(s, is_blank);
    let mut missing = "Multipart: Invalid Content-Disposition header (-2): a semicolon is missing";
    while let Some((first, rest)) = s.split_first() {
        if *first != b';' {
            return Err(missing);
        }
        if rest.is_empty() {
            break;
        }
        s = skip(rest, is_blank);
        if s.is_empty() {
            return Err("Multipart: Invalid Content-Disposition header (-3): a parameter is missing");
        }
        let (key, rest) = s.split_at(s.iter().position(|b| *b == b'=' || is_blank(*b)).ok_or(NO_VALUE)?);
        let rest = skip(rest, is_blank).strip_prefix(b"=").ok_or("Multipart: Invalid Content-Disposition header (-13): = is missing")?;
        let text = skip(rest, is_blank);
        if key.len() + 1 + text.len() != s.len() {
            // Some backends do not know a parameter with blanks around the =.
            return Err(match key {
                b"name" => "Multipart: Invalid Content-Disposition header (name).",
                _ => "Multipart: Invalid Content-Disposition header (filename).",
            });
        }
        let is_quoted = matches!(text.first().ok_or(NO_VALUE)?, b'"' | b'\'');
        let value;
        (value, s) = if key == b"filename*" {
            extended(text, &mut names, r)?
        } else if is_quoted {
            quoted(text, key == b"name", r)?
        } else {
            let end = text.iter().position(|b| !b.is_ascii_graphic() || b"()<>@,;:\\\"/[]?=".contains(b)).unwrap_or(text.len());
            if text[..end].iter().any(|b| b"*'{}".contains(b)) {
                r.flag(Var::MultipartInvalidQuoting);
            }
            (text[..end].to_vec(), &text[end..])
        };
        let place = match key {
            b"name" => &mut names.name,
            b"filename" => &mut names.filename,
            b"filename*" => &mut names.star,
            _ => return Err("Multipart: Invalid Content-Disposition header (-11): unknown parameter"),
        };
        if place.is_some() {
            r.flag(Var::MultipartDuplicatePartHeader);
            return Err(match key {
                b"name" => "Multipart: Invalid Content-Disposition header (-14): the name is repeated",
                _ => "Multipart: Invalid Content-Disposition header (-15): the file name is repeated",
            });
        }
        if key == b"name" {
            if is_quoted && has_encoded_word(&value) {
                r.flag(Var::MultipartInvalidQuoting);
            }
            emit(Var::MultipartName, &value, &value)?;
        }
        *place = Some(value);
        let (value_end, next) = (s, skip(s, is_blank));
        if !value_end.is_empty() && key != b"filename*" {
            // Some backends expect the end or `; ` after a value and read the part in another way without it.
            let ends = skip(next.strip_prefix(b";").unwrap_or(next), is_blank).is_empty();
            let glued = key == b"filename" && !value_end.starts_with(b"; ");
            if ends || glued || !is_quoted && is_blank(value_end[0]) {
                r.flag(Var::MultipartInvalidQuoting);
            }
        }
        let after_quote = is_quoted && next.len() == value_end.len();
        if next.first().is_some_and(|b| matches!(b, b'"' | b'\'') || *b != b';' && after_quote) {
            r.flag(Var::MultipartInvalidQuoting);
        }
        s = next;
        missing = "Multipart: Invalid Content-Disposition header (-12): a semicolon is missing after a value";
    }
    let is_empty = |f: &Option<Vec<u8>>| f.as_ref().is_none_or(Vec::is_empty);
    // Backends that only know `filename` take a part with nothing but `filename*` for a field.
    if names.star.is_some() && (is_empty(&names.star) || is_empty(&names.filename)) || names.both().flatten().any(u8::is_ascii_control) {
        r.flag(Var::MultipartInvalidPart);
    }
    r.file_names_differ |= names.star.is_some() && names.filename.is_some() && names.star != names.filename;
    Ok(names)
}

/// Reads up to the closing quote. Returns the value and what follows it.
fn quoted<'a>(s: &'a [u8], is_name: bool, r: &mut Report) -> Result<(Vec<u8>, &'a [u8])> {
    let quote = s[0];
    if quote == b'\'' {
        r.flag(Var::MultipartInvalidQuoting);
    }
    let mut value = Vec::new();
    let mut i = 1;
    while let Some(b) = s.get(i) {
        i += 1;
        if *b == quote {
            return Ok((value, &s[i..]));
        }
        if *b == b'\\' {
            if is_name {
                r.flag(Var::MultipartInvalidQuoting);
            }
            if let Some(next) = s.get(i).filter(|n| **n == quote || **n == b'\\') {
                value.push(*next);
                i += 1;
                continue;
            }
        }
        value.push(*b);
    }
    r.flag(Var::MultipartInvalidQuoting);
    Err("Multipart: Invalid Content-Disposition header (-10): a quote is not closed")
}

/// Reads `charset'language'percent-encoded` of RFC 8187. Returns the value and what follows it.
fn extended<'a>(s: &'a [u8], names: &mut Names, r: &mut Report) -> Result<(Vec<u8>, &'a [u8])> {
    let rest = skip(s, |b| b.is_ascii_alphanumeric() || b"!#$%&+-^_`{}~".contains(&b));
    let charset = &s[..s.len() - rest.len()];
    let Some(rest) = rest.strip_prefix(b"'").filter(|_| !charset.is_empty()) else {
        if rest.starts_with(b"\"") {
            r.flag(Var::MultipartInvalidQuoting);
        }
        return Err("Multipart: Invalid Content-Disposition header (-16): filename* has no valid charset");
    };
    let Some(text) = skip(rest, |b| b.is_ascii_alphanumeric() || b == b'-').strip_prefix(b"'") else {
        r.flag(Var::MultipartInvalidQuoting);
        return Err("Multipart: Invalid Content-Disposition header (-17): filename* has no valid language");
    };
    names.charset = charset.to_vec();
    names.language = rest[..rest.len() - text.len() - 1].to_vec();
    let (text, rest) = text.split_at(memchr::memchr(b';', text).unwrap_or(text.len()));
    if let Some(bad) = text.iter().find(|b| !b.is_ascii_alphanumeric() && !b"!#$%&+-.^_`|~".contains(b)) {
        if matches!(bad, b'"' | b'\'') {
            r.flag(Var::MultipartInvalidQuoting);
        }
        return Err("Multipart: Invalid Content-Disposition header (-19): filename* has an invalid character");
    }
    if !crate::operator::valid_url_encoding(text) {
        return Err("Multipart: Invalid Content-Disposition header (-18): filename* has an invalid percent-encoding");
    }
    let mut value = Vec::new();
    crate::transform::percent_decode(text, &mut value);
    let is_clear = match &charset.to_ascii_lowercase()[..] {
        b"utf-8" => true,
        // Browsers and some backends read these bytes as windows-1252.
        b"iso-8859-1" => !value.iter().any(|b| (0x80..0xa0).contains(b)),
        b"us-ascii" => value.is_ascii(),
        _ => false,
    };
    if !is_clear {
        r.flag(Var::MultipartInvalidPart);
    }
    Ok((value, rest))
}

/// Whether the text has an encoded word of RFC 2047, `=?utf-8?B?YQ==?=`. Some backends decode it.
fn has_encoded_word(s: &[u8]) -> bool {
    let Some(last) = memmem::rfind(s, b"?=") else { return false };
    memmem::find_iter(s, b"=?").any(|at| {
        let encoding = memchr::memchr(b'?', &s[at + 2..]).map_or(s.len(), |n| at + 3 + n);
        matches!(s.get(encoding..encoding + 2), Some([b'B' | b'b' | b'Q' | b'q', b'?'])) && last >= encoding + 2
    })
}

/// Reports a part whose content ends where `before` does. `is_last`: the whole body ends there too.
fn finish(p: Part, before: &[u8], is_last: bool, limit: usize, remaining: &mut usize, r: &mut Report, emit: &mut Emit) -> Result {
    let Some(start) = p.content else {
        r.flag(Var::MultipartInvalidPart);
        return Err("Multipart: Part headers are not complete");
    };
    let mut content = &before[start..];
    match content.strip_suffix(b"\n") {
        Some(c) => {
            content = c.strip_suffix(b"\r").unwrap_or_else(|| {
                r.flag(Var::MultipartLfLine);
                c
            })
        }
        // The boundary follows the headers at once. Some backends take it for content, and what comes behind it too.
        None if content.is_empty() && !is_last => r.flag(Var::MultipartInvalidPart),
        None => {}
    }
    let name = p.names.name.as_deref().unwrap_or_default();
    let is_field = p.names.filename.as_ref().is_none_or(Vec::is_empty);
    if is_field {
        r.count(content.len(), limit)?;
    }
    for h in &p.headers {
        // Every line is stored together with the name.
        r.count(name.len(), limit)?;
        emit(Var::MultipartPartHeaders, name, h)?;
    }
    if is_field {
        return emit(Var::ArgsPost, name, content);
    }
    r.files_size += content.len();
    for filename in p.names.both() {
        emit(Var::Files, name, filename)?;
    }
    emit(Var::FilesNames, name, name)?;
    emit(Var::FilesSizes, name, content.len().to_string().as_bytes())?;
    if *remaining == 0 {
        r.flag(Var::MultipartFileLimitExceeded);
    } else {
        *remaining -= 1;
        emit(Var::FilesTmpContent, name, content)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TYPE: &[u8] = b"multipart/form-data; boundary=x1";

    fn run(content_type: &[u8], body: &str) -> (Report, Vec<String>) {
        let mut got = Vec::new();
        let body = body.replace('\n', "\r\n");
        let r = parse(content_type, body.as_bytes(), 1000, &mut |v, n, d| {
            got.push(format!("{}:{}={}", v.name(), n.escape_ascii(), d.escape_ascii()));
            Ok(())
        });
        (r, got)
    }

    #[test]
    fn reads_fields_and_files() {
        let body = "--x1\nContent-Disposition: form-data; name=\"a\"\n\none\ntwo\n--x1\n\
                    Content-Disposition: form-data; name=\"f\"; filename=\"b.php\"\nContent-Type: text/plain\n\n--\n--x1--\n";
        let (r, got) = run(TYPE, body);
        assert_eq!((r.error, r.files_size, r.unmatched_boundary, r.flags), (None, 2, 2, VarSet::default()));
        assert!(got.contains(&"ARGS_POST:a=one\\r\\ntwo".to_owned()));
        assert!(got.contains(&"FILES:f=b.php".to_owned()));
        assert!(got.contains(&"MULTIPART_PART_HEADERS:f=Content-Type: text/plain".to_owned()));
    }

    #[test]
    fn exposes_file_bytes_once_per_saved_part_and_counts_every_upload() {
        let body = b"--x1\r\nContent-Disposition: form-data; name=f; filename=a; filename*=UTF-8'de-CH'b\r\n\r\n\
                      \0\xff\r\n1\n2\r\n--x1\r\nContent-Disposition: form-data; name=g; filename=c\r\n\r\n3\r\n--x1--\r\n";
        for cap in [None, Some(0), Some(1), Some(2)] {
            let mut got = Vec::new();
            let r = parse_with(TYPE, body, 1000, cap, false, &mut |v, n, d| {
                got.push((v, n.to_vec(), d.to_vec()));
                Ok(())
            });
            let capped = cap == Some(1);
            assert_eq!(r.error, None);
            assert_eq!(r.files_size, 8);
            assert_eq!(r.flags.has(Var::MultipartFileLimitExceeded), capped);
            assert_eq!(r.is_strict_error(), capped);
            let has = |v, n: &[u8], d: &[u8]| got.contains(&(v, n.to_vec(), d.to_vec()));
            assert!(has(Var::MultipartFilenameCharset, b"f", b"UTF-8"));
            assert!(has(Var::MultipartFilenameLanguage, b"f", b"de-CH"));
            assert!(has(Var::FilesTmpContent, b"f", b"\0\xff\r\n1\n2"));
            assert!(has(Var::FilesSizes, b"g", b"1"));
            assert_eq!(has(Var::FilesTmpContent, b"g", b"3"), !capped);
            assert_eq!(got.iter().filter(|(v, _, _)| *v == Var::FilesTmpContent).count(), if capped { 1 } else { 2 });
        }
    }

    #[test]
    fn flags_mixed_line_endings_in_the_envelope() {
        let part = "--x1\nContent-Disposition: form-data; name=a\n\n1\n--x1--\n";
        let mixed = |s: &str| parse(TYPE, s.as_bytes(), 1000, &mut |_, _, _| Ok(())).flags.has(Var::MultipartCrlfLfLines);
        assert!(!mixed(part));
        assert!(!mixed(&part.replace('\n', "\r\n")));
        assert!(mixed(&part.replacen('\n', "\r\n", 1)));
        assert!(mixed(&part.replace("1\n--", "1\r\n--")));
    }

    #[test]
    fn flags_what_a_backend_could_read_differently() {
        let part = "--x1\nContent-Disposition: form-data; name=\"a\"\n\n1\n--x1--\n";
        let flag = |r: &Report, v| r.flags.has(v);
        assert!(flag(&run(b"multipart/form-data; boundary=\"x1\"", part).0, Var::MultipartBoundaryQuoted));
        assert!(flag(&run(b"multipart/form-data boundary=x1", part).0, Var::MultipartMissingSemicolon));
        assert!(flag(&run(b"multipart/form-data; boundary= x1", part).0, Var::MultipartBoundaryWhitespace));
        assert!(run(b"multipart/form-data; boundary=x1; boundary=x2", part).0.error.is_some());
        assert_eq!(run(b"multipart/form-data; boundary=WebKitBoundary", &part.replace("x1", "WebKitBoundary")).0.error, None);
        assert!(flag(&run(TYPE, &format!("hello\n{part}")).0, Var::MultipartDataBefore));
        assert!(flag(&run(TYPE, &format!("{part}more")).0, Var::MultipartDataAfter));
        assert!(flag(&run(TYPE, &part.replace("\"a\"", "'a'")).0, Var::MultipartInvalidQuoting));
        assert!(flag(&run(TYPE, &part.replace("\n1", "\nz--x1")).0, Var::MultipartInvalidPart));
        assert!(run(TYPE, &part.replace("--x1--", "")).0.error.is_some());
        assert!(run(TYPE, &part.replace("Content-Disposition", "X-Other")).0.error.is_some());
        let r = parse(TYPE, part.as_bytes(), 1000, &mut |_, _, _| Ok(()));
        assert!(flag(&r, Var::MultipartLfLine));
        // Some programs send a # in it, and only the own engine takes that.
        let (kind, part) = (&b"multipart/form-data; boundary=x#1"[..], part.replace("x1", "x#1"));
        assert!(parse_with(kind, part.as_bytes(), 1000, None, false, &mut |_, _, _| Ok(())).error.is_some());
        assert_eq!(parse_with(kind, part.as_bytes(), 1000, None, true, &mut |_, _, _| Ok(())).error, None);
    }

    #[test]
    fn says_what_is_wrong_with_a_disposition() {
        for (value, message) in [
            ("attachment; name=\"a\"", "(-1)"),
            ("form-data name=\"a\"", "(-2)"),
            ("form-data; ", "(-3)"),
            ("form-data; name", "(-4)"),
            ("form-data; name=", "(-4)"),
            ("form-data; name=\"a", "(-10)"),
            ("form-data; name=\"a\"; size=1", "(-11)"),
            ("form-data; name=\"a\" b", "(-12)"),
            ("form-data; name b=\"a\"", "(-13)"),
            ("form-data; name=\"a\"; name=\"b\"", "(-14)"),
            ("form-data; name=\"a\"; filename=\"b\"; filename=\"c\"", "(-15)"),
            ("form-data; name=\"a\"; filename*=b", "(-16)"),
            ("form-data; name=\"a\"; filename*=utf-8'en", "(-17)"),
            ("form-data; name=\"a\"; filename*=utf-8''%4", "(-18)"),
            ("form-data; name=\"a\"; filename*=utf-8''a b", "(-19)"),
            ("form-data; name =\"a\"", "(name)"),
            ("form-data; name=\"a\"; filename= \"b\"", "(filename)"),
            ("form-data; filename=\"b\"", "missing name"),
        ] {
            let error = run(TYPE, &format!("--x1\nContent-Disposition: {value}\n\n1\n--x1--\n")).0.error;
            assert!(error.is_some_and(|e| e.contains(message)), "{value}: {error:?}");
        }
    }

    #[test]
    fn reports_both_file_names() {
        let body = "--x1\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"; filename*=UTF-8''a%2Bb.php\n\n1\n--x1--\n";
        let (r, got) = run(TYPE, body);
        assert_eq!(r.error, None);
        assert!(got.contains(&"FILES:f=a+b.php".to_owned()) && got.contains(&"FILES:f=a.txt".to_owned()));
    }
}
