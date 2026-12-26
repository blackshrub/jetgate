//! The types of files by their endings.
use std::collections::HashMap;

/// Those that files on the web have.
const TYPES: &str = "
text/html html htm shtml
text/css css
text/javascript js mjs
text/plain txt text conf log
text/csv csv
text/markdown md
text/vtt vtt
text/xml xml
text/calendar ics
text/vcard vcf
application/json json map
application/ld+json jsonld
application/geo+json geojson
application/manifest+json webmanifest
application/rss+xml rss
application/atom+xml atom
application/xhtml+xml xhtml
application/wasm wasm
application/pdf pdf
application/rtf rtf
application/zip zip
application/gzip gz tgz
application/x-7z-compressed 7z
application/vnd.rar rar
application/x-tar tar
application/x-bzip2 bz2
application/zstd zst
application/java-archive jar war ear
application/x-debian-package deb
application/x-redhat-package-manager rpm
application/vnd.android.package-archive apk
application/x-apple-diskimage dmg
application/octet-stream bin exe dll iso img msi
application/postscript ps eps ai
application/epub+zip epub
application/msword doc
application/vnd.ms-excel xls
application/vnd.ms-powerpoint ppt
application/vnd.openxmlformats-officedocument.wordprocessingml.document docx
application/vnd.openxmlformats-officedocument.spreadsheetml.sheet xlsx
application/vnd.openxmlformats-officedocument.presentationml.presentation pptx
application/vnd.apple.mpegurl m3u8
application/x-x509-ca-cert der pem crt
image/avif avif
image/bmp bmp
image/gif gif
image/heic heic
image/jpeg jpg jpeg
image/jxl jxl
image/png png
image/svg+xml svg svgz
image/tiff tif tiff
image/webp webp
image/x-icon ico
font/otf otf
font/ttf ttf
font/woff woff
font/woff2 woff2
font/collection ttc
application/vnd.ms-fontobject eot
audio/aac aac
audio/flac flac
audio/midi mid midi
audio/mpeg mp3
audio/mp4 m4a
audio/ogg ogg oga
audio/opus opus
audio/wav wav
audio/webm weba
video/mp2t ts
video/mp4 mp4 m4v
video/mpeg mpg mpeg
video/ogg ogv
video/quicktime mov
video/webm webm
video/x-matroska mkv
video/x-msvideo avi
video/3gpp 3gp
";

/// The type of each ending.
pub fn known() -> HashMap<String, String> {
    let lines = TYPES.lines().filter_map(|line| line.split_once(' '));
    lines.flat_map(|(kind, ends)| ends.split(' ').map(|end| (end.to_owned(), kind.to_owned()))).collect()
}

/// Types whose name does not say that they are texts, or that shrink like texts.
const TEXTS: [&str; 34] = [
    "application/json",
    "application/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "application/xml",
    "application/xml-dtd",
    "application/wasm",
    "application/x-ndjson",
    "application/json-seq",
    "application/graphql",
    "application/yaml",
    "application/x-yaml",
    "application/toml",
    "application/sql",
    "application/rtf",
    "application/postscript",
    "application/x-sh",
    "application/x-perl",
    "application/x-httpd-php",
    "application/x-mpegurl",
    "application/vnd.apple.mpegurl",
    "application/x-www-form-urlencoded",
    "application/vnd.ms-fontobject",
    "application/x-font-ttf",
    "application/x-font-truetype",
    "application/x-font-opentype",
    "application/x-font-otf",
    "font/ttf",
    "font/otf",
    "font/sfnt",
    "font/collection",
    "image/bmp",
    "image/x-icon",
    "image/vnd.microsoft.icon",
];

/// Whether answers of this type become smaller when they are compressed. Not for a stream of events: it stays open for hours, and each
/// of them would keep the memory of a compressor.
pub fn is_text(kind: &[u8]) -> bool {
    let is = |part: Option<&[u8]>, text: &str| part.is_some_and(|part| part.eq_ignore_ascii_case(text.as_bytes()));
    if is(kind.get(..5), "text/") {
        return !is(kind.get(5..17), "event-stream");
    }
    let kind = bare(kind);
    let ends = |end: &&str| is(kind.len().checked_sub(end.len()).map(|at| &kind[at..]), end);
    TEXTS.iter().any(|text| is(Some(kind), text)) || ["+json", "+xml", "+text", "+yaml"].iter().any(ends)
}

/// A type without what follows it, such as its charset.
pub fn bare(kind: &[u8]) -> &[u8] {
    kind.split(|&c| c == b';').next().unwrap_or_default().trim_ascii()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_what_gets_smaller() {
        for kind in [
            "text/html",
            "Text/HTML; charset=utf-8",
            "text/",
            "image/svg+xml",
            "application/ld+JSON",
            "application/JSON;charset=x",
            "font/ttf",
        ] {
            assert!(is_text(kind.as_bytes()), "{kind}");
        }
        for kind in
            ["", "text", "image/png", "text/event-stream", "Text/Event-Stream; charset=utf-8", "application/grpc", "font/woff2", "+jso"]
        {
            assert!(!is_text(kind.as_bytes()), "{kind}");
        }
    }
}
