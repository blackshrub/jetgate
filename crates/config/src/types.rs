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

/// Whether answers of this type become smaller when they are compressed.
pub fn is_text(kind: &str) -> bool {
    let kind = kind.split(';').next().unwrap_or("").trim();
    kind.starts_with("text/")
        || kind.ends_with("+json")
        || kind.ends_with("+xml")
        || matches!(
            kind,
            "application/json"
                | "application/javascript"
                | "application/x-javascript"
                | "application/xml"
                | "application/wasm"
                | "application/x-ndjson"
                | "application/graphql-response"
                | "application/vnd.ms-fontobject"
                | "font/ttf"
                | "font/otf"
                | "image/bmp"
                | "image/x-icon"
                | "image/vnd.microsoft.icon"
        )
}
