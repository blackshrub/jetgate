//! The types of files by their endings.
use std::{collections::HashMap, fmt};

macro_rules! types {
    ($($kind:literal $($end:literal)+,)*) => {
        /// The type of files with this ending. A table would cost memory in every server, and would be slower to ask.
        pub fn known(end: &str) -> Option<&'static str> {
            Some(match end.as_bytes() {
                $($($end)|+ => $kind,)*
                _ => return None,
            })
        }
    };
}

types! {
    "text/html" b"html" b"htm" b"shtml",
    "text/css" b"css",
    "text/javascript" b"js" b"mjs",
    "text/plain" b"txt" b"text" b"conf" b"log",
    "text/csv" b"csv",
    "text/markdown" b"md",
    "text/vtt" b"vtt",
    "text/xml" b"xml",
    "text/calendar" b"ics",
    "text/vcard" b"vcf",
    "application/json" b"json" b"map",
    "application/ld+json" b"jsonld",
    "application/geo+json" b"geojson",
    "application/manifest+json" b"webmanifest",
    "application/rss+xml" b"rss",
    "application/atom+xml" b"atom",
    "application/xhtml+xml" b"xhtml",
    "application/wasm" b"wasm",
    "application/pdf" b"pdf",
    "application/rtf" b"rtf",
    "application/zip" b"zip",
    "application/gzip" b"gz" b"tgz",
    "application/x-7z-compressed" b"7z",
    "application/vnd.rar" b"rar",
    "application/x-tar" b"tar",
    "application/x-bzip2" b"bz2",
    "application/zstd" b"zst",
    "application/java-archive" b"jar" b"war" b"ear",
    "application/x-debian-package" b"deb",
    "application/x-redhat-package-manager" b"rpm",
    "application/vnd.android.package-archive" b"apk",
    "application/x-apple-diskimage" b"dmg",
    "application/octet-stream" b"bin" b"exe" b"dll" b"iso" b"img" b"msi" b"msp" b"msm",
    "application/postscript" b"ps" b"eps" b"ai",
    "application/epub+zip" b"epub",
    "application/msword" b"doc",
    "application/vnd.ms-excel" b"xls",
    "application/vnd.ms-powerpoint" b"ppt",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document" b"docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" b"xlsx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation" b"pptx",
    "application/vnd.apple.mpegurl" b"m3u8",
    "application/x-x509-ca-cert" b"der" b"pem" b"crt",
    "image/avif" b"avif",
    "image/bmp" b"bmp",
    "image/gif" b"gif",
    "image/heic" b"heic",
    "image/jpeg" b"jpg" b"jpeg",
    "image/jxl" b"jxl",
    "image/png" b"png",
    "image/svg+xml" b"svg" b"svgz",
    "image/tiff" b"tif" b"tiff",
    "image/webp" b"webp",
    "image/x-icon" b"ico",
    "font/otf" b"otf",
    "font/ttf" b"ttf",
    "font/woff" b"woff",
    "font/woff2" b"woff2",
    "font/collection" b"ttc",
    "application/vnd.ms-fontobject" b"eot",
    "audio/aac" b"aac",
    "audio/flac" b"flac",
    "audio/midi" b"mid" b"midi" b"kar",
    "audio/mpeg" b"mp3",
    "audio/mp4" b"m4a",
    "audio/ogg" b"ogg" b"oga",
    "audio/opus" b"opus",
    "audio/wav" b"wav",
    "audio/webm" b"weba",
    "video/mp2t" b"ts",
    "video/mp4" b"mp4" b"m4v",
    "video/mpeg" b"mpg" b"mpeg",
    "video/ogg" b"ogv",
    "video/quicktime" b"mov",
    "video/webm" b"webm",
    "video/x-matroska" b"mkv",
    "video/x-msvideo" b"avi",
    "video/3gpp" b"3gpp" b"3gp",
    // The others that nginx brings in its mime.types, so that sites which come from there need no lines for them.
    "text/mathml" b"mml",
    "text/vnd.sun.j2me.app-descriptor" b"jad",
    "text/vnd.wap.wml" b"wml",
    "text/x-component" b"htc",
    "image/vnd.wap.wbmp" b"wbmp",
    "image/x-jng" b"jng",
    "application/mac-binhex40" b"hqx",
    "application/vnd.google-earth.kml+xml" b"kml",
    "application/vnd.google-earth.kmz" b"kmz",
    "application/vnd.oasis.opendocument.graphics" b"odg",
    "application/vnd.oasis.opendocument.presentation" b"odp",
    "application/vnd.oasis.opendocument.spreadsheet" b"ods",
    "application/vnd.oasis.opendocument.text" b"odt",
    "application/vnd.wap.wmlc" b"wmlc",
    "application/x-cocoa" b"cco",
    "application/x-java-archive-diff" b"jardiff",
    "application/x-java-jnlp-file" b"jnlp",
    "application/x-makeself" b"run",
    "application/x-perl" b"pl" b"pm",
    "application/x-pilot" b"prc" b"pdb",
    "application/x-sea" b"sea",
    "application/x-shockwave-flash" b"swf",
    "application/x-stuffit" b"sit",
    "application/x-tcl" b"tcl" b"tk",
    "application/x-xpinstall" b"xpi",
    "application/xslt+xml" b"xsl" b"xslt",
    "application/xspf+xml" b"xspf",
    "audio/x-realaudio" b"ra",
    "video/x-flv" b"flv",
    "video/x-mng" b"mng",
    "video/x-ms-asf" b"asx" b"asf",
    "video/x-ms-wmv" b"wmv",
}

/// The types of a block: ours, if they count there, and those that the configuration adds.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Types {
    has_usual: bool,
    own: HashMap<String, String>,
}

impl fmt::Debug for Types {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // In an order that two of them have in common.
        let own: std::collections::BTreeMap<_, _> = self.own.iter().collect();
        f.debug_struct("Types").field("has_usual", &self.has_usual).field("own", &own).finish()
    }
}

impl Types {
    /// Those that files on the web have.
    pub fn usual() -> Self {
        Self { has_usual: true, own: HashMap::new() }
    }

    pub fn get(&self, end: &str) -> Option<&str> {
        self.own.get(end).map(String::as_str).or_else(|| if self.has_usual { known(end) } else { None })
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn extend(&mut self, more: impl Iterator<Item = (String, String)>) {
        self.own.extend(more);
    }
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
        const EVENTS: &str = "event-stream";
        let subtype = &kind[5..];
        return !is(subtype.get(..EVENTS.len()), EVENTS) || bare(subtype).len() != EVENTS.len();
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
            "Text/Event-Stream+Json; charset=utf-8",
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
