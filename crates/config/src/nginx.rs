//! Reads the configuration of nginx, Angie, OpenResty and Tengine, and says the same in our language.
use crate::{
    behind, encodings,
    load::{self, is_public},
    model::REQUEST_HEAD,
    texts::{behind, is_in, pairs},
    tree::{At, Ends, Fix, Line, Problem, Sources, Word, as_value, nearest, sorted, without},
    types,
    value::{self, Value},
};
use plain::named;
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::{Path, PathBuf},
};

mod oidc;
mod stream;
mod sync;
mod write;

pub use write::write;

/// What came out.
#[derive(Default)]
pub struct Translated {
    pub lines: Vec<Line>,
    /// What would change what visitors get.
    pub problems: Vec<Problem>,
    /// What has no meaning here.
    pub notes: Vec<Problem>,
    /// Sites that get names which nobody has, only because they come first.
    pub first_by_chance: Vec<At>,
}

/// What can keep others out here, for whoever has a line about that which is not known.
const INSTEAD: &str = "auth_basic, auth_request, or allow and deny";

/// Splits a file into the lines that nginx sees.
pub fn parse(sources: &Sources, file: u32) -> Result<Vec<Line>, Problem> {
    parse_lines(sources, file).map_err(|problem| oidc::without_secret(sources, problem))
}

fn parse_lines(sources: &Sources, file: u32) -> Result<Vec<Line>, Problem> {
    let text = sources.text(file).as_bytes();
    let mut open: Vec<(Line, Vec<Line>)> = Vec::new();
    // Lines that the reader can do without: the next one, and the blocks that are open now.
    let (mut skips, mut skipped) = (false, Vec::new());
    let mut ends = Ends::default();
    let (mut lines, mut words, mut remarks) = (Vec::<Line>::new(), Vec::<Word>::new(), Vec::new());
    let (mut at, mut line, mut start) = (0, 1, 0);
    while let Some(&byte) = text.get(at) {
        let here = At { file, line, column: (at - start) as u32, length: 1 };
        match byte {
            b'\n' => {
                (line, at) = (line + 1, at + 1);
                start = at;
            }
            b' ' | b'\t' | b'\r' => at += 1,
            b'#' => {
                let end = text[at..].iter().position(|&byte| byte == b'\n').map_or(text.len(), |end| at + end);
                let remark = String::from_utf8_lossy(&text[at..end]).trim_start_matches('#').trim().to_owned();
                at = end;
                // Whoever can do without a line says so, and the file stays one that nginx can read.
                if remark.replace(' ', "").eq_ignore_ascii_case("jetgate:skip") {
                    match lines.last().is_some_and(|last| words.is_empty() && last.at().line == line) {
                        true => lines.pop().iter().for_each(|line| sources.leave_out(line, INSTEAD)),
                        false => skips = true,
                    }
                    continue;
                }
                // Lines that are switched off, and what tools leave there, help nobody in the new file.
                if remark.is_empty() || remark.ends_with([';', '{', '}']) || remark.contains("managed by Certbot") {
                    continue;
                }
                match lines.last_mut().filter(|last| words.is_empty() && last.at().line == line) {
                    Some(last) => last.remarks.push(remark),
                    None => remarks.push(remark),
                }
            }
            b';' | b'{' => {
                at += 1;
                if words.is_empty() {
                    return Err(Problem::new(
                        here,
                        format!("nothing stands before this \"{}\"", char::from(byte)),
                        Fix::Here(String::new()),
                    ));
                }
                let new = Line { words: std::mem::take(&mut words), block: None, remarks: std::mem::take(&mut remarks) };
                if byte == b';' {
                    match std::mem::take(&mut skips) {
                        true => sources.leave_out(&new, INSTEAD),
                        false => lines.push(new),
                    }
                } else if new.name().ends_with("_by_lua_block") {
                    // The inside is another language.
                    at = end_of_lua(text, at).ok_or_else(|| {
                        Problem::new(new.at(), "this block has no end", Fix::Add("after its last line".to_owned(), "}".to_owned()))
                    })?;
                    line += text[start..at].iter().filter(|&&byte| byte == b'\n').count() as u32;
                    start = text[..at].iter().rposition(|&byte| byte == b'\n').map_or(0, |end| end + 1);
                    lines.push(new);
                } else {
                    if std::mem::take(&mut skips) {
                        skipped.push(open.len());
                    }
                    open.push((new, std::mem::take(&mut lines)));
                }
            }
            b'}' => {
                at += 1;
                if let Some(word) = words.last() {
                    return Err(no_semicolon(sources, word));
                }
                let Some((mut outer, before)) = open.pop() else { return Err(ends.too_many(here)) };
                ends.close(sources, outer.at(), here);
                outer.block = Some(std::mem::replace(&mut lines, before));
                if skipped.last() == Some(&open.len()) {
                    skipped.pop();
                    sources.leave_out(&outer, INSTEAD);
                } else {
                    lines.push(outer);
                }
                remarks.clear();
            }
            _ => {
                let end = end_of_word(text, at).ok_or_else(|| {
                    let rest = String::from_utf8_lossy(&text[at..]);
                    let own = rest.split(['\n', '\r', ';']).next().unwrap_or("");
                    let fix = Fix::Here(format!("{own}{}", char::from(byte)));
                    Problem::new(At { length: own.len() as u32, ..here }, "this quotation mark is never closed", fix)
                })?;
                let quoted = matches!(byte, b'"' | b'\'');
                let inner = if quoted { &text[at + 1..end - 1] } else { &text[at..end] };
                let place = At { length: (end - at) as u32, ..here };
                // A line that begins with a name of its own was meant to be a new one.
                let is_first = text[start..at].iter().all(u8::is_ascii_whitespace);
                let is_free =
                    open.last().is_some_and(|(block, _)| matches!(block.name(), "map" | "geo" | "types" | "split_clients" | "charset_map"));
                if let (Some(last), true, false) = (words.last(), is_first && !quoted && !is_free, words.is_empty())
                    && is_a_line(&String::from_utf8_lossy(inner))
                {
                    return Err(no_semicolon(sources, last));
                }
                words.push(Word { text: plain(inner), at: place, quoted, comma: false });
                line += text[at..end].iter().filter(|&&byte| byte == b'\n').count() as u32;
                start = text[..end].iter().rposition(|&byte| byte == b'\n').map_or(0, |end| end + 1);
                at = end;
            }
        }
    }
    if let Some(word) = words.last() {
        return Err(no_semicolon(sources, word));
    }
    match open.last() {
        Some((line, _)) => Err(ends.missing(sources, line.at())),
        None => Ok(lines),
    }
}

/// A semicolon alone does not make a jetgate setting into a line of nginx.
pub(super) fn only_ours(name: &str) -> bool {
    use crate::words::{Place, place};
    matches!(place(name), Some(Place::Top | Place::Anywhere)) && name != "include" && !is_in(MAIN, name) && !is_a_line(name)
}

fn after_comments(mut text: &str) -> &str {
    text = text.trim_start();
    while text.starts_with('#') {
        let Some((_, more)) = text.split_once('\n') else { return "" };
        text = more.trim_start();
    }
    text
}

/// An nginx block may stand in a file of its own. Look as far as its opening brace, across comments and line breaks.
pub(super) fn opens_block(text: &str, after_line: bool) -> bool {
    let text = text.trim_start_matches([' ', '\t', '\r']);
    let separators = [' ', '\t', '\r', '\n', ';', '{', '}'];
    let name = text.split(separators).next().unwrap_or("");
    let (least, most) = match name {
        "server" | "http" | "events" | "stream" | "mail" | "types" | "mgmt" | "otel_exporter" => (0, 0),
        "upstream" | "match" | "acme_issuer" | "oidc_provider" => (1, 1),
        "limit_except" => (1, usize::MAX),
        "location" | "geo" => (1, 2),
        "map" | "split_clients" | "charset_map" => (2, 2),
        _ => return false,
    };
    let mut rest = &text[name.len()..];
    for count in 0..=most {
        rest = after_comments(rest);
        if let Some(body) = rest.strip_prefix('{') {
            // A site can be called mgmt. Let its first setting tell the two apart.
            if matches!(name, "mgmt" | "otel_exporter") {
                let first = after_comments(body).split(separators).next().unwrap_or("").trim_matches(['"', '\'']);
                if first.is_empty() || load::starts_path(first) || first != "include" && crate::words::place(first).is_some() {
                    return false;
                }
            }
            // A log format such as `{method};http{status}` has a value here, not a block.
            return count >= least && (!after_line || value::braced_name(body).is_none());
        }
        if count == most || rest.is_empty() || rest.starts_with([';', '}']) {
            return false;
        }
        // Our map has "from" where nginx has the name it sets.
        if name == "map" && count == 1 && !rest.trim_start_matches(['"', '\'']).starts_with('$') {
            return false;
        }
        let Some(end) = end_of_word(rest.as_bytes(), 0) else { return false };
        rest = &rest[end..];
    }
    false
}

fn end_of_word(text: &[u8], from: usize) -> Option<usize> {
    let quote = Some(text[from]).filter(|byte| matches!(byte, b'"' | b'\''));
    let mut at = from + usize::from(quote.is_some());
    while let Some(&byte) = text.get(at) {
        match (byte, quote) {
            (b'\\', _) => at += 1,
            (_, Some(quote)) if byte == quote => return Some(at + 1),
            (_, Some(_)) => {}
            // `${name}`
            (b'$', None) if text.get(at + 1) == Some(&b'{') => at += 1,
            (b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{', None) => return Some(at),
            _ => {}
        }
        at += 1;
    }
    quote.is_none().then_some(text.len())
}

/// Takes out the backslashes that nginx takes out.
fn plain(text: &[u8]) -> String {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text.iter().copied().peekable();
    while let Some(byte) = rest.next() {
        let next = if byte == b'\\' { rest.peek().copied() } else { None };
        let new = match next {
            Some(b'"' | b'\'' | b'\\') => next,
            Some(b't') => Some(b'\t'),
            Some(b'r') => Some(b'\r'),
            Some(b'n') => Some(b'\n'),
            _ => None,
        };
        if new.is_some() {
            rest.next();
        }
        out.push(new.unwrap_or(byte));
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn end_of_lua(text: &[u8], mut at: usize) -> Option<usize> {
    let mut depth = 1;
    while depth > 0 {
        match text.get(at)? {
            b'{' => depth += 1,
            b'}' => depth -= 1,
            b'-' if text.get(at + 1) == Some(&b'-') => at += text[at..].iter().position(|&byte| byte == b'\n')?,
            quote @ (b'"' | b'\'') => {
                at += 1;
                while text.get(at)? != quote {
                    at += if text[at] == b'\\' { 2 } else { 1 };
                }
            }
            _ => {}
        }
        at += 1;
    }
    Some(at)
}

/// Files that come with nginx. Everybody knows what is in them.
const STANDARD: &[&str] = &["mime.types", "fastcgi_params", "fastcgi.conf", "proxy_params", "uwsgi_params", "scgi_params"];

/// The main file under an OpenResty or nginx installation prefix.
pub const IN_PREFIX: &str = "conf/nginx.conf";

/// Reads a file, or the main file of a folder, with everything that it includes.
pub fn read(sources: &mut Sources, path: &Path) -> Result<Vec<Line>, Problem> {
    let mains = ["nginx.conf", "angie.conf", IN_PREFIX];
    let main = mains.iter().map(|name| path.join(name)).find(|path| named::is_file(path));
    let files = match main {
        Some(main) => vec![main],
        None if named::is_dir(path) => sources.find(At::default(), path, "*.conf"),
        None => vec![path.to_owned()],
    };
    let mut all = Vec::new();
    for path in files {
        let file = sources.read(&path).map_err(|why| crate::load::cannot_read(At::default(), &path, why))?;
        let lines = parse(sources, file)?;
        include(sources, lines, path.parent().unwrap_or(Path::new("/")), 0, &mut all)?;
    }
    Ok(all)
}

/// All sites of a configuration.
pub(crate) fn servers(lines: &[Line]) -> impl Iterator<Item = &Line> {
    let inside = lines.iter().filter(|line| matches!(line.name(), "http" | "stream")).filter_map(|line| line.block.as_ref()).flatten();
    lines.iter().chain(inside).filter(|line| line.name() == "server" && line.block.is_some())
}

/// Of several tables for one value, nginx takes the last. Programs that write a file for each site repeat theirs in every one.
fn keep_last_tables(lines: &mut Vec<Line>) {
    let mut known = HashSet::new();
    let mut kept: Vec<Line> = std::mem::take(lines).into_iter().rev().collect();
    kept.retain(|line| {
        let is_table = matches!(line.name(), "map" | "geo" | "split_clients") && line.block.is_some();
        !is_table || line.words.last().is_none_or(|name| known.insert(name.text.clone()))
    });
    kept.reverse();
    *lines = kept;
}

/// The names of a site as they stand there, or its port if it has none.
pub(crate) fn names(server: &Line) -> String {
    let all = |name: &str| -> Vec<&str> {
        let lines = server.block.iter().flatten().filter(|line| line.name() == name);
        lines.flat_map(|line| &line.words[1..]).map(|word| &*word.text).filter(|word| !matches!(*word, "" | "_")).collect()
    };
    match (&*all("server_name"), all("listen").first()) {
        ([], port) => format!("port {}", port.map_or("80", |port| port.rsplit(':').next().unwrap_or(port))),
        (names, _) => names.join(", "),
    }
}

/// Takes the sites out that begin in one of these places.
pub(crate) fn leave_out(lines: &mut Vec<Line>, places: &[At]) {
    lines.retain(|line| line.name() != "server" || !places.contains(&line.at()));
    for line in lines.iter_mut().filter(|line| matches!(line.name(), "http" | "stream")) {
        line.block.iter_mut().for_each(|block| leave_out(block, places));
    }
}

pub(crate) fn include(sources: &mut Sources, lines: Vec<Line>, base: &Path, depth: usize, out: &mut Vec<Line>) -> Result<(), Problem> {
    for mut line in lines {
        if line.name() != "include" {
            if let Some(block) = line.block.take() {
                let mut inner = Vec::new();
                include(sources, block, base, depth, &mut inner)?;
                line.block = Some(inner);
            }
            out.push(line);
            continue;
        }
        let Some(word) = line.words.get(1).cloned() else {
            let fix = Fix::Line("include /etc/nginx/conf.d/*.conf;".to_owned());
            return Err(Problem::new(line.at(), "\"include\" needs the name of a file", fix));
        };
        if depth > 16 {
            let fix = Fix::Do("Delete one of these \"include\" lines.".to_owned());
            return Err(Problem::new(word.at, "these files include each other without end", fix));
        }
        let pattern = word.text.find(['*', '?', '[']);
        let folder = pattern.and_then(|start| word.text[..start].rsplit_once('/')).map(|(folder, _)| folder);
        let mut found = sources.find(word.at, base, &word.text);
        let mut rest = word.text.trim_start_matches('/');
        // A copy of the folder may lie somewhere else than its paths say. If the folder is there, it has no such files, and that is all.
        let is_elsewhere = word.text.starts_with('/') && !folder.is_some_and(|folder| named::is_dir(Path::new(folder)));
        while found.is_empty() && is_elsewhere {
            let Some((_, shorter)) = rest.split_once('/') else { break };
            // Without any folder, a pattern would find the file that it stands in.
            if pattern.is_some() && !shorter.contains('/') {
                break;
            }
            rest = shorter;
            found = sources.find(word.at, base, rest);
        }
        let name = word.text.rsplit('/').next().unwrap_or("");
        if found.is_empty() && pattern.is_none() && !STANDARD.contains(&name) {
            return Err(crate::load::no_file(base, &word));
        }
        for path in found {
            let file = sources.read(&path).map_err(|why| crate::load::cannot_read(word.at, &path, why))?;
            let lines = parse(sources, file)?;
            include(sources, lines, base, depth + 1, out)?;
        }
    }
    Ok(())
}

/// The lines of a block, and the levels around it.
#[derive(Clone, Copy)]
struct Level<'a> {
    up: Option<&'a Level<'a>>,
    lines: &'a [Line],
}

impl<'a> Level<'a> {
    fn below<'b>(&'b self, lines: &'b [Line]) -> Level<'b> {
        Level { up: Some(self), lines }
    }

    /// This level and those around it.
    fn all(&self) -> impl Iterator<Item = &Level<'a>> {
        std::iter::successors(Some(self), |level| level.up)
    }

    fn here(&self, names: &[&str]) -> Vec<&'a Line> {
        self.lines.iter().filter(|line| names.contains(&line.name())).collect()
    }

    /// The line that counts here.
    fn one(&self, name: &str) -> Option<&'a Line> {
        self.all().find_map(|level| level.here(&[name]).pop())
    }

    /// The first word after the name in the line that counts here.
    fn word(&self, name: &str) -> Option<&'a Word> {
        self.one(name).and_then(|line| line.words.get(1))
    }

    fn is_on(&self, name: &str) -> bool {
        self.word(name).is_some_and(|word| word.text == "on")
    }

    /// Lines that add up count only from the innermost level that has any.
    fn list(&self, names: &[&str]) -> Vec<&'a Line> {
        self.all().map(|level| level.here(names)).find(|lines| !lines.is_empty()).unwrap_or_default()
    }

    /// Whether a level around this one has such lines.
    fn has_above(&self, names: &[&str]) -> bool {
        self.all().skip(1).any(|level| !level.here(names).is_empty())
    }

    /// An internal question has no body. A copy can use the same path and still carry one.
    fn only_without_body(&self, reach: &Reach) -> bool {
        let (Reach::Exact(path) | Reach::Start(path)) = reach else { return false };
        if !self.lines.iter().any(|line| line.name() == "internal") {
            return false;
        }
        // Start at this server, with the settings it inherits from http.
        let Some(server) = self.all().find(|level| level.up.is_some_and(|up| up.up.is_none())) else { return false };
        let mut used = false;
        let mut safe = |level: &Level| {
            used |= level.word("auth_request").is_some_and(|word| word.text == *path);
            for target in level.list(&["mirror"]).iter().filter_map(|line| line.words.get(1)) {
                let to = target.text.split('?').next().unwrap_or_default();
                let here = to == path || matches!(reach, Reach::Start(_)) && to.starts_with(path);
                if (here || to.contains('$')) && level.word("mirror_request_body").is_none_or(|word| word.text != "off") {
                    return false;
                }
                used |= here;
            }
            true
        };
        fn visit(level: &Level, safe: &mut impl FnMut(&Level) -> bool) -> bool {
            safe(level)
                && level
                    .lines
                    .iter()
                    .filter(|line| line.name() == "location")
                    .all(|line| visit(&level.below(line.block.as_deref().unwrap_or_default()), safe))
        }
        visit(server, &mut safe) && used
    }
}

/// What the variables of nginx are called here.
const VARIABLES: &str = "
angie_version version
args query
binary_remote_addr client
body_bytes_sent sent.body
bytes_sent sent
connection connection
connection_requests connection.requests
content_length header.content-length
content_type header.content-type
document_root root
document_uri path
fastcgi_path_info script.rest
fastcgi_script_name script
host host
hostname server.name
http2 http2
http3 http3
https https
is_args ?
msec time.unix
nginx_version version
pid process
proxy_add_x_forwarded_for forwarded-for
proxy_host app
proxy_port app.port
proxy_protocol_addr front.client
proxy_protocol_port front.client.port
proxy_protocol_server_addr front.address
proxy_protocol_server_port front.port
query_string query
realip_remote_addr peer
realpath_root root.real
remote_addr client
remote_port client.port
remote_user user
request request
request_filename file
request_id id
request_length request.size
request_method method
request_time seconds
request_uri uri
secure_link signed
secure_link_expires signed.until
scheme scheme
server_addr server.address
server_name site
server_port port
server_protocol protocol
ssl_cipher tls.cipher
ssl_client_fingerprint tls.client.print
ssl_client_i_dn tls.client.issuer
ssl_client_s_dn tls.client.name
ssl_client_serial tls.client.serial
ssl_client_verify tls.client
ssl_curve tls.group
ssl_early_data tls.early
ssl_protocol tls
ssl_server_name tls.name
ssl_session_reused tls.resumed
status status
time_iso8601 time.iso
time_local time
upstream_addr app.address
upstream_bytes_received app.size
upstream_cache_status cache
upstream_connect_time app.connect
upstream_header_time app.head
upstream_response_length app.size
upstream_response_time app.seconds
upstream_status app.status
uri path
";

/// The server does this by itself, or it has no such thing.
const NOT_NEEDED: &str = "
absolute_redirect accept_mutex accept_mutex_delay acme acme_dns_port acme_http_port acme_shared_zone aio aio_write auth_delay
auth_jwt_key_cache brotli_buffers brotli_comp_level brotli_min_length brotli_window cache_purge_background_queue
cache_purge_batch_size cache_purge_queue_size cache_purge_response_type cache_purge_throttle_ms cache_purge_vary_aware
charset_types chunked_transfer_encoding client_body_buffer_size client_body_early_read client_body_in_file_only
client_body_in_single_buffer client_body_temp_path client_header_buffer_size client_path connection_pool_size daemon dav_ext_lock
dav_ext_lock_zone debug_connection debug_points directio directio_alignment early_hints env error_log error_log_tag etag events
fastcgi_index fastcgi_param fastcgi_split_path_info flv google_perftools_profiles gunzip_buffers gzip_buffers gzip_comp_level
gzip_disable gzip_http_version gzip_min_length gzip_proxied gzip_vary http2 http2_body_preread_size http2_chunk_size
http2_idle_timeout http2_max_concurrent_pushes http2_max_concurrent_streams http2_max_field_size http2_max_header_size
http2_max_requests http2_push http2_push_preload http2_recv_buffer_size http2_recv_timeout http3 http3_hq
http3_max_concurrent_streams http3_stream_buffer_size if_modified_since ignore_invalid_headers keepalive_disable
keepalive_min_timeout keepalive_requests keepalive_time large_client_header_buffers limit_conn_log_level limit_req_log_level
lingering_close lingering_time lingering_timeout load_module lock_file log_not_found log_subrequest map_hash_bucket_size
map_hash_max_size master_process max_headers max_ranges merge_slashes mgmt modsecurity_transaction_id mp4 mp4_buffer_size
mp4_limit_rate mp4_limit_rate_after mp4_max_buffer_size mp4_start_key_frame msie_padding msie_refresh multi_accept ntlm
open_file_cache open_file_cache_errors open_file_cache_min_uses open_file_cache_valid open_log_file_cache output_buffers pcre_jit
port_in_redirect postpone_output quic_active_connection_id_limit quic_bpf quic_gso quic_host_key quic_retry read_ahead
recursive_error_pages referer_hash_bucket_size referer_hash_max_size request_pool_size reset_timedout_connection
resolver_timeout rewrite_log send_lowat sendfile sendfile_max_chunk server_name_in_redirect server_names_hash_bucket_size
server_names_hash_max_size server_tokens ssi_min_file_chunk ssi_silent_errors ssi_value_length ssl ssl_buffer_size
ssl_certificate_cache ssl_certificate_compression ssl_ciphers ssl_conf_command ssl_dhparam ssl_dyn_rec_enable ssl_early_data
ssl_ech_file ssl_engine ssl_key_log ssl_object_cache_inheritable ssl_ocsp ssl_ocsp_cache ssl_ocsp_responder
ssl_prefer_server_ciphers ssl_session_cache ssl_session_ticket_key ssl_session_tickets ssl_session_timeout ssl_stapling
ssl_stapling_file ssl_stapling_responder ssl_stapling_verify ssl_trusted_certificate ssl_verify_depth stall_threshold status_zone
subrequest_output_buffer_size tcp_nodelay tcp_nopush thread_pool timer_resolution types_hash_bucket_size types_hash_max_size
uninitialized_variable_warn use variables_hash_bucket_size variables_hash_max_size worker_aio_requests worker_connections
worker_cpu_affinity worker_priority worker_rlimit_core worker_rlimit_nofile working_directory zstd_buffers zstd_comp_level
zstd_min_length
";

/// The same for lines that begin with `proxy_`, `fastcgi_` and so on.
const NOT_NEEDED_THERE: &str = "
allow_upstream bind_dynamic buffer_size buffers busy_buffers_size cache_background_update cache_convert_head cache_lock
cache_lock_age cache_lock_timeout cache_max_range_offset cache_revalidate catch_stderr force_ranges headers_hash_bucket_size
headers_hash_max_size http_version limit_rate request_dynamic send_lowat socket_keepalive socket_rcvbuf socket_sndbuf
ssl_certificate_cache ssl_ciphers ssl_conf_command ssl_key_log ssl_protocols ssl_server_name ssl_session_reuse ssl_verify_depth
temp_file_write_size temp_path
";

/// What the server cannot do yet, and what it would change.
const MISSING: &str = r#"
add_after_body nothing is added to answers
add_before_body nothing is added to answers
add_trailer nothing can be sent behind an answer yet
add_trailer_inherit nothing can be sent behind an answer yet
addition_types nothing is added to answers
ancient_browser write a "map" with {header.user-agent} instead
ancient_browser_value write a "map" with {header.user-agent} instead
auth_require write an "if" with "deny all" instead
degradation there is no such switch
empty_gif write the small picture into a file
internal_redirect write a "rewrite" instead
limit_zone this old line is called limit_conn_zone now
mail mail is not passed on
modern_browser write a "map" with {header.user-agent} instead
modern_browser_value write a "map" with {header.user-agent} instead
num_map a map compares texts, not the size of numbers
random_index a folder has a fixed index
state the addresses of a group stand in the configuration
status_format the numbers of the server are where a line "metrics" stands
stream it has to stand beside "http", not in it
upstream_conf the addresses of a group stand in the configuration
status the numbers of the server are where a line "metrics" stands
"#;

/// The same for lines that begin with `proxy_`, `fastcgi_` and so on.
const MISSING_THERE: &str = "
method the method of a request is not changed
pass_trailers nothing can be sent behind an answer yet
set_body the body of a request is not changed
ssl_certificate the certificate for an application cannot be chosen with a variable
ssl_certificate_key the certificate for an application cannot be chosen with a variable
store answers are not written into files
store_access answers are not written into files
cache_methods only answers to GET and HEAD are kept
pass_request_body the body of a request always goes along
pass_request_headers the headers of a request always go along
";

/// Modules of nginx, by the first letters of their lines.
const MODULES: &str = r#"
db_ databases are not asked
f4f old formats for videos are not made
geoip2 jetgate reads the file itself: write "countries FILE" above the sites, and use values such as {client.country}
geoip files .dat are no longer made: take one in the format .mmdb, write "countries FILE" above the sites, and use {client.country}
hls old formats for videos are not made
image_filter pictures are not changed
js_ programs of modules do not run here
json_ JSON is not taken apart
keyval there is no table that can be changed while the server runs
lua_ programs of modules do not run here
perl programs of modules do not run here
rtmp only HTTP is passed on
secure_link_secret links are only signed in the newer way: with secure_link and secure_link_md5
session_log there is one log line for each request, not for each visit
tunnel_ the server is no proxy for browsers
userid no cookies are made for statistics
vod_ videos are sent as files
xml_ XML is not changed
xslt_ XML is not changed
"#;

/// What every PHP script is told anyway.
const PARAMS: &str = "
CONTENT_LENGTH $content_length
CONTENT_TYPE $content_type
DOCUMENT_ROOT $document_root $realpath_root
DOCUMENT_URI $document_uri
GATEWAY_INTERFACE CGI/1.1
HTTPS $https
PATH_INFO $fastcgi_path_info $path_info
PATH_TRANSLATED $document_root$fastcgi_path_info $document_root$path_info
QUERY_STRING $query_string $args
REDIRECT_STATUS 200
REMOTE_ADDR $remote_addr
REMOTE_PORT $remote_port
REMOTE_USER $remote_user
REQUEST_METHOD $request_method $upstream_request_method
REQUEST_SCHEME $scheme
REQUEST_URI $request_uri
SCRIPT_FILENAME $document_root$fastcgi_script_name $realpath_root$fastcgi_script_name $request_filename
SCRIPT_NAME $fastcgi_script_name
SERVER_ADDR $server_addr
SERVER_NAME $server_name $host
SERVER_PORT $server_port
SERVER_PROTOCOL $server_protocol
SERVER_SOFTWARE nginx/$nginx_version nginx Angie/$angie_version
";

/// The name of something that an application is told, its value, and whether it is only told if there is one.
type Param<'l> = (&'l Word, &'l Word, bool);

/// What an application is told in a block. The last line about a name counts. Which part of a file it is asked for is up to `cache-parts`.
fn params<'l>(level: &Level<'l>, key: &str) -> Vec<Param<'l>> {
    let mut params: Vec<Param> = Vec::new();
    for line in level.list(&[key]) {
        if let (Some(name), Some(value)) = (line.words.get(1), line.words.get(2)) {
            let only_if_there = line.words.get(3).is_some_and(|word| word.text == "if_not_empty");
            params.retain(|(known, ..)| known.text != name.text);
            params.push((name, value, only_if_there));
        }
    }
    params.retain(|(_, value, _)| value.text != "$slice_range");
    params
}

fn is_usual(name: &str, value: &str) -> bool {
    value.is_empty() && name == "HTTP_PROXY" || behind(PARAMS, name).is_some_and(|values| is_in(values, value))
}

/// What becomes of a line that has no translation.
enum Fate {
    /// The server does it by itself, or has no such thing.
    NotNeeded,
    /// Only for monitoring.
    Counted,
    Missing(&'static str),
    Unknown,
}

fn fate(name: &str) -> Fate {
    let there = family(name).map_or("", |(_, rest)| rest);
    let of_module = pairs(MODULES).find(|(start, _)| name.starts_with(start)).map(|(_, why)| why);
    if is_in(NOT_NEEDED, name) || is_in(NOT_NEEDED_THERE, there) {
        Fate::NotNeeded
    } else if ["otel_", "opentelemetry", "docker_", "metric", "prometheus"].iter().any(|start| name.starts_with(start)) {
        Fate::Counted
    } else if name.contains("_by_lua") {
        Fate::Missing("programs of modules do not run here")
    } else {
        behind(MISSING, name).or_else(|| behind(MISSING_THERE, there)).or(of_module).map_or(Fate::Unknown, Fate::Missing)
    }
}

const FAMILIES: [&str; 6] = ["proxy_", "fastcgi_", "uwsgi_", "scgi_", "grpc_", "memcached_"];

fn family(name: &str) -> Option<(&'static str, &str)> {
    FAMILIES.iter().find_map(|family| name.strip_prefix(family).map(|rest| (*family, rest)))
}

/// A port that a server listens on.
#[derive(Clone, Debug, PartialEq)]
struct Listen {
    /// None for every address of the machine.
    address: Option<String>,
    port: u16,
    /// It gets datagrams.
    udp: bool,
    tls: bool,
    proxy: bool,
    default: bool,
    /// It takes what nobody wants, only because its server comes first.
    by_chance: bool,
}

impl Listen {
    fn read(line: &Line, all_tls: bool) -> Option<Self> {
        let has = |flag: &str| line.words.iter().skip(2).any(|word| word.text == flag);
        // HTTP/3 comes with TLS.
        if has("quic") || has("udp") {
            return None;
        }
        let text = &*line.words.get(1)?.text;
        let (address, port) = match text.rsplit_once(':') {
            _ if text.starts_with("unix:") => (text, 0),
            Some((address, port)) if !address.contains(':') || address.ends_with(']') => (address, port.parse().ok()?),
            None if text.bytes().all(|byte| byte.is_ascii_digit()) => ("*", text.parse().ok()?),
            _ => (text, 80),
        };
        let address = Some(address.to_owned()).filter(|address| !matches!(&**address, "*" | "0.0.0.0" | "[::]"));
        let default = has("default_server") || has("default");
        Some(Self { address, port, udp: false, tls: has("ssl") || all_tls, proxy: has("proxy_protocol"), default, by_chance: false })
    }

    fn is_same_port(&self, other: &Self) -> bool {
        (&self.address, self.port, self.udp) == (&other.address, other.port, other.udp)
    }

    fn is(&self, port: u16, tls: bool) -> bool {
        self.address.is_none() && self.port == port && self.tls == tls && !self.proxy
    }
}

struct Server<'a> {
    line: &'a Line,
    lines: &'a [Line],
    listens: Vec<Listen>,
    /// Without those that mean nothing.
    names: Vec<Word>,
    /// jetgate gets the next certificates of all who come here, so nobody else has to prove anything.
    renewed: bool,
    /// Why it has no place here.
    needless: Option<&'static str>,
}

impl Server<'_> {
    /// Its ports are those that a name alone stands for.
    fn is_usual(&self) -> bool {
        self.listens.iter().all(|listen| listen.is(443, true) || listen.is(80, false))
    }

    fn has(&self, port: u16) -> bool {
        self.listens.iter().any(|listen| listen.is(port, port == 443))
    }
}

/// What one server says about a port holds for all that have it.
fn share_ports(servers: &mut [Server]) {
    let all: Vec<Listen> = servers.iter().flat_map(|server| server.listens.clone()).collect();
    let mut seen: Vec<Listen> = Vec::new();
    for listen in servers.iter_mut().flat_map(|server| &mut server.listens) {
        let same = || all.iter().filter(|other| other.is_same_port(listen));
        let (tls, proxy) = (same().any(|other| other.tls), same().any(|other| other.proxy));
        // The first one takes what nobody wants, unless another one says that it does.
        let is_first = !seen.iter().any(|other| other.is_same_port(listen)) && !same().any(|other| other.default);
        (listen.tls, listen.proxy, listen.default, listen.by_chance) = (tls, proxy, listen.default || is_first, is_first);
        seen.push(listen.clone());
    }
}

/// What the paths of a block have in common.
#[derive(Clone, Debug, PartialEq)]
enum Reach {
    Site,
    Start(String),
    Exact(String),
    Pattern,
    Named,
    If,
}

#[derive(Default)]
struct Translator<'a> {
    has_daemon: bool,
    problems: Vec<Problem>,
    notes: Vec<Problem>,
    groups: HashSet<String>,
    /// The lines that `limit_req` and `limit_conn` refer to.
    zones: HashMap<String, &'a Line>,
    /// Variables that the files make, and their names here.
    own: HashMap<String, String>,
    /// Which of `$request_port` and `$is_request_port` stand somewhere. Each becomes a table.
    ports: [bool; 2],
    /// Those that a table makes.
    of_maps: HashSet<String>,
    /// Those of them that a `set` gives another value somewhere, and the names of their tables here.
    changed: HashMap<String, String>,
    /// Somebody takes pages out of a cache and has to know their keys.
    has_purge: bool,
    /// The `match` blocks by their names, and for each upstream the `health_check` that asks it, with the lines around that.
    matches: HashMap<String, &'a Line>,
    checks: HashMap<String, (&'a Line, &'a [Line])>,
    /// Those of `oidc_provider`. One that has a mistake is only a name.
    providers: HashMap<String, Option<oidc::Provider>>,
    /// These lines stand in a file of ours, where an application gets the usual headers without a line.
    is_piece: bool,
    first_by_chance: Vec<At>,
    /// The names of the server that is read now, and whether jetgate gets their next certificates.
    names: Vec<String>,
    renewed: bool,
    /// The ports of `http`, each with the server that has it.
    websites: Vec<(Listen, At)>,
}

/// Lines about what an application is told.
const SET_HEADERS: [&str; 2] = ["proxy_set_header", "grpc_set_header"];

/// What `daemon on` asks for, and what happens instead.
pub const STAYS: &str = "\"daemon on\" counts only if jetgate is called by the name nginx, angie or openresty. Otherwise it stays in the foreground: \
in a service of systemd, write Type=notify";

/// A pattern whose groups keep nothing. One that repeats what a group has found stays as it is.
fn without_groups(pattern: &str) -> String {
    let is_group = |at: usize| pattern[at..].starts_with('(') && !pattern[at + 1..].starts_with('?');
    let repeats = |at: usize| pattern[at..].starts_with('\\') && pattern[at + 1..].starts_with(|sign: char| matches!(sign, '1'..='9'));
    let open: Vec<usize> = signs(pattern).collect();
    if open.iter().any(|&at| repeats(at)) {
        return pattern.to_owned();
    }
    let mut out = pattern.to_owned();
    open.into_iter().rev().filter(|&at| is_group(at)).for_each(|at| out.insert_str(at + 1, "?:"));
    out
}

/// The parts of a pattern of which one has to fit.
fn alternatives(pattern: &str) -> impl Iterator<Item = &str> {
    let (mut depth, mut cuts) = (0, Vec::new());
    for at in signs(pattern) {
        match pattern.as_bytes()[at] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b'|' if depth == 0 => cuts.push(at),
            _ => {}
        }
    }
    let ends = cuts.clone().into_iter().chain([pattern.len()]);
    [0].into_iter().chain(cuts.into_iter().map(|at| at + 1)).zip(ends).map(|(from, to)| &pattern[from..to])
}

/// Where the signs of a pattern stand that are not a part of a list in brackets, nor behind a backslash.
fn signs(pattern: &str) -> impl Iterator<Item = usize> {
    let (mut is_class, mut is_escaped) = (false, false);
    pattern.char_indices().filter_map(move |(at, sign)| {
        let was = (is_class, is_escaped);
        is_escaped = !is_escaped && sign == '\\';
        is_class = if was.1 { was.0 } else { sign == '[' || was.0 && sign != ']' };
        (!was.0 && !was.1).then_some(at)
    })
}

/// Whether these lines tell nginx to stay in the foreground.
pub fn stays_in_front(lines: &[Line]) -> bool {
    lines.iter().any(|line| line.name() == "daemon" && line.words.get(1).is_some_and(|word| word.text.eq_ignore_ascii_case("off")))
}

/// The first file that these lines name for the messages of the server.
pub fn messages_to(lines: &[Line]) -> Option<PathBuf> {
    let named = lines.iter().filter(|line| line.name() == "error_log").filter_map(|line| line.words.get(1));
    let is_file = |text: &&str| *text != "stderr" && !["syslog:", "memory:"].iter().any(|other| text.starts_with(other));
    named.map(|word| &*word.text).find(is_file).map(PathBuf::from)
}

/// Point to the value, keeping other directives and comments on the line.
fn main_value(line: &Line, value: &str) -> (At, Fix) {
    let Some(first) = line.words.get(1) else {
        return (line.at(), Fix::Here(format!("{} {value}", line.name())));
    };
    let mut mark = first.at;
    if let [_, _, .., last] = line.words.as_slice() {
        let last = last.at;
        if mark.line != last.line {
            return (mark, Fix::Do(format!("Replace all values up to the semicolon with {value}. Keep the semicolon.")));
        }
        mark.length = last.column + last.length - mark.column;
    }
    (mark, Fix::Here(value.to_owned()))
}

const LOG_DESTINATION: &str =
    "\"error_log\" needs a destination. To keep messages on standard error, use stderr and leave out any other log files";

/// nginx accepts a single level or a list of debug categories. Other options can follow the level in nginx and Angie.
fn log_level(line: &Line) -> Option<Problem> {
    const LEVELS: [&str; 8] = ["emerg", "alert", "crit", "error", "warn", "notice", "info", "debug"];
    const CATEGORIES: [&str; 7] = ["debug_core", "debug_alloc", "debug_mutex", "debug_event", "debug_http", "debug_mail", "debug_stream"];
    let check = |options: &[Word]| {
        let mut previous = None;
        let mut bad = Vec::new();
        for (at, option) in options.iter().enumerate() {
            let name = option.text.as_str();
            if name == "json"
                || name.split_once('=').is_some_and(|(key, value)| matches!(key, "filter" | "rate" | "format") && !value.is_empty())
            {
                continue;
            }
            let category = CATEGORIES.contains(&name);
            if (!category && !LEVELS.contains(&name)) || previous.is_some_and(|was_category| !(was_category && category)) {
                bad.push(at);
            } else {
                previous = Some(category);
            }
        }
        bad
    };
    let options = &line.words[2..];
    let destination = &line.words[1];
    let bad = check(options);
    if destination.text.is_empty() && bad.is_empty() {
        return Some(Problem::new(destination.at, LOG_DESTINATION, Fix::Here("stderr".to_owned())));
    }
    let at = *bad.first()?;
    let option = &options[at];
    let name = option.text.as_str();
    let text = if LEVELS.contains(&name) || CATEGORIES.contains(&name) {
        "\"error_log\" takes one level or several debug categories. Only the destination applies in jetgate".to_owned()
    } else {
        format!("unknown level or option \"{name}\" in \"error_log\". Only the destination applies in jetgate")
    };
    // A likely spelling can conflict with another level. Try it with every other option still in place.
    let mut edits = Vec::new();
    let missing = destination.text.is_empty();
    if missing {
        edits.push((1, "stderr"));
    }
    let spelling = nearest(name, LEVELS.into_iter().chain(CATEGORIES)).filter(|replacement| {
        let mut right = options.to_vec();
        right[at] = word(option, *replacement);
        check(&right).is_empty()
    });
    for index in bad {
        edits.push((index + 2, spelling.unwrap_or("")));
    }
    let text = if missing { format!("the destination is empty, and {text}") } else { text };
    let (mark, fix) = log_changes(line, &edits)?;
    Some(Problem::new(mark, text, fix))
}

/// Keep the rest of the line, including any options between two corrections.
fn log_changes(line: &Line, changes: &[(usize, &str)]) -> Option<(At, Fix)> {
    let &(first, _) = changes.first()?;
    let &(end, _) = changes.last()?;
    let mut mark = line.words[first].at;
    let last = line.words[end].at;
    if mark.line != last.line {
        let actions = changes
            .iter()
            .map(|&(index, text)| {
                let at = line.words[index].at;
                let place = format!("at line {} column {}", at.line, at.column + 1);
                if text.is_empty() { format!("Remove the option {place}.") } else { format!("Write {text} {place}.") }
            })
            .collect::<Vec<_>>()
            .join(" ");
        return Some((mark, Fix::Do(format!("{actions} Keep the semicolon."))));
    }
    mark.length = last.column + last.length - mark.column;
    let mut replacement = String::new();
    let mut next = first;
    for &(index, text) in changes {
        for word in &line.words[next..index] {
            if !replacement.is_empty() {
                replacement.push(' ');
            }
            crate::tree::write_word(word, false, &mut replacement);
        }
        if !text.is_empty() {
            if !replacement.is_empty() {
                replacement.push(' ');
            }
            replacement.push_str(text);
        }
        next = index + 1;
    }
    Some((mark, Fix::Here(replacement)))
}

/// What "api" gives in Angie, and what is there in its place.
const API: &str = "\"api\" gives JSON in Angie. Here it gives the numbers of jetgate, written for Prometheus and under names of their own";

/// Says in our language what lines outside of every block say.
pub fn translate_main(lines: &[Line]) -> Translated {
    let (mut translator, mut out) = (Translator::default(), Vec::new());
    lines.iter().for_each(|line| translator.main(line, &mut out));
    Translated { lines: out, problems: translator.problems, notes: translator.notes, first_by_chance: Default::default() }
}

/// Says in our language what these lines of nginx say.
pub fn translate(lines: &[Line]) -> Translated {
    let mut translator = Translator::default();
    let inside = |name: &str| -> Vec<Line> {
        lines.iter().filter(|line| line.name() == name).flat_map(|line| line.block.clone().unwrap_or_default()).collect()
    };
    let has = |name: &str| lines.iter().any(|line| line.name() == name);
    // A single file of `conf.d` or `sites-enabled` is the inside of `http`.
    let is_piece = !has("http") && !has("stream");
    let (mut http, mut streams) = (if is_piece { lines.to_vec() } else { inside("http") }, inside("stream"));
    for lines in [&mut http, &mut streams] {
        keep_last_tables(lines);
        behind::nginx_flags(lines);
    }
    let mut out = Vec::new();
    if is_piece {
        // Even a single site file can name the log or ask the process to stay in front.
        http.retain(|line| {
            if matches!(line.name(), "daemon" | "error_log") {
                translator.main(line, &mut out);
                return false;
            }
            true
        });
    } else {
        for line in lines.iter().filter(|line| !matches!(line.name(), "http" | "stream")) {
            translator.main(line, &mut out);
        }
    }
    let http = &http[..];
    let mut translator = Translator { problems: translator.problems, notes: translator.notes, ..Translator::default() };
    translator.learn(http);
    // What a single file does not say may stand in the one around it.
    if has("http") && http.iter().all(|line| line.name() != "client_max_body_size") {
        let at = Word { at: http.first().map(Line::at).unwrap_or_default(), ..Word::default() };
        out.push(Line {
            words: vec![word(&at, "upload"), word(&at, "1MB")],
            block: None,
            remarks: vec!["nginx refuses larger uploads when no line names a limit.".to_owned()],
        });
    }
    if is_piece || has("http") {
        translator.http(http, &mut out);
    }
    if has("stream") {
        translator.streams(&streams, &mut out);
    }
    for lines in [http, &streams] {
        behind::check(behind::NGINX, lines, &mut translator.problems);
    }
    for ((name, pattern, value), _) in PORTS.iter().zip(translator.ports).filter(|(_, is_used)| *is_used) {
        let table = Line::new(At::default(), [*pattern, *value]);
        let line = Line::new(At::default(), ["map", &*format!("{{{name}}}"), "from", "{header.host}"]);
        out.insert(0, Line { block: Some(vec![table]), ..line });
    }
    Translated { lines: out, problems: translator.problems, notes: translator.notes, first_by_chance: translator.first_by_chance }
}

/// The port that the visitor has written behind the name, and `:` if there is one: a table for each, with its pattern and what it gives.
const PORTS: [(&str, &str, &str); 2] = [("request_port", "~:([0-9]+)$", "{1}"), ("is_request_port", "~:[0-9]+$", ":")];

pub(crate) fn word(from: &Word, text: impl Into<String>) -> Word {
    Word { text: text.into(), at: from.at, ..Word::default() }
}

/// What stands behind `proxy_http_version`.
fn asks_http2(version: &Word) -> bool {
    matches!(&*version.text, "2" | "2.0")
}

/// The end of a line whose key is locked.
fn password(file: Option<&Word>) -> impl Iterator<Item = Word> {
    file.into_iter().flat_map(|file| [word(file, "password"), file.clone()])
}

pub(crate) fn make(from: &Line, name: &str, words: Vec<Word>) -> Line {
    let mut all = vec![word(&from.words[0], name)];
    all.extend(words);
    Line { words: all, ..Line::default() }
}

/// `100M` of nginx is 100 megabytes here too.
pub(crate) fn size(text: &str) -> String {
    let unit = text.trim_start_matches(|c: char| c.is_ascii_digit());
    let number = &text[..text.len() - unit.len()];
    match &*unit.to_ascii_lowercase() {
        "k" => format!("{number}KB"),
        "m" => format!("{number}MB"),
        "g" => format!("{number}GB"),
        _ => text.to_owned(),
    }
}

/// Finds `key=value` among the words of a line.
fn option<'a>(line: &'a Line, key: &str) -> Option<&'a str> {
    line.words.iter().skip(1).find_map(|word| word.text.strip_prefix(key)?.strip_prefix('='))
}

/// Where tools keep the certificates that they fetch.
pub(crate) fn is_fetched(path: &str) -> bool {
    ["/etc/letsencrypt/", ".acme.sh/", "/etc/acme.sh/", "/dehydrated/", "/lego/", "/var/lib/angie/acme/", "$acme_cert", "${acme_cert"]
        .iter()
        .any(|part| path.contains(part))
}

/// jetgate can prove by itself only that it answers for a name, not for all names below another one.
fn can_get(names: &[Word]) -> bool {
    !names.is_empty() && names.iter().all(|name| !name.text.contains(['*', '~']) && is_public(&name.text))
}

/// Whether jetgate gets the next certificates of a server. It does if it knows the program that has fetched them until now.
fn is_renewed(names: &[Word], level: &Level) -> bool {
    let is_known = |chain: &&Line| chain.words.get(1).is_some_and(|path| is_fetched(&path.text));
    can_get(names) && level.list(&["ssl_certificate"]).iter().all(is_known)
}

impl<'a> Translator<'a> {
    fn wrong(&mut self, at: At, text: impl Into<String>, fix: Fix) {
        self.problems.push(Problem::new(at, text, fix));
    }

    fn note(&mut self, at: At, text: impl Into<String>) {
        self.notes.push(Problem::note(at, text));
    }

    // Names.

    fn learn(&mut self, lines: &'a [Line]) {
        for line in lines {
            let made = match line.name() {
                "match" if line.block.is_some() => {
                    self.matches.extend(line.words.get(1).map(|name| (name.text.clone(), line)));
                    None
                }
                "health_check" => {
                    let who = lines.iter().find(|line| line.name().ends_with("_pass")).and_then(|line| line.words.get(1));
                    let name = who.map(|who| who.text.split_once("://").map_or(&*who.text, |(_, rest)| rest));
                    let name = name.and_then(|name| name.split('/').next());
                    self.checks.extend(name.map(|name| (name.to_owned(), (line, lines))));
                    None
                }
                "auth_jwt_claim_set" | "auth_jwt_header_set" if line.words.len() > 2 => {
                    let start = if line.name() == "auth_jwt_claim_set" { "token" } else { "token-header" };
                    let path: Vec<&str> = line.words[2..].iter().map(|word| &*word.text).collect();
                    let name = line.words[1].text.trim_start_matches('$').to_owned();
                    self.own.insert(name, format!("{start}.{}", path.join(".")));
                    None
                }
                "set" | "auth_request_set" => line.words.get(1),
                "map" | "geo" | "split_clients" if line.block.is_some() => line.words.last(),
                "upstream" => {
                    self.groups.extend(line.words.get(1).map(|word| word.text.clone()));
                    None
                }
                "limit_req_zone" | "limit_conn_zone" => {
                    let name = option(line, "zone").and_then(|zone| zone.split(':').next());
                    self.zones.extend(name.map(|name| (name.to_owned(), line)));
                    None
                }
                name if name.ends_with("_cache_purge") => {
                    self.has_purge = true;
                    None
                }
                _ => None,
            };
            let made = made.map(|word| word.text.trim_start_matches('$').to_owned());
            if !matches!(line.name(), "set" | "auth_request_set") {
                self.of_maps.extend(made.clone());
            }
            for name in made.into_iter().chain(in_patterns(line).map(str::to_owned)) {
                let is_taken = Value::named(&name).is_some();
                let new = if is_taken { format!("{name}_") } else { name.clone() };
                self.own.insert(name, new);
            }
            if let Some(block) = &line.block {
                self.learn(block);
            }
        }
    }

    fn variable(&mut self, name: &str) -> Option<String> {
        if let Some(own) = self.own.get(name) {
            return Some(own.clone());
        }
        if name.bytes().all(|byte| byte.is_ascii_digit()) {
            return Some(name.to_owned());
        }
        if name == "invalid_referer" {
            return Some(name.to_owned());
        }
        if let Some(at) = PORTS.iter().position(|(known, ..)| *known == name) {
            self.ports[at] = true;
            return Some(name.to_owned());
        }
        own_name(name)
    }

    /// Puts our names into a text. `or` stands for what nobody knows here, otherwise that is a problem.
    fn fill_or(&mut self, from: &Word, or: Option<&str>) -> Word {
        let is_name = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-.?".contains(&byte));
        let (mut out, mut rest) = (String::new(), &*from.text);
        while let Some(at) = rest.find(['$', '{']) {
            out.push_str(&rest[..at]);
            let after = &rest[at + 1..];
            if rest.as_bytes()[at] == b'{' {
                // Only a brace, and it has to stay one.
                let is_like_ours = after.split_once('}').is_some_and(|(name, _)| is_name(name));
                out.push_str(if is_like_ours { "\\{" } else { "{" });
                rest = after;
                continue;
            }
            let (name, after) = after.strip_prefix('{').and_then(|inner| inner.split_once('}')).unwrap_or_else(|| {
                let is_group = after.starts_with(|c: char| c.is_ascii_digit());
                let end = after.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(after.len());
                after.split_at(if is_group { 1 } else { end })
            });
            rest = after;
            if name.is_empty() {
                out.push('$');
            } else if let Some(own) = self.variable(name) {
                out.push_str(&format!("{{{own}}}"));
            } else if let Some(or) = or.or(["otel_", "p8s_", "jwt_payload"].iter().any(|start| name.starts_with(start)).then_some("")) {
                out.push_str(or);
                self.note(from.at, format!("jetgate has no value for ${name}, \"{or}\" stands there now"));
            } else if let Some((text, fix)) = oidc::instead(name) {
                self.wrong(from.at, text, fix);
            } else {
                let known = pairs(VARIABLES).map(|(name, _)| name).chain(sorted(&self.own));
                // Within a longer text only the name is marked, not the whole of it.
                let shift = from.text.find(&format!("${name}")).filter(|_| !from.quoted || from.at.length as usize == from.text.len() + 2);
                let at = shift.map_or(from.at, |shift| At {
                    column: from.at.column + shift as u32 + u32::from(from.quoted),
                    length: name.len() as u32 + 1,
                    ..from.at
                });
                let fix = match nearest(name, known) {
                    Some(near) if shift.is_some() => Fix::Here(format!("${near}")),
                    Some(near) => Fix::Do(format!("Write ${near} instead of ${name}.")),
                    None => Fix::Skip,
                };
                self.wrong(at, format!("jetgate has no value ${name}"), fix);
            }
        }
        out.push_str(rest);
        Word { text: out.replace("{?}{query}", "{?query}"), at: from.at, quoted: from.quoted, comma: false }
    }

    fn fill(&mut self, from: &Word) -> Word {
        self.fill_or(from, None)
    }

    fn fills(&mut self, from: &[Word]) -> Vec<Word> {
        from.iter().map(|word| self.fill(word)).collect()
    }

    /// Groups whose names mean something else here get new names.
    fn regex(&self, from: &Word) -> Word {
        let mut text = from.text.clone();
        for (name, new) in self.own.iter().filter(|(name, new)| name != new) {
            let new = self.changed.get(name).map_or(new.clone(), |own| format!("{own}_set"));
            for start in ["(?<", "(?P<"] {
                text = text.replace(&format!("{start}{name}>"), &format!("{start}{new}>"));
            }
        }
        Word { text, at: from.at, quoted: from.quoted, comma: false }
    }

    // The server.

    fn main(&mut self, line: &Line, out: &mut Vec<Line>) {
        if matches!(line.name(), "daemon" | "error_log") && line.block.is_some() {
            let text = format!("\"{}\" takes a line. The settings inside the block cannot be read here", line.name());
            let fix = "End the line with a semicolon and put the other settings outside the braces.";
            self.wrong(line.at(), text, Fix::Do(fix.to_owned()));
            return;
        }
        if line.name() == "daemon" {
            if self.has_daemon {
                let text = "a second \"daemon\" prevents the configuration from loading";
                let fix = "Remove this second \"daemon\" through its semicolon. For a foreground process keep \"daemon off;\".";
                self.wrong(line.at(), text, Fix::Do(fix.to_owned()));
                return;
            }
            self.has_daemon = true;
        }
        match (line.name(), line.words.get(1)) {
            ("user", Some(_)) => out.push(make(line, "user", line.words[1..].to_vec())),
            ("worker_processes", Some(number)) if number.text != "auto" => out.push(make(line, "workers", vec![number.clone()])),
            ("worker_processes", _) => {}
            ("pid", Some(_)) => out.push(make(line, "pid-file", line.words[1..].to_vec())),
            ("worker_shutdown_timeout", Some(_)) => out.push(make(line, "finish-within", line.words[1..].to_vec())),
            ("daemon", Some(word)) if line.words.len() == 2 && word.text.eq_ignore_ascii_case("on") => self.note(line.at(), STAYS),
            ("daemon", Some(word)) if line.words.len() == 2 && word.text.eq_ignore_ascii_case("off") => {}
            ("daemon", _) => {
                let text = "\"daemon\" takes one value, on or off. With off the server stays in the foreground";
                let (at, fix) = main_value(line, "off");
                self.wrong(at, text, fix);
            }
            ("error_log", Some(_)) => {
                if let Some(problem) = log_level(line) {
                    self.problems.push(problem);
                    return;
                }
                let text = "in the background, jetgate writes messages to the first file named by \"error_log\" outside any block. \
                            Only the destination applies here. jetgate decides which messages to write and how to format them. \
                            A path given with -g at startup takes precedence. To change it, start the server with the new path. \
                            For a path set in the configuration, edit the line and reload";
                self.note(line.at(), text);
            }
            ("error_log", _) => {
                let (at, fix) = main_value(line, "stderr");
                self.wrong(at, LOG_DESTINATION, fix);
            }
            _ => self.other(line),
        }
    }

    /// A line that has no translation: is it needed?
    /// The address that connections to an application come from.
    fn bind(&mut self, line: &Line) -> Option<Line> {
        let first = line.words.get(1)?;
        if let Some(more) = line.words.get(2) {
            let text = "nginx uses the address of the visitor here, and the network has to lead each answer back to this machine. jetgate \
                        goes out with addresses of its own";
            let what = format!(
                "Take \"{}\" out and name an address of this machine. The application learns who the visitor is from X-Forwarded-For.",
                more.text
            );
            self.wrong(more.at, text, Fix::Do(what));
            return None;
        }
        let port = first.text.parse::<SocketAddr>().map(|address| address.ip().to_string()).ok();
        let port = port.or_else(|| first.text.rsplit_once(':').filter(|(_, port)| port.starts_with('$')).map(|(ip, _)| ip.to_owned()));
        if let Some(ip) = port {
            let text =
                "with a port of its own, only one connection at a time can go to an application, so jetgate leaves the port to the system";
            self.wrong(first.at, text, Fix::Line(format!("{} {ip};", line.name())));
            return None;
        }
        Some(make(line, "app-from", vec![self.fill(first)]))
    }

    fn other(&mut self, line: &Line) {
        let name = line.name();
        match fate(name) {
            // The line `app` says it.
            Fate::NotNeeded if name == "proxy_http_version" && line.words.get(1).is_some_and(asks_http2) => {}
            Fate::NotNeeded => {
                let mut sizes = line.words.iter().skip(1).filter_map(|word| load::size(&word.text));
                let most = sizes.next().zip(sizes.next()).map_or(0, |(count, size)| count.saturating_mul(size));
                let text = if name == "large_client_header_buffers" && most > REQUEST_HEAD as u64 {
                    format!("the headers of a request may have {} KB here, all of them together", REQUEST_HEAD >> 10)
                } else {
                    format!("\"{name}\" is not needed")
                };
                self.note(line.at(), text);
            }
            Fate::Counted => {
                self.note(line.at(), format!("\"{name}\" is left out: the numbers of the server are where a line \"metrics\" stands"))
            }
            Fate::Missing(why) => {
                self.wrong(line.at(), format!("jetgate cannot do \"{name}\" yet: {why}"), without(line, INSTEAD));
            }
            Fate::Unknown => {
                let known = [NOT_NEEDED, TRANSLATED, MAIN].into_iter().flat_map(str::split_ascii_whitespace);
                let fix = nearest(name, known).map_or_else(|| without(line, INSTEAD), |near| Fix::Here(near.to_owned()));
                self.wrong(line.at(), format!("jetgate does not know the line \"{name}\""), fix);
            }
        }
    }

    fn http(&mut self, lines: &'a [Line], out: &mut Vec<Line>) {
        let level = Level { up: None, lines };
        let found = names_that_are_set(lines, true);
        for name in names_that_are_set(lines, false).into_iter().chain(found).filter(|name| self.of_maps.contains(*name)) {
            if self.changed.contains_key(name) {
                continue;
            }
            let table = self.free_table(name);
            self.own.insert(name.to_owned(), format!("{table}_here"));
            self.changed.insert(name.to_owned(), table);
        }
        for line in lines {
            let before = out.len();
            match line.name() {
                "upstream" => self.upstream(line, out),
                "map" => self.map(line, out),
                "charset_map" => self.charset_map(line),
                "oidc_provider" => self.provider(line),
                "geo" => self.geo(line, out),
                "split_clients" => self.shares(line, out),
                "log_format" => {
                    let Some(name) = line.words.get(1).filter(|name| name.text != "combined") else { continue };
                    let mut texts = line.words.iter().skip(2).peekable();
                    let escape = texts.next_if(|word| word.text.starts_with("escape="));
                    let parts: Vec<_> = texts.map(|word| self.fill_or(word, Some("-")).text).collect();
                    let mut format = vec![name.clone(), word(name, parts.concat())];
                    if let Some(escape) = escape {
                        if escape.text == "escape=none" {
                            self.note(escape.at, "jetgate escapes special characters to keep each request on one line");
                        } else {
                            format.push(escape.clone());
                        }
                    }
                    out.push(make(line, "log-format", format));
                }
                "proxy_cache_path" | "fastcgi_cache_path" | "uwsgi_cache_path" | "scgi_cache_path" => {
                    let Some(name) = option(line, "keys_zone").and_then(|zone| zone.split(':').next()) else { continue };
                    let [first, folder, ..] = &*line.words else { continue };
                    let wanted = option(line, "max_size").filter(|text| crate::load::size(text).is_some());
                    let (wanted, bytes) = (wanted.unwrap_or("10GB"), wanted.and_then(crate::load::size).unwrap_or(u64::MAX).min(256 << 20));
                    let text = if bytes.is_multiple_of(1 << 20) { format!("{}MB", bytes >> 20) } else { bytes.to_string() };
                    // nginx deletes files in its folder that it does not know.
                    let own = format!("{}-jetgate", folder.text.trim_end_matches('/'));
                    self.note(line.at(), format!("the cache \"{name}\" has a folder of its own here, {own}, with up to {wanted}"));
                    let mut words = vec![word(first, name), word(first, text), word(first, "disk"), word(folder, own), word(first, wanted)];
                    if let Some(idle) = option(line, "inactive") {
                        words.extend([word(first, "idle"), word(first, idle)]);
                    }
                    out.push(make(line, "cache-store", words));
                }
                // One folder is enough, because the files in it have no names.
                "proxy_temp_path" | "fastcgi_temp_path" | "uwsgi_temp_path" | "scgi_temp_path" | "client_body_temp_path" => {
                    if let Some(folder) = line.words.get(1).filter(|_| out.iter().all(|line| line.name() != "temporary-files")) {
                        out.push(make(line, "temporary-files", vec![folder.clone()]));
                    }
                }
                "acme_issuer" => {
                    let inner =
                        |name: &str| line.block.iter().flatten().find(|line| line.name() == name).and_then(|line| line.words.get(1));
                    if let Some(url) = inner("uri").filter(|url| !url.text.contains("acme-v02.api.letsencrypt.org")) {
                        let mut words = vec![url.clone()];
                        words.extend(inner("contact").map(|email| word(email, email.text.trim_start_matches("mailto:"))));
                        out.push(make(line, "certificates", words));
                    }
                }
                "acme_client" => {
                    let Some(url) = line.words.iter().find(|word| word.text.starts_with("http")) else { continue };
                    let is_usual = url.text.contains("acme-v02.api.letsencrypt.org");
                    let email = option(line, "email");
                    if !is_usual || email.is_some() {
                        let mut words = vec![word(url, if is_usual { "letsencrypt" } else { &url.text })];
                        words.extend(email.map(|email| word(url, email.trim_start_matches("mailto:"))));
                        let new = make(line, "certificates", words);
                        if !out.iter().any(|line| line.name() == "certificates") {
                            out.push(new);
                        }
                    }
                }
                "resolver" => {
                    let is_address = |word: &&Word| !word.text.contains('=') && word.text != "off";
                    out.push(make(line, "dns", line.words[1..].iter().filter(is_address).cloned().collect()));
                }
                _ => {}
            }
            Self::keep_remarks(line, before, out);
        }
        // Requests were not checked before, or only those of some sites, which say so themselves. The first step shows what would be
        // refused, and refuses nothing.
        if level.one("modsecurity").is_none() {
            let at = Word { at: lines.first().map(Line::at).unwrap_or_default(), ..Word::default() };
            out.push(Line {
                words: vec![word(&at, "rules"), word(&at, "watch")],
                block: None,
                remarks: vec![
                    "nginx did not check requests here. Now everything is checked, and what looks like an attack is".to_owned(),
                    "written to the log but still let through. When the log is clean, take this line out.".to_owned(),
                ],
            });
        }
        self.settings(&level, &Reach::Site, out);
        self.servers(&level, out);
    }

    /// Remarks go to the first line that came out of theirs.
    fn keep_remarks(from: &Line, before: usize, out: &mut [Line]) {
        if let Some(first) = out.get_mut(before) {
            first.remarks.splice(0..0, from.remarks.iter().cloned());
        }
    }

    fn upstream(&mut self, line: &Line, out: &mut Vec<Line>) {
        let Some(name) = line.words.get(1) else { return };
        let all = || line.block.iter().flatten();
        let has_zone = all().any(|line| line.name() == "zone");
        let has_limit = all().any(|line| line.name() == "server" && option(line, "max_conns").is_some_and(|most| most != "0"));
        let mut lines = Vec::new();
        for line in all() {
            let before = lines.len();
            let first = line.words.get(1);
            match (line.name(), first) {
                ("server", Some(address)) => {
                    let has_port = address.text.starts_with("unix:")
                        || address.text.rsplit_once(':').is_some_and(|(_, port)| port.parse::<u16>().is_ok());
                    let mut words = vec![word(address, if has_port { address.text.clone() } else { format!("{}:80", address.text) })];
                    for option in &line.words[2..] {
                        match option.text.split_once('=') {
                            Some(("weight", weight)) => words.extend([word(option, "weight"), word(option, weight)]),
                            Some(("max_fails", number)) => words.extend([word(option, "failures"), word(option, number)]),
                            Some(("fail_timeout", time)) => words.extend([word(option, "pause"), word(option, time)]),
                            None if matches!(&*option.text, "backup" | "down") => words.push(option.clone()),
                            Some(("max_conns", "0")) => {}
                            Some(("max_conns", most)) => {
                                words.extend([word(option, "limit"), word(option, most)]);
                                if !has_zone {
                                    let text = "this limit holds for all workers together. Without \"zone\", each worker of nginx counts for itself";
                                    self.note(option.at, text);
                                }
                            }
                            // What the cookie of nginx says about this server. Ours needs no name for it.
                            Some(("route" | "sid", _)) => {}
                            None if option.text == "drain" => {
                                let text =
                                    "only visitors who are here already go to this address. That is not a setting here, but a command";
                                let fix = format!("Take \"drain\" out, and write while jetgate runs: jetgate pause {}", words[0].text);
                                self.wrong(option.at, text, Fix::Do(fix));
                            }
                            Some(("slow_start", time)) if load::time(time).is_none_or(|time| time.is_zero()) => {}
                            Some(("slow_start", time)) => words.extend([word(option, "slow-start"), word(option, time)]),
                            Some(("service", _)) => {
                                self.note(option.at, format!("\"{}\" has no meaning here yet", option.text));
                            }
                            // Names are looked up again by themselves.
                            _ if option.text == "resolve" => {}
                            _ => {
                                let text = format!("jetgate has nothing like \"{}\" for an address", option.text);
                                self.wrong(option.at, text, Fix::Here(String::new()));
                            }
                        }
                    }
                    lines.push(Line { words, ..Line::default() });
                }
                ("least_conn", _) => lines.push(make(line, "pick", vec![word(&line.words[0], "least-busy")])),
                ("least_time", what) => {
                    if what.is_some_and(|what| what.text == "last_byte") {
                        self.note(line.at(), "what counts here is how long an application takes to begin its answer, not to end it");
                    }
                    lines.push(make(line, "pick", vec![word(&line.words[0], "fastest")]));
                }
                ("ip_hash", _) => lines.push(make(line, "pick", vec![word(&line.words[0], "by"), word(&line.words[0], "{client}")])),
                ("hash", Some(key)) => {
                    let key = self.fill(key);
                    lines.push(make(line, "pick", vec![word(&key, "by"), key]));
                }
                ("random", _) => lines.push(make(line, "pick", vec![word(&line.words[0], "random")])),
                ("keepalive", Some(number)) => lines.push(make(line, "keep", vec![number.clone()])),
                ("queue", _) if has_limit => {
                    // nginx waits for a minute if nobody says how long.
                    let time = word(&line.words[0], option(line, "timeout").unwrap_or("60s"));
                    lines.push(make(line, "queue", line.words.iter().skip(1).take(1).cloned().chain([time]).collect()));
                }
                ("queue", _) => {
                    self.note(line.at(), "\"queue\" is not needed: no server here has \"max_conns\", so no request has to wait for one");
                }
                ("sticky", Some(kind)) => lines.extend(self.sticky(line, kind, &name.text)),
                // The cookie never tells the address.
                ("sticky_secret", _) => {}
                ("sticky_strict", Some(word)) if word.text == "off" => {}
                ("sticky_strict" | "feedback" | "backup_switch", _) => {
                    self.wrong(line.at(), format!("jetgate cannot do \"{}\" yet", line.name()), Fix::Skip);
                }
                (
                    "zone" | "keepalive_timeout" | "keepalive_requests" | "keepalive_time" | "resolver" | "resolver_timeout" | "server",
                    _,
                ) => {}
                _ => self.other(line),
            }
            Self::keep_remarks(line, before, &mut lines);
        }
        if let Some((check, around)) = self.checks.get(&name.text).copied() {
            lines.push(self.check(check, around));
        }
        out.push(Line { block: Some(lines), ..make(line, "group", vec![name.clone()]) });
    }

    /// `health_check` stands where the group is used, and here it belongs to the group itself.
    fn check(&mut self, line: &Line, around: &[Line]) -> Line {
        let first = &line.words[0];
        let find = |name: &str| option(line, name);
        let mut words = Vec::new();
        // In FastCGI, a connection has to be enough.
        let is_grpc = find("type") == Some("grpc");
        let is_http = !is_grpc && around.iter().any(|line| line.name() == "proxy_pass");
        if is_http {
            words.push(word(first, find("uri").unwrap_or("/")));
        } else if is_grpc {
            words.push(word(first, "grpc"));
            words.extend(find("grpc_service").map(|name| word(first, name)));
            words.extend(find("grpc_status").into_iter().flat_map(|status| ["status", status]).map(|text| word(first, text)));
        }
        for (own, theirs, usual) in [("every", "interval", "5s"), ("fails", "fails", "1"), ("passes", "passes", "1")] {
            words.extend([word(first, own), word(first, find(theirs).unwrap_or(usual))]);
        }
        let header = if is_grpc { "grpc_set_header" } else { "proxy_set_header" };
        let host = around
            .iter()
            .find(|line| line.name() == header && line.words.get(1).is_some_and(|name| name.text.eq_ignore_ascii_case("Host")));
        if let Some(name) = host.and_then(|line| line.words.get(2)).filter(|name| (is_http || is_grpc) && !name.text.contains('$')) {
            words.extend([word(first, "host"), name.clone()]);
        }
        for more in &line.words[1..] {
            match more.text.split_once('=').map_or(&*more.text, |(name, _)| name) {
                "interval" | "fails" | "passes" | "uri" | "match" | "jitter" | "keepalive_time" => {}
                "type" | "grpc_service" | "grpc_status" if is_grpc => {}
                "mandatory" | "persistent" => {
                    self.note(more.at, format!("\"{}\" is not needed: the first check decides at once", more.text));
                }
                _ => self.wrong(more.at, format!("jetgate cannot do \"{}\" in a check", more.text), Fix::Here(String::new())),
            }
        }
        let wanted = find("match").and_then(|name| self.matches.get(name).copied());
        for wanted in wanted.iter().flat_map(|line| line.block.iter().flatten()) {
            if wanted.name() != "status" || !is_http {
                self.note(wanted.at(), format!("a check looks at the status only, and not at \"{}\"", wanted.name()));
                continue;
            }
            let given = || wanted.words[1..].iter().filter_map(|word| load::statuses(&word.text));
            let is_not = wanted.words.get(1).is_some_and(|word| word.text == "!");
            let is_good = |status: u16| given().any(|(first, last)| (first..=last).contains(&status)) != is_not;
            words.push(word(first, "status"));
            let mut status = 100;
            while let Some(from) = (status..600).find(|&status| is_good(status)) {
                status = (from..600).find(|&status| !is_good(status)).unwrap_or(600);
                words.push(word(first, if status == from + 1 { from.to_string() } else { format!("{from}-{}", status - 1) }));
            }
        }
        make(line, "check", words)
    }

    /// `map {name} from VALUE {`
    fn map_head(&mut self, line: &Line, name: &Word, from: Word, more: &[&str], lines: Vec<Line>) -> Line {
        let plain = name.text.trim_start_matches('$');
        let own = self.changed.get(plain).or_else(|| self.own.get(plain)).cloned().unwrap_or_default();
        let mut words = vec![word(name, format!("{{{own}}}")), word(name, "from"), from];
        words.extend(more.iter().map(|text| word(name, *text)));
        Line { block: Some(lines), ..make(line, "map", words) }
    }

    /// A name for the table of a value that is changed, so that nobody has the names made of it already.
    fn free_table(&self, name: &str) -> String {
        const ENDS: [&str; 3] = ["", "_here", "_set"];
        let own = &self.own[name];
        let is_free = |table: &str| {
            ENDS.iter().map(|end| format!("{table}{end}")).filter(|made| made != own).all(|made| {
                let is_made = self.changed.values().any(|other| made.strip_prefix(&**other).is_some_and(|end| ENDS.contains(&end)));
                !is_made && !self.own.iter().any(|(theirs, new)| *theirs == made || *new == made)
            })
        };
        let more = (2..).map(|number| format!("{own}_{number}"));
        std::iter::once(own.clone()).chain(more).find(|table| is_free(table)).unwrap_or_default()
    }

    /// A `set` counts only for requests that come past it. All others get the value of the table.
    fn or_set(&self, line: &Line) -> Vec<Line> {
        let Some((name, plain)) = line.words.last().and_then(|name| Some((name, name.text.strip_prefix('$')?))) else { return Vec::new() };
        let Some(own) = self.changed.get(plain) else { return Vec::new() };
        let one = |key: &str, end: &str| Line { words: vec![word(name, key), word(name, format!("{{{own}{end}}}"))], ..Line::default() };
        let words = [format!("{{{own}_here}}"), "from".to_owned(), format!("{{defined.{own}_set}}")].map(|text| word(name, text));
        vec![Line { block: Some(vec![one("yes", "_set"), one("else", "")]), ..make(line, "map", words.to_vec()) }]
    }

    fn map(&mut self, line: &Line, out: &mut Vec<Line>) {
        let (Some(from), Some(name), Some(block)) = (line.words.get(1), line.words.get(2), &line.block) else { return };
        let from = self.fill(from);
        let has_names = block.iter().any(|line| line.name() == "hostnames");
        let mut lines = Vec::new();
        for line in block {
            let (Some(first), Some(to)) = (line.words.first(), line.words.get(1)) else { continue };
            let to = self.fill(to);
            let key = &*first.text;
            let is_else = key == "default" && !first.quoted;
            let mut texts = match key.strip_prefix('~') {
                _ if is_else => vec!["else".to_owned()],
                Some(_) => vec![self.regex(first).text],
                None => vec![key.strip_prefix('\\').unwrap_or(key).to_owned()],
            };
            if let Some(name) = key.strip_prefix('.').filter(|_| has_names) {
                texts = vec![name.to_owned(), format!("*.{name}")];
            }
            let before = lines.len();
            for text in texts {
                let is_word = !is_else && !key.starts_with('~') && (matches!(&*text, "else" | "default") || text.starts_with(['~', '=']));
                lines.push(Line { words: vec![Word { quoted: is_word, ..word(first, text) }, to.clone()], ..Line::default() });
            }
            Self::keep_remarks(line, before, &mut lines);
        }
        let new = self.map_head(line, name, from, &[], lines);
        out.push(new);
        out.extend(self.or_set(line));
    }

    fn geo(&mut self, line: &Line, out: &mut Vec<Line>) {
        let (Some(name), Some(block)) = (line.words.last(), &line.block) else { return };
        let from = if line.words.len() > 2 { self.fill(&line.words[1]) } else { word(name, "{client}") };
        let mut lines = Vec::new();
        for line in block {
            match (line.name(), line.words.get(1)) {
                ("ranges" | "proxy" | "proxy_recursive" | "delete", _) => {
                    self.wrong(line.at(), format!("jetgate cannot do \"{}\" in \"geo\" yet", line.name()), Fix::Skip);
                }
                (key, Some(to)) => {
                    let key = word(&line.words[0], if key == "default" { "else" } else { key });
                    lines.push(Line { words: vec![key, to.clone()], ..Line::default() });
                }
                _ => {}
            }
        }
        let new = self.map_head(line, name, from, &["by", "address"], lines);
        out.push(new);
        out.extend(self.or_set(line));
    }

    fn shares(&mut self, line: &Line, out: &mut Vec<Line>) {
        let (Some(from), Some(name), Some(block)) = (line.words.get(1), line.words.get(2), &line.block) else { return };
        let from = self.fill(from);
        let lines = block.iter().filter(|line| line.words.len() > 1).map(|line| {
            let share = if line.name() == "*" { "else" } else { line.name() };
            Line { words: vec![word(&line.words[0], share), line.words[1].clone()], ..Line::default() }
        });
        let lines = lines.collect();
        let new = self.map_head(line, name, from, &["by", "share"], lines);
        out.push(new);
        out.extend(self.or_set(line));
    }
}

/// The groups with a name in the patterns of a line.
fn in_patterns(line: &Line) -> impl Iterator<Item = &str> {
    line.words.iter().flat_map(|word| {
        let parts = word.text.split("(?").skip(1);
        parts.filter_map(|part| {
            let part = part.strip_prefix('P').unwrap_or(part).strip_prefix('<')?;
            part.split_once('>').map(|(name, _)| name).filter(|name| !name.starts_with(['=', '!']))
        })
    })
}

/// What `set` and the others fill in for a request, and with `by_patterns` what a pattern finds.
fn names_that_are_set(lines: &[Line], by_patterns: bool) -> Vec<&str> {
    let mut names = Vec::new();
    for line in lines {
        if by_patterns {
            names.extend(in_patterns(line));
        } else if matches!(line.name(), "set" | "auth_request_set") {
            names.extend(line.words.get(1).and_then(|word| word.text.strip_prefix('$')));
        }
        names.extend(names_that_are_set(line.block.as_deref().unwrap_or_default(), by_patterns));
    }
    names
}

/// The next line has begun already, so the one with this word should have ended.
fn no_semicolon(sources: &Sources, last: &Word) -> Problem {
    let line = sources.line(last.at);
    let own = line.get(last.at.column as usize..).and_then(|rest| rest.get(..last.at.length as usize)).unwrap_or(&last.text);
    Problem::new(last.at, "a semicolon is missing at the end of this line", Fix::Here(format!("{own};")))
}

/// Whether nginx has a line of this name.
fn is_a_line(name: &str) -> bool {
    is_in(TRANSLATED, name)
        || family(name).is_some_and(|(_, rest)| matches!(rest, "pass" | "set_header" | "read_timeout"))
        || !matches!(fate(name), Fate::Unknown)
}

/// Says a single line of nginx in our language, for somebody who has written it into a file of ours.
pub fn in_our_words(line: &Line) -> Option<String> {
    // Caddy has a line "root" too, with a star.
    if !is_a_line(line.name()) || line.name() == "root" && line.words.len() != 2 {
        return None;
    }
    let mut translator = Translator::default();
    let lines = [line.clone()];
    translator.learn(&lines);
    let mut translator = Translator { own: std::mem::take(&mut translator.own), is_piece: true, ..Translator::default() };
    let level = Level { up: None, lines: &lines };
    let mut out = Vec::new();
    match line.name() {
        "location" => translator.locations(&level, &Reach::Site, &mut out),
        "server" => translator.servers(&level, &mut out),
        name => {
            translator.settings(&level, &Reach::Named, &mut out);
            translator.steps(&level, &mut out);
            if ANSWERS.contains(&name) || matches!(name, "root" | "alias" | "try_files") {
                translator.answer(&level, line, &Reach::Named, &mut out);
            }
        }
    }
    if !translator.problems.is_empty() {
        return None;
    }
    if out.is_empty() {
        return Some("(nothing: the server does this by itself)".to_owned());
    }
    let text = crate::tree::write(&out);
    let short: Vec<&str> = text.lines().filter(|line| !line.trim().is_empty() && line.trim() != "match like nginx").take(12).collect();
    Some(short.join("\n"))
}

/// Lines outside of `http` that say something here too.
const MAIN: &str = "
http stream user worker_processes pid worker_shutdown_timeout
";

/// Lines that have a translation, for suggestions.
const TRANSLATED: &str = "
access_log add_header add_header_inherit alias allow auth_basic auth_basic_user_file auth_request autoindex autoindex_exact_size
autoindex_format autoindex_localtime brotli charset client_max_body_size default_type deny error_page expires fastcgi_cache
fastcgi_pass scgi_pass memcached_pass uwsgi_pass geo grpc_pass grpc_read_timeout grpc_set_header gzip gzip_types health_check if
index internal keepalive_timeout limit_conn limit_conn_zone limit_except limit_rate limit_rate_after limit_req limit_req_zone
listen location log_format map proxy_cache proxy_cache_key proxy_cache_path proxy_cache_valid proxy_bind proxy_connect_timeout
proxy_cookie_domain proxy_cookie_flags proxy_cookie_path proxy_pass proxy_read_timeout proxy_redirect proxy_set_header
real_ip_header real_ip_recursive return rewrite root satisfy server server_name set set_real_ip_from ssl_certificate ssl_certificate_key
ssl_ecdh_curve ssl_password_file ssl_protocols try_files types underscores_in_headers upstream charset_map override_charset
source_charset slice
";

/// Times that both know under different names.
const TIMES: &[(&str, &str)] = &[
    ("client_header_timeout", "head"),
    ("client_body_timeout", "body"),
    ("keepalive_timeout", "idle"),
    ("send_timeout", "send"),
    ("connect_timeout", "connect"),
    ("read_timeout", "answer"),
];

impl Translator<'_> {
    // Settings.

    /// Everything on one level except its blocks, its steps and who answers.
    fn settings(&mut self, level: &Level, reach: &Reach, out: &mut Vec<Line>) {
        let mut done = HashSet::new();
        for line in level.lines {
            let before = out.len();
            self.setting(line, level, reach, &mut done, out);
            Self::keep_remarks(line, before, out);
        }
        // The mode also applies in a child that has no header directives of its own.
        if !done.contains("header")
            && let Some(mode) = level.one("add_header_inherit")
            && mode.words.get(1).is_some_and(|word| word.text == "off")
            && level.has_above(&["add_header"])
        {
            out.push(make(mode, "header", vec![word(&mode.words[0], "none")]));
        }
    }

    fn setting(&mut self, line: &Line, level: &Level, reach: &Reach, done: &mut HashSet<&'static str>, out: &mut Vec<Line>) {
        let name = line.name();
        let there = family(name);
        let Some(first) = line.words.get(1) else {
            match name {
                "internal" => out.push(make(line, "internal", Vec::new())),
                "types" => self.types(line, out),
                "server" | "events" | "stub_status" | "break" | "prometheus" | "health_check" => {}
                _ => self.other(line),
            }
            return;
        };
        let own = |text: &str| word(first, text);
        // Lines that belong together are written where the first of them stands.
        let mut once = |what: &'static str| done.insert(what);
        match name {
            // Read elsewhere.
            "server" | "location" | "listen" | "server_name" | "root" | "alias" | "try_files" | "stub_status" | "api" | "prometheus" => {}
            "set" | "if" | "rewrite" | "break" | "return" => {}
            // Both say which names of headers pass.
            "underscores_in_headers" | "ignore_invalid_headers" if once("underscores") => {
                let all_pass = |level: &Level| level.word("ignore_invalid_headers").is_some_and(|word| word.text == "off");
                let pass = |level: &Level| all_pass(level) || level.is_on("underscores_in_headers");
                if pass(level) || level.up.is_some_and(pass) {
                    out.push(make(line, "app-underscore", vec![own(if pass(level) { "on" } else { "off" })]));
                }
                if all_pass(level) {
                    let text = "headers with an underscore in their name pass, those with other signs such as a dot are still left out";
                    self.note(line.at(), text);
                }
            }
            "underscores_in_headers" | "ignore_invalid_headers" => {}
            "upstream" | "map" | "charset_map" | "geo" | "split_clients" | "log_format" | "limit_req_zone" | "limit_conn_zone"
            | "resolver" | "match" | "health_check" | "acme_client" => {}
            // Certificates come by themselves.
            "acme_issuer" | "acme_certificate" => {}
            "ssl_certificate"
            | "ssl_certificate_key"
            | "ssl_ecdh_curve"
            | "ssl_password_file"
            | "ssl_protocols"
            | "ssl_client_certificate"
            | "ssl_crl"
            | "ssl_verify_client"
            | "ssl_reject_handshake" => {}
            "internal" => out.push(make(line, "internal", Vec::new())),
            "index" if once("index") => {
                let words = level.here(&["index"]).into_iter().flat_map(|line| &line.words[1..]).map(|word| self.fill(word)).collect();
                out.push(make(line, "index", words));
            }
            "charset" | "source_charset" | "override_charset" if once("charset") => self.charset(level, line, out),
            "default_type" => out.push(make(line, "default-type", vec![first.clone()])),
            "autoindex" | "autoindex_format" if once("list") => {
                let how = match level.word("autoindex_format").map(|word| &*word.text) {
                    _ if level.word("autoindex").is_none_or(|word| &*word.text != "on") => "off",
                    Some("json") => "json",
                    None | Some("html") => "on",
                    Some(other) => {
                        self.note(line.at(), format!("what is in a folder is shown as a page or as JSON, and not as {other}"));
                        "on"
                    }
                };
                out.push(make(line, "list", vec![own(how)]));
            }
            "autoindex" | "autoindex_format" => {}
            "autoindex_exact_size" if &*first.text == "on" => {
                self.note(line.at(), "the page of a folder shows sizes in kB and MB, and \"list json\" has them in bytes");
            }
            "autoindex_localtime" if &*first.text == "on" => self.note(line.at(), "the times in the page of a folder are in UTC"),
            "autoindex_exact_size" | "autoindex_localtime" => {}
            "disable_symlinks" => {
                let how = match &*first.text {
                    "off" => "on",
                    "on" => "off",
                    _ => "same-owner",
                };
                let mut words = vec![own(how)];
                match line.words.get(2).and_then(|word| word.text.strip_prefix("from=")) {
                    _ if how == "on" => {}
                    Some("$document_root") => {}
                    Some(from) => words.extend([own("from"), self.fill(&own(from))]),
                    None => words.extend([own("from"), own("/")]),
                }
                out.push(make(line, "links", words));
            }
            "ssi" | "ssi_types" | "ssi_last_modified" if once("includes") => self.includes(level, line, out),
            "ssi" | "ssi_types" | "ssi_last_modified" => {}
            "dav_methods" | "dav_ext_methods" | "dav_access" | "create_full_put_path" | "min_delete_depth" => {
                if once("webdav") {
                    self.drive(level, line, reach, out);
                }
            }
            "sub_filter" | "sub_filter_once" | "sub_filter_types" | "sub_filter_last_modified" if once("replace") => {
                self.replacements(level, line, out);
            }
            "secure_link" | "secure_link_md5" if once("signed") => {
                let (Some(link), Some(text)) = (level.word("secure_link"), level.word("secure_link_md5")) else { return };
                let (signature, until) = link.text.split_once(',').map_or((&*link.text, None), |(link, until)| (link, Some(until)));
                let mut words = vec![self.fill(&word(link, signature))];
                if let Some(until) = until {
                    words.extend([own("until"), self.fill(&word(link, until))]);
                }
                // The steps of the file say what becomes of a wrong one.
                words.extend([own("of"), self.fill(text), own("md5"), own("pass")]);
                out.push(make(line, "signed", words));
            }
            "types" => self.types(line, out),
            "expires" => {
                let text = match &*first.text {
                    "max" => "never",
                    "epoch" => "always",
                    text if text.starts_with('@')
                        && let Some(time) = crate::load::time(&text[1..]).filter(|time| time.as_secs() < 86_400) =>
                    {
                        let (hour, minute, second) = (time.as_secs() / 3600, time.as_secs() / 60 % 60, time.as_secs() % 60);
                        let second = if second == 0 { String::new() } else { format!(":{second:02}") };
                        return out.push(make(line, "expires", vec![own("at"), own(&format!("{hour:02}:{minute:02}{second}"))]));
                    }
                    text if text == "modified" || text.contains(['@', '$']) => {
                        let text = "jetgate only takes a fixed time or a time of day after \"expires\" for now";
                        return self.wrong(line.at(), text, Fix::Line("expires 30d;".to_owned()));
                    }
                    text => text,
                };
                out.push(make(line, "expires", vec![own(text)]));
            }
            "add_header" | "add_header_inherit" if once("header") => self.headers(level, line, out),
            "error_page" if once("errors") => self.errors(level, line, out),
            "gzip" | "brotli" | "zstd" | "gzip_types" | "brotli_types" | "zstd_types" if once("compress") => {
                self.compress(level, line, out)
            }
            // Files that lie there compressed are always used.
            "gzip_static" | "brotli_static" | "zstd_static" => match line.words.get(1).map(|word| word.text.as_str()) {
                Some("always") => {
                    self.note(line.at(), "a compressed file is sent only if the file itself lies beside it, so unpack those without one")
                }
                Some("off") => self.note(
                    line.at(),
                    "jetgate still uses precompressed files. To ignore them all, write \"ready-made off\" in the converted file",
                ),
                _ => {}
            },
            "gunzip" => {}
            "limit_rate" | "limit_rate_after" if once("speed") => {
                let Some(rate) = level.word("limit_rate") else {
                    return self.note(line.at(), "it has an effect only together with limit_rate");
                };
                let is_off = rate.text == "0";
                let mut words = vec![own(&if is_off { "off".to_owned() } else { size(&rate.text) })];
                if let Some(after) = level.word("limit_rate_after").filter(|after| !is_off && after.text != "0") {
                    words.extend([own("after"), own(&size(&after.text))]);
                }
                out.push(make(line, "speed", words));
            }
            "limit_req_dry_run" | "limit_conn_dry_run" => {}
            "valid_referers" => self.referers(line, out),
            "allow" | "deny" if once("access") => out.extend(access(level)),
            "auth_oidc" if once("sign-in") => {
                if once("beside") {
                    self.beside_provider(level, line);
                }
                self.sign_in(level, line, out);
            }
            "oidc_provider" => {}
            "auth_basic" | "auth_basic_user_file" if once("login") => {
                if once("beside") {
                    self.beside_provider(level, line);
                }
                match (level.word("auth_basic").filter(|realm| realm.text != "off"), level.word("auth_basic_user_file")) {
                    (Some(realm), Some(file)) => {
                        let words = self.fills(&[file.clone(), realm.clone()]);
                        out.push(make(line, "login", words));
                    }
                    _ if level.has_above(&["auth_basic"]) && !Self::is_signed_in_here(level) => {
                        out.push(make(line, "login", vec![own("off")]))
                    }
                    _ => {}
                }
            }
            "auth_request" | "auth_request_set" if once("ask") => {
                let Some(path) = level.word("auth_request") else { return };
                if path.text == "off" {
                    return out.push(make(line, "ask", vec![own("off")]));
                }
                let mut sets = Vec::new();
                for line in level.list(&["auth_request_set"]) {
                    sets.extend(self.set(line));
                }
                let path = self.fill(path);
                out.push(Line { block: Some(sets).filter(|sets| !sets.is_empty()), ..make(line, "ask", vec![path]) });
            }
            "auth_jwt" | "auth_jwt_key_file" | "auth_jwt_key_request" | "auth_jwt_leeway" | "auth_jwt_require" | "auth_jwt_type"
                if once("token") =>
            {
                self.token(level, line, out);
            }
            "satisfy" => {
                if once("beside") {
                    self.beside_provider(level, line);
                }
                out.push(make(line, "need", vec![first.clone()]));
            }
            "mirror" | "mirror_request_body" if once("copy") => {
                if level.has_above(&["mirror"]) {
                    out.push(make(line, "copy", vec![own("off")]));
                }
                let has_body = level.one("mirror_request_body").is_none_or(|line| line.words.get(1).is_some_and(|word| word.text == "on"));
                for path in level.list(&["mirror"]).iter().filter_map(|line| line.words.get(1)).filter(|path| path.text != "off") {
                    let mut words = vec![self.fill(path)];
                    words.extend(["without", "body"].map(own).into_iter().filter(|_| !has_body));
                    out.push(make(line, "copy", words));
                }
            }
            "limit_except" => {
                let block = line.block.as_deref().unwrap_or_default();
                let inner = Level { up: None, lines: block };
                if let Some(line) = block.iter().find(|line| !matches!(line.name(), "allow" | "deny")) {
                    let text = format!("jetgate cannot do \"{}\" in \"limit_except\" yet", line.name());
                    self.wrong(line.at(), text, without(line, "allow and deny in this block"));
                }
                out.push(Line { block: Some(access(&inner)), ..make(line, "except", line.words[1..].to_vec()) });
            }
            "limit_req" | "limit_conn" if once("limits") => self.limits(level, line, out),
            "limit_req_status" | "limit_conn_status" if once("limit status") => out.push(make(line, "limit-status", vec![first.clone()])),
            "client_max_body_size" => {
                let most = if first.text == "0" { "unlimited".to_owned() } else { size(&first.text) };
                out.push(make(line, "upload", vec![own(&most)]));
            }
            "slice" => {
                let part = size(&first.text);
                let part = match load::size(&part) {
                    Some(0) => "off",
                    Some(bytes) if bytes < load::SMALLEST_PART => "64KB",
                    _ => &part,
                };
                out.push(make(line, "cache-parts", vec![own(part)]));
            }
            "modsecurity" | "modsecurity_rules_file" if once("rules") => self.rules(level, line, out),
            "modsecurity_rules" => {
                let fix =
                    Fix::Do("Write these rules into a file, and name it here: modsecurity_rules_file /etc/nginx/own.conf;".to_owned());
                self.wrong(line.at(), "jetgate reads rules only from files", fix);
            }
            "set_real_ip_from" | "real_ip_header" | "real_ip_recursive" if once("trust") => {
                let mut words: Vec<Word> = level.list(&["set_real_ip_from"]).iter().filter_map(|line| line.words.get(1).cloned()).collect();
                if words.is_empty() {
                    return;
                }
                // Whoever comes through a local socket has the address of this machine here.
                words.iter_mut().filter(|word| word.text == "unix:").for_each(|word| word.text = "127.0.0.1".to_owned());
                let header = level.word("real_ip_header").map_or("X-Real-IP", |word| &word.text);
                words.extend([own("from"), own(if header == "proxy_protocol" { "proxy" } else { header })]);
                // Without this line it takes the last address, also if that is one of those in front, and never looks at what stands before it.
                if header != "proxy_protocol" && level.word("real_ip_recursive").is_none_or(|word| word.text != "on") {
                    words.push(own("last"));
                }
                out.push(make(line, "trust", words));
            }
            "access_log" if once("logs") => self.logs(level, line, out),
            _ if TIMES.iter().any(|(known, _)| *known == name) => {
                let own_name = TIMES.iter().find(|(known, _)| *known == name).map_or("", |(_, own)| own);
                out.push(make(line, "timeout", vec![own(own_name), first.clone()]));
            }
            _ => match there {
                Some((family, rest)) => {
                    let key = |rest: &str| format!("{family}{rest}");
                    match rest {
                        "pass" | "param" => {}
                        "modifier1" | "modifier2" if family == "uwsgi_" => {}
                        "gzip_flag" if family == "memcached_" => {}
                        "set_header" if once("app-header") => self.app_headers(level, line, out),
                        "hide_header" | "pass_header" if once("hide") => {
                            let [hidden, shown] = [key("hide_header"), key("pass_header")];
                            if level.has_above(&[&hidden, &shown]) {
                                out.push(make(line, "hide", vec![own("none")]));
                            }
                            let names = |name: &str| level.list(&[name]).into_iter().filter_map(|line| line.words.get(1).cloned());
                            // The others are shown anyway.
                            let is_hidden = |name: &Word| crate::model::USUALLY_HIDDEN.contains(&&*name.text.to_ascii_lowercase());
                            let shown = names(&shown).filter(is_hidden).map(|name| word(&name, format!("-{}", name.text)));
                            let words: Vec<Word> = names(&hidden).chain(shown).collect();
                            if !words.is_empty() {
                                out.push(make(line, "hide", words));
                            }
                        }
                        "cookie_domain" | "cookie_path" | "cookie_flags" if once("app-cookie") => self.cookies(level, family, out),
                        "redirect" if once("app-redirect") => {
                            if level.has_above(&[name]) {
                                out.push(make(line, "app-redirect", vec![own("none")]));
                            }
                            for line in level.here(&[name]) {
                                let words = &line.words[1..];
                                match &*words[0].text {
                                    "default" => {}
                                    "off" => out.push(make(line, "app-redirect", vec![own("off")])),
                                    _ => {
                                        let mut own = self.fitting(&words[0], true);
                                        own.extend(self.fills(&words[1..]));
                                        out.push(make(line, "app-redirect", own));
                                    }
                                }
                            }
                        }
                        "next_upstream" | "next_upstream_tries" | "next_upstream_timeout" if once("retry") => {
                            let mut words = Vec::new();
                            let when = level.one(&key("next_upstream")).map_or(&[][..], |line| &line.words[1..]);
                            for word in when {
                                words.extend(
                                    match &*word.text {
                                        "error" => Some("failure"),
                                        "timeout" | "off" => Some(&*word.text),
                                        "non_idempotent" => Some("unsafe"),
                                        // Only memcached has it.
                                        "not_found" => Some("404"),
                                        text => text.strip_prefix("http_"),
                                    }
                                    .map(own),
                                );
                            }
                            if when.is_empty() {
                                words.extend(["failure", "timeout"].map(own));
                            }
                            for (rest, name) in [("next_upstream_tries", "tries"), ("next_upstream_timeout", "within")] {
                                if let Some(value) = level.word(&key(rest)).filter(|value| value.text != "0") {
                                    words.extend([own(name), value.clone()]);
                                }
                            }
                            if words.first().is_some_and(|word| word.text == "off") {
                                words.truncate(1);
                            }
                            out.push(make(line, "retry", words));
                        }
                        "bind" => out.extend(self.bind(line)),
                        "connect_timeout" => out.push(make(line, "timeout", vec![own("connect"), first.clone()])),
                        "send_timeout" => out.push(make(line, "timeout", vec![own("app-send"), first.clone()])),
                        "read_timeout" => out.push(make(line, "timeout", vec![own("answer"), first.clone()])),
                        "intercept_errors" => out.push(make(line, "errors-from-app", vec![first.clone()])),
                        "ignore_client_abort" => out.push(make(line, "app-finishes", vec![first.clone()])),
                        "request_buffering" => {
                            let most = if first.text == "off" { "off" } else { "unlimited" };
                            out.push(make(line, "buffer", ["requests", most].map(own).into()));
                        }
                        "buffering" | "max_temp_file_size" if once("buffer answers") => {
                            let is_off = level.word(&key("buffering")).is_some_and(|word| word.text == "off");
                            let most = match level.word(&key("max_temp_file_size")) {
                                _ if is_off => "off".to_owned(),
                                None => "1GB".to_owned(),
                                // Only in memory.
                                Some(word) if word.text == "0" => "1MB".to_owned(),
                                Some(word) => size(&word.text),
                            };
                            out.push(make(line, "buffer", ["answers", &most].map(own).into()));
                        }
                        // The other one of the two has said it.
                        "buffering" | "max_temp_file_size" => {}
                        "cache" | "cache_valid" if once("cache") => self.cache(level, line, family, out),
                        "cache_purge" if !is_key(line) => self.purge(level, line, out),
                        // That is what the block answers.
                        "cache_purge" => {}
                        "cache_key" => {
                            // The parts of a file have keys of their own.
                            let key = Word { text: first.text.replace("$slice_range", "").replace("${slice_range}", ""), ..first.clone() };
                            let key = self.fill(&key);
                            out.push(make(line, "cache-key", vec![key]));
                        }
                        "cache_bypass" | "no_cache" => {
                            let words = self.fills(&line.words[1..]);
                            out.push(make(line, if rest == "no_cache" { "cache-leave-out" } else { "cache-skip" }, words));
                        }
                        "cache_use_stale" => {
                            let words = line.words[1..].iter().filter_map(|word| {
                                let text = match &*word.text {
                                    "error" => "failure",
                                    "invalid_header" => return None,
                                    text => text.strip_prefix("http_").unwrap_or(text),
                                };
                                Some(own(text))
                            });
                            out.push(make(line, "cache-stale", words.collect()));
                        }
                        "cache_lock" => {
                            let time = level.word(&key("cache_lock_timeout")).map_or("5s", |word| &word.text);
                            out.push(make(line, "cache-together", vec![own(if first.text == "on" { time } else { "off" })]));
                        }
                        "cache_min_uses" => out.push(make(line, "cache-uses", vec![first.clone()])),
                        "cache_methods" if line.words[1..].iter().all(|word| matches!(&*word.text, "GET" | "HEAD")) => {}
                        "ignore_headers" => out.push(make(line, "cache-ignore", line.words[1..].to_vec())),
                        // See `php`.
                        "cache_path" | "keep_conn" => {}
                        "pass_request_body" if first.text == "on" || first.text == "off" && level.only_without_body(reach) => {}
                        "pass_request_headers" if first.text == "on" => {}
                        "ssl_verify" | "ssl_trusted_certificate" | "ssl_name" | "ssl_crl" if once("app-certificate") => {
                            let file = level.word(&key("ssl_trusted_certificate"));
                            let checked = level.is_on(&key("ssl_verify"));
                            let mut words = vec![if checked { file.cloned().unwrap_or_else(|| own("checked")) } else { own("any") }];
                            // Without a name, that of the address counts.
                            if let Some(name) = level.word(&key("ssl_name")).filter(|name| name.text != "$proxy_host") {
                                words.extend([own("as"), self.fill(name)]);
                            }
                            if let Some(lists) = level.word(&key("ssl_crl")).filter(|_| checked && file.is_some()) {
                                words.extend([own("revoked"), lists.clone()]);
                            }
                            out.push(make(line, "app-certificate", words));
                        }
                        "ssl_certificate" | "ssl_certificate_key" | "ssl_password_file" if !first.text.contains('$') => {
                            let (chain, own_key) = (level.word(&key("ssl_certificate")), level.word(&key("ssl_certificate_key")));
                            if once("app-client-certificate")
                                && let Some(chain) = chain.filter(|chain| !chain.text.contains('$'))
                            {
                                let files = [Some(chain), own_key].into_iter().flatten().cloned();
                                let files = files.chain(password(level.word(&key("ssl_password_file"))));
                                // Without a file nothing is shown.
                                let words = if chain.text.is_empty() { vec![own("off")] } else { files.collect() };
                                out.push(make(line, "app-client-certificate", words));
                            }
                        }
                        _ if is_done_with(rest) => {}
                        _ => self.other(line),
                    }
                }
                None if is_done_with(name) => {}
                None => self.other(line),
            },
        }
    }

    /// Standard types are known. Only what is new or different is worth a line.
    fn types(&mut self, line: &Line, out: &mut Vec<Line>) {
        let block = line.block.as_deref().unwrap_or_default();
        if block.is_empty() {
            return out.push(make(line, "type", vec![word(&line.words[0], "none")]));
        }
        for line in block {
            let is_same = |end: &Word| {
                let usual = types::known(&end.text.to_lowercase());
                usual.is_some_and(|usual| usual == line.name() || block.len() > 40)
            };
            let new: Vec<_> = line.words.iter().skip(1).filter(|end| !is_same(end)).cloned().collect();
            if !new.is_empty() {
                let mut words = vec![line.words[0].clone()];
                words.extend(new);
                out.push(make(line, "type", words));
            }
        }
    }

    /// Pages with includes. nginx looks for them in the answers of applications as well.
    fn includes(&mut self, level: &Level, first: &Line, out: &mut Vec<Line>) {
        let own = |text: &str| word(&first.words[0], text);
        if !level.is_on("ssi") {
            out.push(make(first, "includes", vec![own("off")]));
            return;
        }
        let mut words = vec![own("responses"), own("on")];
        let types = level.one("ssi_types").map_or(&[][..], |line| &line.words[1..]);
        if types.iter().any(|word| word.text == "*") {
            words.extend(["in", "*"].map(own));
        } else if types.iter().any(|word| word.text != "text/html") {
            words.extend(["in", "text/html"].map(own));
            words.extend(types.iter().filter(|word| word.text != "text/html").cloned());
        }
        out.push(make(first, "includes", words));
        if level.is_on("ssi_last_modified") {
            let text = "a page with includes has no Last-Modified, because it is no longer as old as its file";
            self.note(first.at(), text);
        }
    }

    /// What an application states counts here as it does with `override_charset on`, also without that line.
    fn charset(&mut self, level: &Level, line: &Line, out: &mut Vec<Line>) {
        let Some(to) = level.word("charset") else { return };
        let is_utf = |word: &Word| word.text.eq_ignore_ascii_case("utf-8");
        let from = level.word("source_charset").filter(|from| to.text != "off" && !from.text.eq_ignore_ascii_case(&to.text));
        let is_stated = is_utf(to) && level.word("override_charset").is_some_and(|word| word.text == "on");
        let mut words = vec![to.clone()];
        if let Some(from) = from {
            if !is_utf(to) {
                self.note(to.at, format!("texts leave as UTF-8, which every browser reads, and not as {}", to.text));
                words = vec![word(to, "utf-8")];
            }
            words.extend([word(from, "from"), from.clone()]);
        } else if is_stated {
            words.extend(["from", "utf-8"].map(|text| word(to, text)));
        }
        out.push(make(line, "charset", words));
    }

    /// jetgate has the tables of all encodings that browsers read.
    fn charset_map(&mut self, line: &Line) {
        for word in &line.words[1..] {
            if let Err((text, fix)) = encodings::check(&word.text) {
                return self.wrong(word.at, text, fix);
            }
        }
        self.note(line.at(), "\"charset_map\" is left out: jetgate knows these encodings by itself");
    }

    /// Files that can be changed over WebDAV.
    fn drive(&mut self, level: &Level, first: &Line, reach: &Reach, out: &mut Vec<Line>) {
        let own = |text: &str| word(&first.words[0], text);
        let lines = ["dav_methods", "dav_ext_methods"].iter().filter_map(|name| level.one(name));
        let methods = lines.flat_map(|line| &line.words[1..]).filter(|word| !matches!(&*word.text, "off" | "OPTIONS"));
        let mut words: Vec<Word> = methods.cloned().collect();
        if words.is_empty() {
            out.push(make(first, "webdav", vec![own("off")]));
            return;
        }
        let mut mode = 0o600;
        for said in level.one("dav_access").iter().flat_map(|line| &line.words[1..]) {
            let (who, may) = said.text.split_once(':').unwrap_or_default();
            let bits = u32::from(may.contains('r')) * 4 + u32::from(may.contains('w')) * 2;
            mode |= bits
                << if who == "user" {
                    6
                } else if who == "group" {
                    3
                } else {
                    0
                };
        }
        words.extend(["mode", &format!("{mode:o}")].map(own));
        if level.is_on("create_full_put_path") {
            words.push(own("parents"));
        }
        // It counts the names of the whole address, and this one those that lie in the folder.
        let around = if let Reach::Start(path) = reach { path.split('/').filter(|name| !name.is_empty()).count() } else { 0 };
        let least = level.word("min_delete_depth").and_then(|word| word.text.parse::<usize>().ok()).unwrap_or_default();
        let kept = least.saturating_sub(around + 1).min(u8::MAX.into());
        if kept > 0 {
            words.extend(["keep", &kept.to_string()].map(own));
        }
        out.push(make(first, "webdav", words));
        let is_asked = ["allow", "deny", "auth_basic", "auth_jwt", "auth_oidc", "auth_request", "secure_link", "internal"].iter();
        if is_asked.filter_map(|name| level.one(name)).next().is_none() {
            self.note(first.at(), "nobody is asked who they are, so whoever reaches this address can change the files");
        }
    }

    /// Texts that others take the place of.
    fn replacements(&mut self, level: &Level, first: &Line, out: &mut Vec<Line>) {
        if level.has_above(&["sub_filter"]) {
            out.push(make(first, "replace", vec![word(&first.words[0], "none")]));
        }
        let is_once = level.word("sub_filter_once").is_none_or(|word| word.text == "on");
        let types = level.one("sub_filter_types").map_or(&[][..], |line| &line.words[1..]);
        for line in level.list(&["sub_filter"]) {
            let [_, from, to] = &line.words[..] else { continue };
            let own = |text: &str| word(from, text);
            let mut words = self.fills(&[from.clone(), to.clone()]);
            words.extend(is_once.then(|| own("once")));
            if types.iter().any(|word| word.text == "*") {
                words.extend(["in", "*"].map(own));
            } else if !types.is_empty() {
                words.extend(["in", "text/html"].map(own));
                words.extend(types.iter().filter(|word| word.text != "text/html").cloned());
            }
            out.push(make(line, "replace", words));
        }
        if level.is_on("sub_filter_last_modified") {
            let text = "an answer whose text is changed has no Last-Modified, because it is no longer as old as its file";
            self.note(first.at(), text);
        }
    }

    fn headers(&mut self, level: &Level, first: &Line, out: &mut Vec<Line>) {
        if let Some(mode) = level.here(&["add_header_inherit"]).first().and_then(|line| line.words.get(1))
            && !matches!(&*mode.text, "on" | "off" | "merge")
        {
            self.wrong(mode.at, "add_header_inherit expects on, off or merge", Fix::Here("on".to_owned()));
            return;
        }
        // The mode itself is inherited. A local list comes first, followed by each parent that it includes.
        let mut lines = Vec::new();
        for at in level.all() {
            let mode = at.word("add_header_inherit").map_or("on", |word| &word.text);
            let here = at.here(&["add_header"]);
            if lines.is_empty() && here.is_empty() && mode != "off" {
                return;
            }
            let stop = mode == "off" || (mode == "on" && !here.is_empty());
            lines.extend(here);
            if stop {
                break;
            }
        }
        if level.has_above(&["add_header"]) {
            out.push(make(first, "header", vec![word(&first.words[0], "none")]));
        }
        for line in lines {
            let (Some(name), Some(value)) = (line.words.get(1), line.words.get(2)) else { continue };
            let small = name.text.to_ascii_lowercase();
            if value.text.is_empty() || small == "alt-svc" {
                continue;
            }
            // They stand beside those of the application. Only a second type for one text would be a mistake.
            let sign = if small == "content-type" { "" } else { "+" };
            let mut words = vec![word(name, format!("{sign}{}", name.text)), self.fill(value)];
            if line.words.get(3).is_none_or(|word| word.text != "always") {
                words.push(word(name, "ok"));
            }
            out.push(make(line, "header", words));
        }
    }

    fn errors(&mut self, level: &Level, first: &Line, out: &mut Vec<Line>) {
        if level.has_above(&["error_page"]) {
            out.push(make(first, "errors", vec![word(&first.words[0], "none")]));
        }
        // nginx uses the first matching page. Native errors lines replace earlier mappings for the same status.
        for line in level.here(&["error_page"]).into_iter().rev() {
            let Some((to, numbers)) = line.words[1..].split_last() else { continue };
            let mut words = Vec::new();
            for number in numbers {
                match number.text.strip_prefix('=') {
                    Some("") => words.extend([word(number, "as"), word(number, "page")]),
                    Some(new) => words.extend([word(number, "as"), word(number, new)]),
                    // Numbers that only exist inside nginx.
                    None if matches!(&*number.text, "495" | "496") => {
                        self.note(
                            number.at,
                            "a client without a valid certificate is refused while it connects, so it does not see this page",
                        );
                    }
                    None if matches!(&*number.text, "494" | "497" | "499") => {}
                    None => words.push(number.clone()),
                }
            }
            if words.first().is_some_and(|word| word.text != "as") {
                words.push(self.fill(to));
                out.push(make(line, "errors", words));
            }
        }
    }

    fn compress(&mut self, level: &Level, line: &Line, out: &mut Vec<Line>) {
        let kinds = ["gzip", "brotli", "zstd"];
        let here = Word { ..line.words[0].clone() };
        let switches = level.here(&kinds);
        let off = |line: &&Line| line.words.get(1).is_some_and(|word| word.text == "off");
        if !kinds.iter().any(|kind| level.is_on(kind)) {
            // Only if it is said. Texts are compressed anyway.
            if switches.iter().any(off) {
                out.push(make(line, "compress", vec![word(&here, "off")]));
            }
            return;
        }
        // An inner block can mix a switch of its own with one from the surrounding block.
        if let Some(local) = switches.iter().copied().find(off).or_else(|| switches.first().copied()) {
            let disabled: Vec<_> =
                kinds.iter().filter_map(|kind| level.one(kind)).filter(off).map(|l| format!("\"{} off\"", l.name())).collect();
            if !disabled.is_empty() {
                let disabled = disabled.join(" and ");
                let enabled = kinds.into_iter().filter(|kind| level.is_on(kind)).collect::<Vec<_>>().join(" ");
                self.note(
                    local.at(),
                    format!(
                        "jetgate offers all three compression methods here despite {disabled}. To compress with only the methods you turned on, \
                         write \"compress {enabled}\" in the converted file. Keep extra types on that line. \
                         To skip precompressed files too, add \"ready-made off\""
                    ),
                );
            }
        }
        let was_off = level.has_above(&kinds) && level.up.is_some_and(|up| !kinds.iter().any(|kind| up.is_on(kind)));
        let mut more: Vec<Word> = Vec::new();
        for line in ["gzip_types", "brotli_types", "zstd_types"].iter().filter_map(|name| level.one(name)) {
            let is_new = |word: &&Word| word.text != "*" && !types::is_text(word.text.as_bytes());
            for new in line.words[1..].iter().filter(is_new) {
                if !more.iter().any(|word| word.text == new.text) {
                    more.push(new.clone());
                }
            }
        }
        if !more.is_empty() {
            more.insert(0, word(&here, "types"));
            out.push(make(line, "compress", more));
        } else if was_off {
            out.push(make(line, "compress", vec![word(&here, "on")]));
        }
    }

    fn limits(&mut self, level: &Level, first: &Line, out: &mut Vec<Line>) {
        if level.is_on("limit_req_dry_run") || level.is_on("limit_conn_dry_run") {
            return self.note(first.at(), "these limits were only tried out, so they are left out");
        }
        if level.has_above(&["limit_req", "limit_conn"]) {
            out.push(make(first, "limit", vec![word(&first.words[0], "none")]));
        }
        let mut lines = level.list(&["limit_req"]);
        lines.extend(level.list(&["limit_conn"]));
        for line in lines {
            let is_rate = line.name() == "limit_req";
            let Some(name) = (if is_rate { option(line, "zone") } else { line.words.get(1).map(|word| &*word.text) }) else { continue };
            let Some(zone) = self.zones.get(name).copied() else {
                let near = nearest(name, sorted(&self.zones)).filter(|_| !is_rate);
                let new = match is_rate {
                    true => format!("limit_req_zone $binary_remote_addr zone={name}:10m rate=10r/s;"),
                    false => format!("limit_conn_zone $binary_remote_addr zone={name}:10m;"),
                };
                let fix = Fix::Add("above the servers".to_owned(), new);
                let fix =
                    near.map_or(fix, |near| Fix::Line(format!("limit_conn {near} {};", line.words.last().map_or("", |word| &word.text))));
                self.wrong(line.at(), format!("there is no zone \"{name}\", so nobody knows what is counted"), fix);
                continue;
            };
            let here = &line.words[0];
            let own = |text: &str| word(here, text);
            let mut words = if is_rate {
                vec![own(&option(zone, "rate").unwrap_or("1r/s").replace("r/", "/"))]
            } else {
                vec![own(line.words.get(2).map_or("1", |word| &word.text)), own("connections")]
            };
            words.extend([own("per"), self.fill(&zone.words[1])]);
            if is_rate {
                let burst: u32 = option(line, "burst").and_then(|text| text.parse().ok()).unwrap_or(0);
                let at_once = option(line, "delay").and_then(|text| text.parse().ok()).unwrap_or(0);
                let waiting = if line.words.iter().any(|word| word.text == "nodelay") { 0 } else { burst.saturating_sub(at_once) };
                words.extend([own("burst"), own(&burst.to_string())]);
                if waiting > 0 {
                    words.extend([own("wait"), own(&waiting.to_string())]);
                }
            }
            words.extend([own("as"), own(name)]);
            out.push(make(line, "limit", words));
        }
        if level.one("limit_req_status").or_else(|| level.one("limit_conn_status")).is_none()
            && !level.has_above(&["limit_req", "limit_conn"])
        {
            out.push(make(first, "limit-status", vec![word(&first.words[0], "503")]));
        }
    }

    fn rules(&mut self, level: &Level, line: &Line, out: &mut Vec<Line>) {
        if !level.is_on("modsecurity") {
            // Whoever writes "off" means it, also where no level around it says "on".
            if level.one("modsecurity").is_some() {
                out.push(make(line, "rules", vec![word(&line.words[0], "off")]));
            }
            return;
        }
        // Those of the levels around it come first.
        let mut files: Vec<Vec<Word>> = level
            .all()
            .map(|level| level.here(&["modsecurity_rules_file"]).iter().filter_map(|line| line.words.get(1).cloned()).collect())
            .collect();
        files.reverse();
        let files = files.concat();
        out.push(make(line, "rules", if files.is_empty() { vec![word(&line.words[0], "on")] } else { files }));
    }

    fn logs(&mut self, level: &Level, first: &Line, out: &mut Vec<Line>) {
        let mut lines = Vec::new();
        for line in level.here(&["access_log"]) {
            let file = &line.words[1];
            if file.text == "off" {
                lines = vec![make(line, "log", vec![word(file, "off")])];
                break;
            }
            if file.text.starts_with("syslog:") {
                self.note(line.at(), "logs go to files here, not to syslog");
                continue;
            }
            let mut words = vec![self.fill(file)];
            words.extend(line.words.get(2).filter(|word| !word.text.contains('=') && word.text != "combined").cloned());
            if let Some(condition) = line.words.iter().find(|word| word.text.starts_with("if=")) {
                let condition = Word { text: condition.text[3..].to_owned(), ..condition.clone() };
                words.extend([word(file, "if"), self.fill(&condition)]);
            }
            lines.push(make(line, "log", words));
        }
        let is_off = lines.first().and_then(|line| line.words.get(1)).is_some_and(|word| word.text == "off");
        if level.has_above(&["access_log"]) && !is_off {
            out.push(make(first, "log", vec![word(&first.words[0], "off")]));
        }
        out.extend(lines.into_iter().filter(|_| !is_off || level.has_above(&["access_log"])));
    }

    fn cache(&mut self, level: &Level, line: &Line, family: &str, out: &mut Vec<Line>) {
        let key = |rest: &str| format!("{family}{rest}");
        let Some(zone) = level.word(&key("cache")) else { return };
        if zone.text == "off" {
            return out.push(make(line, "cache", vec![word(zone, "off")]));
        }
        if zone.text.contains('$') {
            let fix = Fix::Here("NAME".to_owned());
            return self.wrong(zone.at, "jetgate has to know the name of the cache when it starts. Write the name itself", fix);
        }
        let mut words = vec![word(zone, "in"), word(zone, &zone.text)];
        for line in level.list(&[&key("cache_valid")]) {
            words.extend(line.words[1..].iter().cloned());
        }
        out.push(make(line, "cache", words));
        if self.has_purge && level.one(&key("cache_key")).is_none() {
            // Whoever wants to take a page out writes the key that nginx makes by itself.
            let usual = self.fill(&word(zone, "$scheme$proxy_host$request_uri"));
            out.push(make(line, "cache-key", vec![usual]));
        }
    }

    /// Who may take pages out of the cache: `on`, a method, or a condition, and the addresses behind `from`.
    fn purge(&mut self, level: &Level, line: &Line, out: &mut Vec<Line>) {
        let words = &line.words[1..];
        let Some(first) = words.first() else { return };
        let own = |text: &str| word(first, text);
        if first.text == "off" {
            return out.push(make(line, "cache-purge", vec![own("off")]));
        }
        if first.text.contains('$') {
            let mut all = vec![own("if")];
            all.extend(self.fills(words));
            return out.push(make(line, "cache-purge", all));
        }
        if !matches!(&*first.text, "on" | "PURGE") {
            let text = format!("jetgate takes pages out for the method PURGE, and not for {}", first.text);
            return self.wrong(first.at, text, Fix::Here("PURGE".to_owned()));
        }
        if let Some(all) = words.iter().find(|word| word.text == "purge_all") {
            let fix = Fix::Do("Leave it out, and ask with PURGE for the address /* to empty the cache of a site.".to_owned());
            return self.wrong(all.at, "jetgate takes out only what a request names", fix);
        }
        let addresses = words.iter().skip_while(|word| word.text != "from").skip(1);
        let mut all = vec![own("from")];
        all.extend(addresses.cloned());
        if all.len() == 1 {
            all.push(own("all"));
        }
        all.extend([own("or"), own(missing(level))]);
        out.push(make(line, "cache-purge", all));
    }

    /// Headers for the application. If all are there that every application gets, they need no line.
    fn app_headers(&mut self, level: &Level, first: &Line, out: &mut Vec<Line>) {
        // Each module inherits its own list, even when the other module has settings closer to the application.
        let lines = match level.list(&["proxy_pass", "grpc_pass"]).first().map(|line| line.name()) {
            Some("grpc_pass") => level.list(&["grpc_set_header"]),
            Some("proxy_pass") => level.list(&["proxy_set_header"]),
            _ => level.here(&SET_HEADERS),
        };
        let has = |name: &str| lines.iter().any(|line| line.words.get(1).is_some_and(|word| word.text.eq_ignore_ascii_case(name)));
        let here = &first.words[0];
        // Start with the native defaults only when the file also defines these headers.
        let is_ours = self.is_piece || ["Host", "X-Forwarded-For", "X-Forwarded-Proto"].iter().all(|name| has(name));
        let has_other =
            level.up.is_some_and(|up| up.all().any(|up| !up.here(&[SET_HEADERS[0], SET_HEADERS[1], "proxy_pass", "grpc_pass"]).is_empty()));
        if !is_ours {
            out.push(make(first, "app-header", vec![word(here, "none")]));
        } else if has_other && !self.is_piece {
            out.push(make(first, "app-header", vec![word(here, "default")]));
        }
        if is_ours && !self.is_piece && !has("X-Forwarded-Host") {
            out.push(make(first, "app-header", vec![word(here, "-X-Forwarded-Host")]));
        }
        if !has("Host") && !self.is_piece {
            out.push(make(first, "app-header", vec![word(here, "Host"), word(here, "{app}")]));
        }
        for line in lines {
            let (Some(name), Some(value)) = (line.words.get(1), line.words.get(2)) else { continue };
            let is_usual = match (&*name.text.to_ascii_lowercase(), &*value.text) {
                // These belong to the connection, or are never passed on.
                ("connection" | "upgrade" | "proxy" | "early-data", _) => true,
                // `cache-parts` asks for the part.
                ("range", "$slice_range") => true,
                // The defaults keep the original field. $host needs the normalized name without the port.
                ("host" | "x-forwarded-host", "$http_host") => is_ours,
                ("x-forwarded-for", "$remote_addr") | ("x-forwarded-proto", "$scheme") => is_ours,
                _ => false,
            };
            if is_usual {
                continue;
            }
            let words = if value.text.is_empty() {
                vec![word(name, format!("-{}", name.text))]
            } else {
                vec![word(name, &name.text), self.fill(value)]
            };
            out.push(make(line, "app-header", words));
        }
    }

    /// Says which pages may show the files of this one: `{invalid_referer}` is empty for them, and 1 for others.
    fn referers(&mut self, line: &Line, out: &mut Vec<Line>) {
        let here = &line.words[0];
        let host = |name: &str| {
            let name: String = name.chars().map(|c| if c.is_ascii_punctuation() { format!("\\{c}") } else { c.to_string() }).collect();
            name.replace("\\*", "[^/]*")
        };
        let mut patterns = Vec::new();
        for word in &line.words[1..] {
            match &*word.text {
                "none" => patterns.push("^$".to_owned()),
                "blocked" => patterns.push("^(?!https?://).+".to_owned()),
                "server_names" => patterns.extend(self.names.iter().map(|name| format!("^https?://{}(?::[0-9]+)?(?:/|$)", host(name)))),
                text => match text.strip_prefix('~') {
                    // It is held against what comes behind the scheme.
                    Some(pattern) => patterns.extend(alternatives(&without_groups(pattern)).map(|one| match one.strip_prefix('^') {
                        Some(rest) => format!("^https?://{rest}"),
                        None => format!("^https?://.*{one}"),
                    })),
                    None => patterns.push(match text.split_once('/') {
                        Some((name, path)) => format!("^https?://{}(?::[0-9]+)?/{}", host(name), host(path)),
                        None => format!("^https?://{}(?::[0-9]+)?(?:/|$)", host(text)),
                    }),
                },
            }
        }
        // It has no groups, so those of the path stay.
        let test = vec![word(here, "{header.referer}"), word(here, "~*"), word(here, patterns.join("|"))];
        let set = |text: Word| Some(vec![make(line, "set", vec![word(here, "{invalid_referer}"), text])]);
        out.push(Line { block: set(Word { quoted: true, ..word(here, "") }), ..make(line, "if", test) });
        out.push(Line { block: set(word(here, "1")), ..make(line, "else", Vec::new()) });
    }

    /// A visitor who stays with one address. nginx knows them by its own cookie, or by the session that the application gave them. Here
    /// it is always a cookie of this server, which comes with the first answer, so that the session begins at the same address.
    fn sticky(&mut self, line: &Line, kind: &Word, group: &str) -> Option<Line> {
        let own = format!("{group}-server");
        let name = match (&*kind.text, line.words.get(2)) {
            ("cookie", Some(name)) => name.clone(),
            ("route", Some(_)) => word(kind, &own),
            ("learn", Some(_)) if option(line, "lookup").is_some_and(|from| from.starts_with("$cookie_")) => word(kind, &own),
            _ => {
                let text = "jetgate keeps a visitor at one address with a cookie, and with nothing else";
                self.wrong(line.at(), text, Fix::Line(format!("sticky cookie {own} expires=1h;")));
                return None;
            }
        };
        if kind.text != "cookie" {
            let text = format!("visitors stay at one address by a cookie of jetgate, \"{own}\", and not by what the application sends");
            self.note(line.at(), text);
        }
        if let Some(domain) = option(line, "domain") {
            let text =
                format!("the cookie counts for one name of the site, not for all of {domain}. Another name may lead to another address");
            self.note(line.at(), text);
        }
        if option(line, "samesite").is_some_and(|value| value.eq_ignore_ascii_case("none")) {
            self.note(line.at(), "the cookie is not sent from a page of another site that shows this one within it");
        }
        let time = option(line, "expires").or_else(|| option(line, "max-age")).map(|time| if time == "max" { "10y" } else { time });
        Some(make(line, "sticky", [name].into_iter().chain(time.map(|time| word(kind, time))).collect()))
    }

    // Steps.

    /// `auth_jwt`, with the lines around it that say which tokens are good.
    fn token(&mut self, level: &Level, line: &Line, out: &mut Vec<Line>) {
        let here = &line.words[0];
        let of_provider = |word: &&Word| word.text.contains("$oidc_id_token");
        if let Some(from) = level.one("auth_jwt").and_then(|line| line.words.iter().find(of_provider)) {
            self.fill(from);
            return;
        }
        let Some(asks) = level.one("auth_jwt").filter(|line| line.words.get(1).is_some_and(|realm| realm.text != "off")) else {
            if level.has_above(&["auth_jwt"]) {
                out.push(make(line, "token", vec![word(here, "off")]));
            }
            return;
        };
        if let Some(kind) = level.word("auth_jwt_type").filter(|kind| kind.text != "signed") {
            let fix = "Let the issuer make signed tokens (JWS), and leave this line out.";
            self.wrong(kind.at, "jetgate checks signed tokens, and cannot open encrypted ones", Fix::Do(fix.to_owned()));
        }
        // nginx compares the clocks to the second, and takes a token that has no end.
        let leeway = level.word("auth_jwt_leeway").cloned().unwrap_or_else(|| word(here, "0s"));
        let mut block = vec![make(line, "leeway", vec![leeway]), make(line, "without-end", Vec::new())];
        let title = self.fill(&asks.words[1]);
        block.push(make(asks, "title", vec![title]));
        if let Some(from) = asks.words[2..].iter().find(|word| word.text.starts_with("token=")) {
            let mut from = self.fill(from);
            from.text.drain(.."token=".len());
            block.push(make(asks, "from", vec![from]));
        }
        for line in level.list(&["auth_jwt_require"]) {
            let status = option(line, "error").unwrap_or("401");
            for value in line.words[1..].iter().filter(|word| !word.text.starts_with("error=")) {
                let words = vec![self.fill(value), word(value, "status"), word(value, status)];
                block.push(make(line, "need", words));
            }
        }
        let all = level.list(&["auth_jwt_key_file", "auth_jwt_key_request"]);
        let (Some(place), true) = (all.first().and_then(|line| line.words.get(1)), all.len() == 1) else {
            let (text, fix) = match all.len() {
                0 => (
                    "nothing says here which keys these tokens are checked with",
                    "Name the file with the key set (JWKS) beside it, with auth_jwt_key_file.",
                ),
                _ => ("the keys for these tokens come from one place", "Write all keys into one file, and name only that one."),
            };
            return self.wrong(all.last().map_or(asks.at(), |line| line.at()), text, Fix::Do(fix.to_owned()));
        };
        let source = if all[0].name() == "auth_jwt_key_request" {
            let Some(address) = self.keys_behind(level, place) else { return };
            let host = address.text.match_indices('/').nth(2).map_or(&*address.text, |(end, _)| &address.text[..end]);
            let host = word(&address, host);
            block.push(make(all[0], "issuer", vec![word(place, "any")]));
            block.push(make(all[0], "keys", vec![address]));
            host
        } else if place.text.contains('$') {
            let fix = "Name one file with all keys. A token says in \"kid\" which of them is its own.";
            return self.wrong(
                place.at,
                "the keys are read before anybody visits, so their file has a fixed name",
                Fix::Do(fix.to_owned()),
            );
        } else {
            place.clone()
        };
        out.push(Line { block: Some(block), ..make(line, "token", vec![source]) });
    }

    /// The address that the path of `auth_jwt_key_request` leads to. jetgate asks there itself, and keeps the keys.
    fn keys_behind(&mut self, level: &Level, path: &Word) -> Option<Word> {
        let is_it = |line: &&Line| matches!(&line.words[1..], [.., last] if last.text == path.text) && !line.words[1].text.starts_with('~');
        let place = level.all().flat_map(|level| level.here(&["location"])).find(is_it);
        let to = place.and_then(|line| line.block.as_ref()?.iter().find(|line| line.name() == "proxy_pass")?.words.get(1));
        let address = to.filter(|to| !to.text.contains('$')).and_then(|to| {
            let (_, rest) = to.text.split_once("://").filter(|(scheme, _)| scheme.starts_with("http"))?;
            let is_whole = rest.contains('/');
            let is_group = self.groups.contains(rest.split('/').next()?);
            (!is_group).then(|| word(to, [&*to.text, if is_whole { "" } else { &*path.text }].concat()))
        });
        let Some(address) = address else {
            let fix = format!(
                "Name the key set (JWKS) of the issuer in \"location = {}\": proxy_pass https://accounts.example.com/keys;",
                path.text
            );
            self.wrong(to.map_or(path.at, |to| to.at), "jetgate fetches the keys itself, and needs their address for that", Fix::Do(fix));
            return None;
        };
        let is_safe = tokens::issuer::is_safe;
        if !is_safe(&address.text) {
            let safe = address.text.replacen("http://", "https://", 1);
            let safe = if is_safe(&safe) { safe } else { "https://accounts.example.com/keys".to_owned() };
            self.wrong(address.at, "keys come only over https, because anybody on the way could put in their own", Fix::Here(safe));
            return None;
        }
        Some(address)
    }

    fn set(&mut self, line: &Line) -> Vec<Line> {
        let [_, name, value, ..] = &line.words[..] else { return Vec::new() };
        if name.text == "$limit_rate" {
            return vec![make(line, "speed", vec![word(value, size(&value.text))])];
        }
        // Debian keeps it from `try_files`. Here it stays by itself.
        if value.text == "$fastcgi_path_info" {
            return Vec::new();
        }
        let plain = name.text.trim_start_matches('$');
        let Some(own) = self.own.get(plain).cloned() else { return Vec::new() };
        let value = self.fill(value);
        let target = self.changed.get(plain).map_or(own, |name| format!("{name}_set"));
        vec![make(line, "set", vec![word(name, format!("{{{target}}}")), value])]
    }

    fn steps(&mut self, level: &Level, out: &mut Vec<Line>) {
        for line in level.lines {
            let before = out.len();
            match (line.name(), line.words.get(1), line.words.get(2)) {
                ("set", ..) => out.extend(self.set(line)),
                ("break", ..) => out.push(make(line, "break", Vec::new())),
                ("rewrite", Some(pattern), Some(to)) => {
                    let is_far = ["http://", "https://", "$scheme"].iter().any(|start| to.text.starts_with(start));
                    let then = match line.words.get(3).map(|word| &*word.text) {
                        Some("last") if !is_far => "again",
                        Some("break") if !is_far => "stop",
                        Some("permanent") => "301",
                        None if !is_far => "go-on",
                        _ => "302",
                    };
                    let words = vec![self.regex(pattern), self.fill(to), word(to, then)];
                    out.push(make(line, "rewrite", words));
                }
                ("if", ..) => out.extend(self.condition(line, level)),
                _ => {}
            }
            Self::keep_remarks(line, before, out);
        }
    }

    fn condition(&mut self, line: &Line, level: &Level) -> Option<Line> {
        let mut words = line.words[1..].to_vec();
        let first = words.first_mut()?;
        first.text = first.text.strip_prefix('(')?.to_owned();
        let last = words.last_mut()?;
        last.text = last.text.strip_suffix(')')?.to_owned();
        words.retain(|word| !word.text.is_empty() || word.quoted);
        let test = match &words[..] {
            [kind, path] if kind.text.trim_start_matches('!').starts_with('-') => {
                let own = match kind.text.trim_start_matches('!') {
                    "-f" => "file",
                    "-d" => "folder",
                    "-x" => "program",
                    _ => "exists",
                };
                let path = self.fill(path);
                let not = kind.text.starts_with('!').then(|| word(kind, "not"));
                not.into_iter().chain([word(kind, own), path]).collect()
            }
            [value] => vec![self.fill(value)],
            [value, sign, other] => {
                let other = as_value(if sign.text.contains('~') { self.regex(other) } else { other.clone() });
                let value = self.fill(value);
                match &*sign.text {
                    "=" => vec![value, word(sign, "is"), other],
                    "!=" => vec![value, word(sign, "is"), word(sign, "not"), other],
                    _ => vec![value, sign.clone(), other],
                }
            }
            _ => {
                let fix = Fix::Do("Conditions of nginx look like this: if ($request_method = POST) { ... }".to_owned());
                self.wrong(line.at(), "this condition cannot be read", fix);
                return None;
            }
        };
        let below = level.below(line.block.as_deref().unwrap_or_default());
        let mut lines = Vec::new();
        self.settings(&below, &Reach::If, &mut lines);
        self.steps(&below, &mut lines);
        if below.lines.iter().any(|line| ANSWERS.contains(&line.name()) || matches!(line.name(), "root" | "alias" | "try_files")) {
            self.answer(&below, line, &Reach::If, &mut lines);
        }
        Some(Line { block: Some(lines), ..make(line, "if", test) })
    }

    fn respond(&mut self, line: &Line) -> Line {
        let first = &line.words[1];
        let more = line.words.get(2);
        let is_number = first.text.len() == 3 && first.text.bytes().all(|byte| byte.is_ascii_digit());
        let is_redirect = matches!(&*first.text, "301" | "302" | "303" | "307" | "308");
        match more {
            None if !is_number => {
                let to = self.fill(first);
                make(line, "redirect", vec![word(first, "302"), to])
            }
            Some(to) if is_redirect => {
                let to = self.fill(to);
                make(line, "redirect", if first.text == "301" { vec![to] } else { vec![first.clone(), to] })
            }
            Some(text) => {
                let text = self.fill(text);
                make(line, "respond", vec![first.clone(), text])
            }
            None => make(line, "respond", vec![first.clone()]),
        }
    }
}

/// Lines that say who answers.
const ANSWERS: &[&str] =
    &["return", "proxy_pass", "grpc_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "memcached_pass", "stub_status", "api", "prometheus"];

/// Whether this line or one in its block fills in where the files are.
fn is_about_folder(line: &Line) -> bool {
    let is_said = |word: &Word| ["document_root", "realpath_root", "request_filename"].iter().any(|name| word.text.contains(name));
    line.words.iter().any(is_said) || line.block.iter().flatten().any(is_about_folder)
}

/// Whether a line about taking pages out names a zone and a key. Then it is an answer, and not something about other answers.
fn is_key(line: &Line) -> bool {
    let words = &line.words[1..];
    words.len() > 1 && !words[0].text.contains('$') && !words[1..].iter().any(|word| word.text == "from") && words[0].text != "on"
}

/// The number for a page that is not there.
fn missing(level: &Level) -> &'static str {
    if level.word("cache_purge_legacy_status").is_some_and(|word| word.text == "off") { "404" } else { "412" }
}

/// Who may come in on this level.
fn access(level: &Level) -> Vec<Line> {
    let lines = level.here(&["allow", "deny"]);
    let mut rules: Vec<Line> = lines.iter().map(|line| make(line, line.name(), line.words[1..].to_vec())).collect();
    // For nginx a list says nothing about others. Here nobody else gets in once some are let in. "allow all" would say too much: with
    // "satisfy any" it lets in everybody, and nobody is asked for a password.
    let lets_in = lines.iter().any(|line| line.name() == "allow");
    if let Some(last) = lines.last().filter(|line| lets_in && line.words[1].text != "all") {
        rules.push(make(last, "deny", vec![word(&last.words[0], "none")]));
    }
    rules
}

/// Lines that were read together with another one.
fn is_done_with(name: &str) -> bool {
    [
        "cache_purge_legacy_status",
        "index",
        "add_header",
        "add_header_inherit",
        "error_page",
        "gzip",
        "gzip_types",
        "brotli",
        "brotli_types",
        "zstd",
        "zstd_types",
        "allow",
        "deny",
        "auth_basic",
        "auth_basic_user_file",
        "auth_jwt",
        "auth_jwt_claim_set",
        "auth_jwt_header_set",
        "auth_jwt_key_file",
        "auth_jwt_key_request",
        "auth_jwt_leeway",
        "auth_jwt_require",
        "auth_jwt_type",
        "auth_request",
        "auth_request_set",
        "limit_req",
        "limit_conn",
        "limit_req_status",
        "limit_conn_status",
        "modsecurity",
        "modsecurity_rules_file",
        "set_real_ip_from",
        "real_ip_header",
        "real_ip_recursive",
        "access_log",
        "set_header",
        "hide_header",
        "pass_header",
        "redirect",
        "cookie_domain",
        "cookie_flags",
        "cookie_path",
        "next_upstream",
        "next_upstream_tries",
        "next_upstream_timeout",
        "cache",
        "cache_valid",
        "ssl_verify",
        "ssl_trusted_certificate",
        "ssl_name",
        "ssl_crl",
        "mirror",
        "mirror_request_body",
        "charset",
        "source_charset",
        "override_charset",
        "secure_link",
        "secure_link_md5",
        "ssi",
        "ssi_types",
        "ssi_last_modified",
        "dav_methods",
        "dav_ext_methods",
        "dav_access",
        "create_full_put_path",
        "min_delete_depth",
        "sub_filter",
        "sub_filter_once",
        "sub_filter_types",
        "sub_filter_last_modified",
    ]
    .contains(&name)
}

/// What a variable that everybody knows is called here.
fn own_name(name: &str) -> Option<String> {
    if let Some(own) = behind(VARIABLES, name) {
        return Some(own.to_owned());
    }
    let starts = [("http_", "header."), ("sent_http_", "answer."), ("upstream_http_", "app.header.")];
    for (start, own) in starts {
        if let Some(rest) = name.strip_prefix(start) {
            return Some(format!("{own}{}", rest.replace('_', "-")));
        }
    }
    let exact =
        [("cookie_", "cookie."), ("arg_", "query."), ("jwt_claim_", "token."), ("jwt_header_", "token-header."), ("oidc_claim_", "login.")];
    exact.iter().find_map(|(start, own)| Some(format!("{own}{}", name.strip_prefix(start)?)))
}

/// The value that a page with includes asks for: by our name, such as `client.country`, or by the names that such pages have had for
/// decades, such as `REMOTE_ADDR` and `arg_id`. What only concerns this server stays unknown, because visitors read the page.
pub fn value_for_page(name: &str) -> Option<Value> {
    let own = |name: &str| value::value(name, &|_| None);
    let small = || match name.to_ascii_lowercase().as_str() {
        "script_name" => Some("path".to_owned()),
        "user_name" => Some("user".to_owned()),
        "query_string_unescaped" => Some("query".to_owned()),
        // The names behind these beginnings keep their capital letters.
        small if small.starts_with("arg_") || small.starts_with("cookie_") => own_name(name).or_else(|| own_name(small)),
        small => own_name(small),
    };
    let found = small().and_then(|name| own(&name)).or_else(|| own(name))?;
    let is_inner = matches!(
        found,
        Value::File
            | Value::Root
            | Value::RealRoot
            | Value::App
            | Value::ServerName
            | Value::AppHeader(_)
            | Value::Answer(_)
            | Value::Group(_)
    );
    (!is_inner).then_some(found)
}

// Servers and locations.

/// Only the permanent redirect can be replaced by the automatic move to HTTPS.
fn sends_to_https(line: &Line, names: &[Word]) -> bool {
    let is_there = |to: &str| {
        let Some(rest) = to.strip_prefix("https://") else { return false };
        let hosts = ["$host", "$http_host", "$server_name", "${host}", "${server_name}"];
        let host = hosts.iter().copied().find(|host| rest.starts_with(host)).or_else(|| match names {
            [only] => rest.starts_with(&*only.text).then_some(&*only.text),
            _ => None,
        });
        host.is_some_and(|host| matches!(&rest[host.len()..], "$request_uri" | "${request_uri}" | "$uri$is_args$args"))
    };
    match line.name() {
        "return" if line.words.get(1).is_some_and(|code| code.text == "301") => line.words.get(2).is_some_and(|to| is_there(&to.text)),
        "rewrite" if line.words.get(3).is_some_and(|flag| flag.text == "permanent") => line.words.get(2).is_some_and(|to| {
            let to = to.text.trim_end_matches('?');
            is_there(to) || to.strip_suffix("$1").is_some_and(|start| is_there(&format!("{}$request_uri", start.trim_end_matches('/'))))
        }),
        _ => false,
    }
}

fn is_only_for_http(line: &Line) -> bool {
    let test: String = line.words.iter().skip(1).map(|word| &*word.text).collect();
    line.name() == "if"
        && matches!(
            &*test,
            "($scheme=http)" | "($scheme!=https)" | "($https=)" | "($https!=on)" | "($server_port=80)" | "($server_port!=443)"
        )
}

/// Whether these lines do nothing but send people to HTTPS.
fn is_only_a_way_to_https(lines: &[Line], names: &[Word]) -> bool {
    let is_way = |line: &Line| sends_to_https(line, names);
    let mut found = false;
    let is_all = lines.iter().all(|line| {
        let block = line.block.as_deref().unwrap_or_default();
        match line.name() {
            // Certbot asks for every name and answers 404 otherwise.
            "if" => {
                let is_host = line.words.get(1).is_some_and(|word| matches!(word.text.trim_start_matches('('), "$host" | "$http_host"));
                let is_ours = (is_host || is_only_for_http(line)) && block.iter().all(is_way);
                found |= is_ours;
                is_ours
            }
            "return" | "rewrite" if is_way(line) => {
                found = true;
                true
            }
            "return" => line.words.get(1).is_some_and(|word| word.text == "404"),
            "location" if is_challenge(line) => true,
            "location" => {
                let is_ours = line.words.last().is_some_and(|path| path.text == "/") && is_only_a_way_to_https(block, names);
                found |= is_ours;
                is_ours
            }
            name => {
                let has_no_part = ["listen", "server_name", "root", "access_log", "include", "index", "charset", "client_max_body_size"];
                has_no_part.contains(&name) || is_in(NOT_NEEDED, name)
            }
        }
    });
    is_all && found
}

/// The path that an issuer of certificates asks. For what jetgate has ordered, it answers there before any line of a site.
fn is_challenge(line: &Line) -> bool {
    line.words.iter().any(|word| word.text.trim_start_matches('^').starts_with("/.well-known/acme-challenge"))
}

/// Whether another program needs such a path. A folder for its files is only left over once jetgate gets the certificates. Whatever
/// else stands there may hand the question on, and then somebody waits for it.
fn is_needed(line: &Line, is_renewed: bool) -> bool {
    let of_a_folder = [
        "root",
        "alias",
        "index",
        "autoindex",
        "autoindex_exact_size",
        "autoindex_format",
        "autoindex_localtime",
        "default_type",
        "types",
        "charset",
        "source_charset",
        "override_charset",
        "add_header",
        "add_header_inherit",
        "expires",
    ];
    let of_everybody =
        ["allow", "satisfy", "auth_basic", "auth_jwt", "auth_oidc", "auth_request", "modsecurity", "access_log", "log_not_found"];
    let is_only_a_folder = line.block.iter().flatten().all(|line| match line.name() {
        "try_files" => line.words.last().is_some_and(|last| last.text.starts_with('=')),
        // Nobody is to see the folder itself.
        "return" => matches!(&line.words[1..], [status] if status.text.starts_with('4')),
        name => of_a_folder.contains(&name) || of_everybody.contains(&name) || is_in(NOT_NEEDED, name),
    });
    !is_renewed || !is_only_a_folder
}

/// Whether another program needs one of the paths in these lines.
fn has_needed(lines: &[Line], is_renewed: bool) -> bool {
    lines.iter().filter(|line| line.name() == "location").any(|line| {
        if is_challenge(line) { is_needed(line, is_renewed) } else { has_needed(line.block.as_deref().unwrap_or_default(), is_renewed) }
    })
}

/// The sign of a location, and its path.
fn place(line: &Line) -> Option<(&str, Word)> {
    let (sign, path) = match &line.words[1..] {
        [path] => ("", path),
        [sign, path] => (&*sign.text, path),
        _ => return None,
    };
    // `location ~\.php$` is written without a space now and then. After a sign of its own, `~$` is a pattern for names that end so.
    let joined = ["~*", "~", "=", "^~"].into_iter().filter(|_| sign.is_empty());
    let (sign, text) = joined
        .filter_map(|sign| Some((sign, path.text.strip_prefix(sign)?.to_owned())))
        .next()
        .unwrap_or_else(|| (sign, path.text.clone()));
    Some((sign, Word { text, ..path.clone() }))
}

/// If an application answers at `/shop/`, nginx sends whoever asks for `/shop` there, before it looks at patterns and at who somebody is.
/// Only a block for `/shop` itself comes first. This makes the block that does the same, in the words of nginx.
fn way_to_slash(line: &Line, beside: &[&Line]) -> Option<Line> {
    let is_app = |name: &str| matches!(name, "proxy_pass" | "grpc_pass" | "fastcgi_pass" | "uwsgi_pass" | "scgi_pass" | "memcached_pass");
    let has_app = line.block.iter().flatten().any(|line| is_app(line.name()));
    let (_, path) = place(line).filter(|(sign, _)| has_app && matches!(*sign, "" | "^~") && !is_challenge(line))?;
    let short = path.text.strip_suffix('/').filter(|short| short.starts_with('/') && !short.contains(['*', '{']))?;
    if beside.iter().filter_map(|line| place(line)).any(|(sign, other)| !sign.starts_with('~') && other.text == short) {
        return None;
    }
    let mut to = String::new();
    for byte in path.text.bytes() {
        match byte.is_ascii_alphanumeric() || b"/-._~!&'()+,;=:@".contains(&byte) {
            true => to.push(byte.into()),
            false => to.push_str(&format!("%{byte:02X}")),
        }
    }
    // Nobody is shown the way to a location that only the server itself may ask for.
    let words = match line.block.iter().flatten().any(|line| line.name() == "internal") {
        true => vec![word(&path, "404")],
        false => vec![word(&path, "301"), word(&path, to + "$is_args$args")],
    };
    let answer = make(line, "return", words);
    let way = make(line, "location", vec![word(&path, "="), word(&path, short)]);
    Some(Line { block: Some(vec![answer]), ..way })
}

impl Translator<'_> {
    fn servers(&mut self, http: &Level, out: &mut Vec<Line>) {
        let mut servers: Vec<Server> = Vec::new();
        for line in http.here(&["server"]) {
            let lines = line.block.as_deref().unwrap_or_default();
            let all_tls = lines.iter().any(|line| line.name() == "ssl" && line.words.get(1).is_some_and(|word| word.text == "on"));
            let mut listens: Vec<Listen> = Vec::new();
            let mut said = false;
            for line in lines.iter().filter(|line| line.name() == "listen") {
                said = true;
                match Listen::read(line, all_tls) {
                    Some(new) => match listens.iter_mut().find(|listen| listen.is_same_port(&new)) {
                        // The same port for IPv4 and IPv6.
                        Some(listen) => (listen.tls, listen.default) = (listen.tls || new.tls, listen.default || new.default),
                        None => listens.push(new),
                    },
                    None if line.words.iter().any(|word| word.text == "quic") => {}
                    None => {
                        let word = line.words.get(1).unwrap_or(&line.words[0]);
                        self.wrong(word.at, "this is neither a port nor an address", Fix::Here("80".to_owned()));
                    }
                }
            }
            if !said {
                listens.push(Listen { udp: false, address: None, port: 80, tls: all_tls, proxy: false, default: false, by_chance: false });
            }
            let mut names = Vec::new();
            for word in lines.iter().filter(|line| line.name() == "server_name").flat_map(|line| &line.words[1..]) {
                let text = &*word.text;
                match text.strip_prefix('.') {
                    Some(name) => names.extend([self::word(word, name), self::word(word, format!("*.{name}"))]),
                    None if text.starts_with('~') => names.push(self.regex(word)),
                    // Names that nobody can have, for a server that takes everything.
                    None if !text.bytes().any(|byte| byte.is_ascii_alphanumeric()) => {}
                    None if text.contains('$') => {
                        let text = "jetgate has to know the names of a site when it starts. Write the name itself";
                        self.wrong(word.at, text, Fix::Here("example.com".to_owned()));
                    }
                    None => names.push(self::word(word, text)),
                }
            }
            let answers = lines.iter().find(|line| line.name() == "return").and_then(|line| line.words.get(1));
            let is_empty = !lines.iter().any(|line| matches!(line.name(), "location" | "root" | "if" | "rewrite"));
            let refuses =
                lines.iter().any(|line| line.name() == "ssl_reject_handshake" && line.words.get(1).is_some_and(|word| word.text == "on"));
            // A certificate for such a name would be of no use to anybody.
            let is_unnamed = names.is_empty() || (refuses && names.iter().all(|name| !name.text.contains(['.', '*'])));
            let needless = if is_unnamed && is_empty && (refuses || answers.is_some_and(|word| word.text == "444")) {
                Some("names that no site has are refused without it")
            } else {
                None
            };
            servers.push(Server { line, lines, listens, names, renewed: false, needless });
        }
        share_ports(&mut servers);
        for server in &servers {
            let was_said = server.listens.iter().any(|listen| listen.default && !listen.by_chance);
            if !was_said && server.listens.iter().any(|listen| listen.by_chance) {
                self.first_by_chance.push(server.line.at());
            }
        }
        // A name with HTTPS sends people there from port 80 by itself.
        let secure: Vec<String> = servers
            .iter()
            .filter(|server| server.is_usual() && server.has(443))
            .flat_map(|server| server.names.iter().map(|name| name.text.clone()))
            .collect();
        let renewed: HashSet<String> = servers
            .iter()
            .filter(|server| server.listens.iter().any(|listen| listen.tls) && is_renewed(&server.names, &http.below(server.lines)))
            .flat_map(|server| server.names.iter().map(|name| name.text.clone()))
            .collect();
        // Issuers ask at port 80. For names that only have HTTPS, the default server answers there.
        let at_80 = servers.iter().filter(|server| server.has(80)).flat_map(|server| &server.names);
        let mut known: HashSet<String> = at_80.map(|name| name.text.clone()).collect();
        let others = servers.iter().filter(|server| server.is_usual()).flat_map(|server| &server.names);
        let others: Vec<Word> = others.filter(|name| !name.text.starts_with('~') && known.insert(name.text.clone())).cloned().collect();
        for server in &mut servers {
            let mut names = server.names.clone();
            if server.listens.iter().any(|listen| listen.default && listen.is(80, false)) {
                names.extend(others.iter().cloned());
            }
            server.renewed = !names.is_empty() && names.iter().all(|name| renewed.contains(&name.text));
            // The way to HTTPS that such a name gets by itself would lead past the other program.
            if server.is_usual()
                && !server.has(443)
                && has_needed(server.lines, server.renewed)
                && is_only_a_way_to_https(server.lines, &server.names)
            {
                server.names = names;
            }
        }
        for server in servers.iter_mut().filter(|server| server.is_usual()) {
            let has_other = !server.names.is_empty() && server.names.iter().all(|name| secure.contains(&name.text));
            let is_way = has_other && is_only_a_way_to_https(server.lines, &server.names);
            if !server.has(443) && is_way && !has_needed(server.lines, server.renewed) {
                server.needless = Some("visitors of port 80 are sent to HTTPS without it");
            } else if server.has(443)
                && server
                    .lines
                    .iter()
                    .any(|line| is_only_for_http(line) && line.block.iter().flatten().all(|line| sends_to_https(line, &[])))
            {
                server.listens.retain(|listen| listen.port != 80);
            }
        }
        for server in &servers {
            if let Some(why) = server.needless {
                self.note(server.line.at(), format!("\"server\" is not needed: {why}"));
                continue;
            }
            self.websites.extend(server.listens.iter().map(|listen| (listen.clone(), server.line.at())));
            let usual = self.own.clone();
            let is_set = [names_that_are_set(server.lines, false), names_that_are_set(server.lines, true)].concat();
            self.own.extend(self.changed.clone().into_iter().filter(|(name, _)| !is_set.contains(&&**name)));
            self.server(server, http, out);
            self.own = usual;
        }
    }

    fn server(&mut self, server: &Server, http: &Level, out: &mut Vec<Line>) {
        let line = server.line;
        let here = &line.words[0];
        self.names = server.names.iter().map(|name| name.text.clone()).collect();
        self.renewed = server.renewed;
        let level = http.below(server.lines);
        let mut lines = vec![make(line, "match", vec![word(here, "like"), word(here, "nginx")])];
        let mut names = Vec::new();
        if server.is_usual() {
            for (port, start) in [(80, "http://"), (443, "")] {
                let Some(listen) = server.listens.iter().find(|listen| listen.port == port) else { continue };
                for name in &server.names {
                    // Without a dot, a name is one of this network. Those have HTTPS only if it is said.
                    let start = match (port, name.text.starts_with('~') || is_public(&name.text)) {
                        (80, false) if !server.has(443) => "",
                        (443, false) if !name.text.starts_with('~') => "https://",
                        _ => start,
                    };
                    names.push(Word { text: format!("{start}{}", name.text), ..name.clone() });
                }
                if listen.default {
                    names.push(word(here, if port == 80 { "http://*" } else { "https://*" }));
                }
            }
        } else {
            for listen in &server.listens {
                let address = match &listen.address {
                    Some(unix) if unix.starts_with("unix:") => unix.clone(),
                    Some(address) => format!("{address}:{}", listen.port),
                    None => listen.port.to_string(),
                };
                let flags = [(listen.tls, "tls"), (listen.proxy, "proxy"), (listen.default, "default")];
                let mut words = vec![word(here, address)];
                words.extend(flags.iter().filter(|(is_on, _)| *is_on).map(|(_, flag)| word(here, *flag)));
                lines.push(make(line, "listen", words));
            }
            // Without both of these lines, $remote_addr is the server in front, also for limits and "allow".
            let is_told = level.word("real_ip_header").is_some_and(|header| header.text == "proxy_protocol")
                && !level.list(&["set_real_ip_from"]).is_empty();
            if server.listens.iter().any(|listen| listen.proxy) && !is_told {
                lines.push(make(line, "trust", ["none", "from", "proxy"].map(|text| word(here, text)).to_vec()));
            }
            names.extend(server.names.iter().cloned());
            if names.is_empty() && server.listens.iter().any(|listen| listen.default) {
                names.push(word(here, "*"));
            }
        }
        if names.is_empty() {
            return self.note(line.at(), "this server has no name, and another one takes what is left: nobody can reach it");
        }
        let last = names.len() - 1;
        names.iter_mut().take(last).for_each(|name| name.comma = true);
        if server.listens.iter().any(|listen| listen.tls) {
            self.tls(line, &server.names, &level, &mut lines);
        }
        self.settings(&level, &Reach::Site, &mut lines);
        self.steps(&level, &mut lines);
        self.ways_of_providers(&level, line, &mut lines);
        self.answer(&level, line, &Reach::Site, &mut lines);
        // A server that always answers by itself never looks at its locations.
        if level.here(&["return"]).is_empty() {
            self.locations(&level, &Reach::Site, &mut lines);
        } else if let Some(line) = level.here(&["location"]).first() {
            self.note(line.at(), "nobody gets here, because the server has a \"return\" for everything");
        }
        out.push(Line { words: names, block: Some(lines), remarks: line.remarks.clone() });
    }

    /// A text, or a pattern as in `~^/a` and `~*^/a`.
    fn fitting(&mut self, from: &Word, tells_case: bool) -> Vec<Word> {
        let Some(pattern) = from.text.strip_prefix('~') else { return vec![self.fill(from)] };
        let (sign, pattern) = match pattern.strip_prefix('*') {
            Some(pattern) => ("~*", pattern),
            None => (if tells_case { "~" } else { "~*" }, pattern),
        };
        vec![word(from, sign), as_value(self.regex(&Word { text: pattern.to_owned(), ..from.clone() }))]
    }

    /// The cookies of an application. Each of the three lines replaces only its own kind of a level above, and here one replaces all.
    fn cookies(&mut self, level: &Level, family: &str, out: &mut Vec<Line>) {
        let start = out.len();
        for (name, what) in [("cookie_domain", "domain"), ("cookie_path", "path"), ("cookie_flags", "flags")] {
            for line in level.list(&[&format!("{family}{name}")]) {
                let [first, rest @ ..] = &line.words[1..] else { continue };
                if first.text == "off" && rest.is_empty() {
                    // The first line of a block takes away what stands around it.
                    if out.len() == start {
                        out.push(make(line, "app-cookie", vec![word(first, "off")]));
                    }
                    continue;
                }
                let mut words = vec![word(first, what)];
                match &*first.text {
                    "~" if what == "flags" => words.push(word(first, "*")),
                    // Only the one for a path tells large letters from small ones.
                    _ => words.extend(self.fitting(first, what == "path")),
                }
                if what != "flags" {
                    words.extend(self.fills(rest));
                    out.push(make(line, "app-cookie", words));
                    continue;
                }
                for flag in rest {
                    let own = match &*flag.text.to_ascii_lowercase() {
                        "secure" => &["secure"][..],
                        "nosecure" => &["-secure"],
                        "httponly" => &["http-only"],
                        "nohttponly" => &["-http-only"],
                        "samesite=strict" => &["same-site", "strict"],
                        "samesite=lax" => &["same-site", "lax"],
                        "samesite=none" => &["same-site", "none"],
                        "nosamesite" => &["-same-site"],
                        _ => {
                            let fix = "Write the flags that every cookie of this name shall have: secure, httponly, samesite=lax.";
                            return self.wrong(
                                flag.at,
                                "jetgate cannot choose the flags of a cookie with a variable",
                                Fix::Do(fix.to_owned()),
                            );
                        }
                    };
                    words.extend(own.iter().map(|text| word(flag, *text)));
                }
                out.push(make(line, "app-cookie", words));
            }
        }
    }

    fn tls(&mut self, server: &Line, names: &[Word], level: &Level, out: &mut Vec<Line>) {
        let chains = level.list(&["ssl_certificate"]);
        let keys = level.list(&["ssl_certificate_key"]);
        let can_get = can_get(names);
        let password: Vec<_> = password(level.word("ssl_password_file")).collect();
        for (chain, key) in chains.iter().zip(&keys) {
            let (Some(chain), Some(key)) = (chain.words.get(1), key.words.get(1)) else { continue };
            let is_fetched = is_fetched(&chain.text);
            let of_angie = |word: &Word, file: &str| {
                let name = word.text.trim_start_matches('$').trim_matches(['{', '}']);
                let name = name.strip_prefix("acme_cert_key_").or_else(|| name.strip_prefix("acme_cert_"))?;
                Some(Word { text: format!("/var/lib/angie/acme/{name}/{file}"), ..word.clone() })
            };
            let chain_ = of_angie(chain, "certificate.pem").unwrap_or_else(|| chain.clone());
            let key = of_angie(key, "private.key").unwrap_or_else(|| key.clone());
            if is_fetched && can_get {
                // It is used from the first moment on, and nothing is ordered before it is due. nginx knows some of them only by a variable.
                if !chain_.text.contains('$') && !key.text.contains('$') {
                    let renew = word(&chain_, "renew");
                    let words = [chain_, key].into_iter().chain(password.clone()).chain([renew]);
                    out.push(make(server, "certificate", words.collect()));
                }
                continue;
            }
            if is_fetched {
                let why = if names.is_empty() { "the server has no name" } else { "its name has a star" };
                self.note(chain.at, format!("this certificate is still renewed by the program that fetched it, because {why}"));
            }
            if chain_.text.contains('$') || chain.text.starts_with("data:") {
                let fix = Fix::Do("Write the path of the file, or leave out both lines: jetgate gets a certificate by itself.".to_owned());
                self.wrong(chain.at, "jetgate has to know the file of the certificate when it starts", fix);
                continue;
            }
            out.push(make(server, "certificate", [chain_, key].into_iter().chain(password.clone()).collect()));
        }
        // Such a list replaces the one of OpenSSL, and most lists are older than the key exchange for quantum computers.
        let mut quantum_safe = false;
        if let Some(line) = level.one("ssl_ecdh_curve") {
            let names = line.words[1..].iter().flat_map(|word| word.text.split([':', '/'])).filter(|name| !name.is_empty());
            let is_safe: Vec<_> = names.map(|name| name == "auto" || name.to_ascii_lowercase().contains("mlkem")).collect();
            if !is_safe.contains(&true) {
                let text = "nginx loses the key exchange that is safe from quantum computers through this line. jetgate keeps it on";
                self.note(line.at(), text);
            } else if !is_safe.contains(&false) && line.words.get(1).is_some_and(|word| word.text != "auto") {
                quantum_safe = true;
                out.push(make(line, "tls", vec![word(&line.words[1], "quantum-safe")]));
            }
        }
        if let Some(line) = level.one("http3").filter(|line| line.words.get(1).is_some_and(|word| word.text == "off")) {
            out.push(make(line, "http3", vec![line.words[1].clone()]));
        }
        if let Some(line) = level.one("ssl_protocols") {
            let versions: Vec<_> = line.words[1..].iter().filter_map(|word| word.text.strip_prefix("TLSv")).collect();
            if versions.iter().any(|version| matches!(*version, "1" | "1.1")) {
                self.note(line.at(), "TLS 1.0 and 1.1 are no longer safe, and not offered");
            }
            match (versions.contains(&"1.2"), versions.contains(&"1.3")) {
                _ if quantum_safe => {}
                (false, true) => out.push(make(line, "tls", vec![word(&line.words[1], "1.3")])),
                (true, false) => out.push(make(line, "tls", vec![word(&line.words[1], "1.2")])),
                _ => {}
            }
        }
        let asked = level.word("ssl_verify_client").map_or("off", |word| &word.text);
        if asked != "off" {
            match level.word("ssl_client_certificate").or_else(|| level.word("ssl_trusted_certificate")) {
                Some(file) if matches!(asked, "on" | "optional") => {
                    let mut words = vec![file.clone()];
                    words.extend((asked == "optional").then(|| word(file, "optional")));
                    if let Some(lists) = level.word("ssl_crl") {
                        words.extend([word(lists, "revoked"), lists.clone()]);
                    }
                    out.push(make(server, "client-certificates", words));
                }
                _ => {
                    let fix = Fix::Do(
                        "Write \"ssl_verify_client optional;\" or \"on\", with \"ssl_client_certificate\" and the file.".to_owned(),
                    );
                    self.wrong(server.at(), format!("jetgate cannot do \"ssl_verify_client {asked}\" like this yet"), fix);
                }
            }
        }
    }

    fn locations(&mut self, level: &Level, around: &Reach, out: &mut Vec<Line>) {
        let here = level.here(&["location"]);
        // Whoever writes a line of nginx into a file of ours is shown that line in our words, and nothing beside it.
        let has_ways = *around != Reach::Pattern && !self.is_piece;
        let ways: Vec<_> = here.iter().map(|line| way_to_slash(line, &here).filter(|_| has_ways)).collect();
        for line in here.into_iter().zip(&ways).flat_map(|(line, way)| std::iter::once(line).chain(way)) {
            if is_challenge(line) && !is_needed(line, self.renewed) {
                self.note(line.at(), "certificates come by themselves, so this path is not needed");
                continue;
            }
            let Some((sign, path)) = place(line) else {
                let sign = line.words.get(1).map_or("/", |word| &*word.text);
                let right = if matches!(sign, "~" | "~*") { format!("{sign} \\.png$") } else { "/images/".to_owned() };
                self.wrong(line.at(), "\"location\" needs one path", Fix::Line(format!("location {right} {{")));
                continue;
            };
            let is_path = path.text.starts_with('/') && !path.text.contains(['*', '{']);
            let (words, reach) = match sign {
                "~" | "~*" => (vec![word(&path, sign), self.regex(&path)], Reach::Pattern),
                "" if path.text.starts_with('@') => (vec![path.clone()], Reach::Named),
                "=" if is_path => (vec![path.clone()], Reach::Exact(path.text.clone())),
                "" | "^~" if is_path => {
                    let start = word(&path, format!("{}*", path.text));
                    let words = if sign.is_empty() { vec![start] } else { vec![word(&path, sign), start] };
                    (words, Reach::Start(path.text.clone()))
                }
                _ => {
                    let fix = Fix::Here(format!("/{}", path.text));
                    self.wrong(path.at, "a path begins with \"/\", so this is never asked for", fix);
                    continue;
                }
            };
            if *around == Reach::Pattern && reach != Reach::Pattern {
                let text = "nginx never looks into this block, because the one around it is a pattern. It is left out here too";
                self.note(line.at(), text);
                continue;
            }
            let below = level.below(line.block.as_deref().unwrap_or_default());
            let mut lines = Vec::new();
            self.settings(&below, &reach, &mut lines);
            self.steps(&below, &mut lines);
            self.answer(&below, line, &reach, &mut lines);
            self.locations(&below, &reach, &mut lines);
            out.push(Line { words, block: Some(lines), remarks: line.remarks.clone() });
        }
    }

    /// Who answers here.
    fn answer(&mut self, level: &Level, line: &Line, reach: &Reach, out: &mut Vec<Line>) {
        let here = &line.words[0];
        let here_is = |name: &str| level.here(&[name]).first().copied();
        // Folders. What the block has named is left out of the path, so it has to stand here.
        let folder = here_is("alias").or_else(|| here_is("root"));
        let has_app = level.up.is_some_and(|up| up.all().any(|up| ANSWERS.iter().any(|name| !up.here(&[name]).is_empty())));
        let is_site = *reach == Reach::Site;
        let purges = FAMILIES.iter().find_map(|family| here_is(&format!("{family}cache_purge"))).filter(|line| is_key(line));
        let answers = here_is("return").or(purges).or_else(|| ANSWERS.iter().find_map(|name| here_is(name)));
        // Whoever answers here does it for everything. nginx never sends a file from the folder beside it, and such a folder often has
        // the source of an application. It counts only for what is looked for, and where its name is filled in.
        let tries = here_is("try_files").filter(|_| answers.is_none_or(|line| line.name() != "return"));
        let needs_folder = answers.is_none_or(|line| line.name() == "fastcgi_pass") || tries.is_some() || is_about_folder(line);
        let folder = folder.or_else(|| level.one("root").filter(|_| is_site || has_app && answers.is_none()));
        if let Some(line) = folder.filter(|_| needs_folder) {
            let Some(to) = line.words.get(1) else { return };
            let mut to = self.fill(to);
            let before = to.text.trim_end_matches('/').to_owned();
            let is_alias = line.name() == "alias";
            let mut name = "files";
            to.text = match reach {
                Reach::Start(path) if !is_alias => format!("{before}{}", path.trim_end_matches('/')),
                Reach::Exact(path) if !is_alias => format!("{before}{}", &path[..path.rfind('/').unwrap_or(0)]),
                Reach::Exact(_) | Reach::Pattern if is_alias => {
                    name = "file";
                    to.text
                }
                // What follows `/docs` stands behind the slash or, without one, directly behind the name.
                Reach::Start(path) if !path.ends_with('/') && to.text.ends_with('/') => format!("{before}/"),
                _ => before,
            };
            if to.text.is_empty() {
                to.text = "/".to_owned();
            }
            // nginx joins them as they stand: "alias /var/www/files" and "a.txt" are "/var/www/filesa.txt".
            if is_alias && matches!(reach, Reach::Start(path) if path.ends_with('/')) && !line.words[1].text.ends_with('/') {
                let folder = &to.text;
                self.note(
                    line.at(),
                    format!(
                        "the files in {folder} are delivered here. nginx finds none of them, because this path has no slash at its end"
                    ),
                );
            }
            out.push(make(line, name, vec![to]));
        }
        if let Some(line) = tries {
            let mut words = self.fills(&line.words[1..]);
            if let Some(last) = words.last_mut() {
                last.text = last.text.trim_start_matches('=').replace("?{query}", "{?query}");
            }
            out.push(make(line, "try", words));
        }
        let before = out.len();
        let Some(line) = answers else {
            if is_site && level.one("root").is_none() {
                out.push(make(line, "respond", vec![word(here, "404")]));
            }
            return;
        };
        match line.name() {
            name if name.ends_with("_cache_purge") => {
                let mut key = self.fill(&line.words[2]);
                if line.words.get(3).is_some_and(|word| word.text == "purge_all") {
                    key.text = "*".to_owned();
                }
                let words = vec![line.words[1].clone(), key, word(here, "or"), word(here, missing(level))];
                out.push(make(line, "purge", words));
            }
            "return" if line.words.len() > 1 => {
                // nginx answers here before it asks who somebody is.
                if *reach != Reach::If {
                    let open: [(&[&str], &str, &str); 5] = [
                        (&["allow", "deny"], "allow", "all"),
                        (&["auth_basic", "auth_oidc"], "login", "off"),
                        (&["auth_jwt"], "token", "off"),
                        (&["auth_request"], "ask", "off"),
                        (&["limit_req", "limit_conn"], "limit", "none"),
                    ];
                    for (names, own, word_) in open {
                        if !level.list(names).is_empty() {
                            out.retain(|line| line.name() != own && !(own == "allow" && line.name() == "deny"));
                            out.push(make(line, own, vec![word(here, word_)]));
                        }
                    }
                }
                let answer = self.respond(line);
                out.push(answer);
            }
            "proxy_pass" => {
                let Some(to) = line.words.get(1) else { return };
                let after = to.text.split_once("://").map_or(&*to.text, |(_, rest)| rest);
                let path = after.find('/').filter(|_| !after.starts_with("unix:")).map(|at| &after[at..]);
                let has_variables = to.text.contains('$');
                let mut to = to.clone();
                if let Some(path) = path.filter(|path| has_variables && !path.contains('$')).map(str::to_owned) {
                    // With a variable in the address, nginx sends every request to this one path, and without its query.
                    if !matches!(reach, Reach::Exact(_)) {
                        self.note(line.at(), format!("because of the variable in the address, every request goes to {path}, as in nginx"));
                    }
                    to.text.truncate(to.text.len() - path.len());
                    out.push(make(line, "rewrite", vec![word(&to, "^"), word(&to, format!("{path}?")), word(&to, "stop")]));
                }
                let mut to = self.fill(&to);
                if level.word("proxy_http_version").is_some_and(asks_http2) {
                    let own = to.text.split_once("://").and_then(|(scheme, rest)| match scheme {
                        "http" => Some(format!("h2c://{rest}")),
                        "https" => Some(format!("h2://{rest}")),
                        _ => None,
                    });
                    let Some(own) = own else {
                        let text = "whether the way to an application with HTTP/2 is encrypted has to be known before a request comes, so \
                                    http:// or https:// stands before the variable and not in it";
                        let bare = line.words[1].text.split_once("://").map_or(&*line.words[1].text, |(_, rest)| rest);
                        self.wrong(line.at(), text, Fix::Do(format!("Take it out of the variable, and write: proxy_pass http://{bare};")));
                        return;
                    };
                    to.text = own;
                } else if let Some(rest) = to.text.strip_prefix("http://").map(str::to_owned) {
                    to.text.clone_from(&rest);
                    // A group knows its ports. Without a port, an address has 80.
                    let end = rest.find('/').unwrap_or(rest.len());
                    let host = &rest[..end];
                    if !rest.starts_with("unix:") && !host.contains(':') && !host.contains('{') && !self.groups.contains(host) {
                        to.text = format!("{host}:80{}", &rest[end..]);
                    }
                }
                out.push(make(line, "app", vec![to]));
                self.inherited_headers(level, line, out);
            }
            "grpc_pass" => {
                let Some(to) = line.words.get(1) else { return };
                let is_same = |line: &Line| line.words.get(1).is_some_and(|name| name.text == to.text);
                let has_scheme = |line: &&Line| is_same(line) && line.words.get(2).is_some_and(|value| value.text.contains("://"));
                if to.text.starts_with('$') && level.list(&["set"]).iter().any(has_scheme) {
                    let text = "whether the way to the application is encrypted has to be known before a request comes, so grpc:// or \
                                grpcs:// stands before the variable and not in it";
                    self.wrong(line.at(), text, Fix::Do(format!("Take it out of \"set\", and write: grpc_pass grpc://{};", to.text)));
                    return;
                }
                let mut to = self.fill(to);
                if !["grpc://", "grpcs://"].iter().any(|scheme| to.text.starts_with(scheme)) {
                    to.text.insert_str(0, "grpc://");
                }
                out.push(make(line, "app", vec![to]));
                self.inherited_headers(level, line, out);
            }
            "fastcgi_pass" => self.php(level, line, out),
            "uwsgi_pass" | "scgi_pass" => self.program(level, line, out),
            "memcached_pass" => self.pages(level, line, out),
            name => {
                if name == "api" {
                    self.note(line.at(), API);
                }
                out.push(make(line, "metrics", if name == "stub_status" { vec![word(here, "short")] } else { Vec::new() }));
            }
        }
        Self::keep_remarks(line, before, out);
    }

    /// A local header list was handled with the other settings. Otherwise select the inherited list for this application.
    fn inherited_headers(&mut self, level: &Level, line: &Line, out: &mut Vec<Line>) {
        if self.is_piece || !level.here(&SET_HEADERS).is_empty() {
            return;
        }
        let other = if line.name() == "grpc_pass" { ["proxy_set_header", "proxy_pass"] } else { ["grpc_set_header", "grpc_pass"] };
        if level.has_above(&other) || !level.has_above(&SET_HEADERS) {
            self.app_headers(level, line, out);
        }
    }

    fn php(&mut self, level: &Level, line: &Line, out: &mut Vec<Line>) {
        let Some(to) = line.words.get(1) else { return };
        let to = self.fill(to);
        let params = params(level, "fastcgi_param");
        let script = params.iter().find(|(name, ..)| name.text == "SCRIPT_FILENAME");
        // An application in a container sees the folder at another place.
        let other_root =
            script.and_then(|(_, value, _)| value.text.strip_suffix("$fastcgi_script_name")).filter(|root| !root.contains('$'));
        let is_php = other_root.is_some() || script.is_none_or(|(name, value, _)| is_usual(&name.text, &value.text));
        let mut lines = Vec::new();
        if let (Some(root), Some((_, value, _))) = (other_root, script) {
            lines.push(make(line, "root", vec![word(value, root)]));
        } else if let Some((_, value, _)) = script.filter(|(_, value, _)| value.text.starts_with("$realpath_root") && is_php) {
            lines.push(make(line, "root", vec![word(value, "{root.real}")]));
        }
        if level.is_on("fastcgi_keep_conn") {
            lines.push(make(line, "keep", Vec::new()));
        }
        if let Some(index) = level.word("fastcgi_index").filter(|index| index.text != "index.php" || !is_php) {
            lines.push(make(line, "index", vec![index.clone()]));
        }
        if let Some(split) = level.word("fastcgi_split_path_info") {
            let is_known = matches!(
                &*split.text,
                "^(.+\\.php)(/.+)$" | "^(.+?\\.php)(/.*)$" | "^(.+\\.php)(/.*)$" | "^(.+?\\.php)(/.+)$" | "^(.+?\\.php)(|/.*)$"
            );
            if !is_known || !is_php {
                lines.push(make(line, "split", vec![split.clone()]));
            }
        }
        for param in params {
            let (name, value, _) = param;
            let is_root =
                other_root.is_some_and(|root| name.text == "SCRIPT_FILENAME" || name.text == "DOCUMENT_ROOT" && value.text == root);
            if !(is_php && (is_root || is_usual(&name.text, &value.text))) {
                lines.push(self.param(line, param));
            }
        }
        let block = Some(lines).filter(|lines| !lines.is_empty());
        out.push(Line { block, ..make(line, if is_php { "php" } else { "fastcgi" }, vec![to]) });
    }

    /// Pages from memcached. Their key is a variable in nginx, and stands behind the address here.
    fn pages(&mut self, level: &Level, line: &Line, out: &mut Vec<Line>) {
        let Some(to) = line.words.get(1) else { return };
        let is_key = |line: &Line| line.name() == "set" && line.words.get(1).is_some_and(|name| name.text == "$memcached_key");
        let has_key = |line: &Line| is_key(line) || line.name() == "if" && line.block.iter().flatten().any(is_key);
        if !level.all().any(|level| level.lines.iter().any(has_key)) {
            let fix = "Write set $memcached_key $uri; in front of this line, with the key under which the application stores its pages.";
            return self.wrong(line.at(), "nothing says which key memcached is asked for", Fix::Do(fix.to_owned()));
        }
        let mut words = vec![self.fill(to), self.fill(&word(to, "$memcached_key"))];
        if let Some(flag) = level.word("memcached_gzip_flag").filter(|flag| flag.text != "0") {
            words.extend([word(flag, "gzip"), flag.clone()]);
        }
        out.push(make(line, "memcached", words));
    }

    /// An application behind uwsgi or SCGI. One program has all the pages there, so nothing is said about scripts.
    fn program(&mut self, level: &Level, line: &Line, out: &mut Vec<Line>) {
        let (Some(to), Some((name, _))) = (line.words.get(1), line.name().split_once('_')) else { return };
        let mut to = self.fill(to);
        if to.text.starts_with("suwsgi://") {
            let fix =
                "Write the address without suwsgi:// if uWSGI runs on this machine, or let it speak HTTPS and write proxy_pass https://";
            return self.wrong(line.at(), "uWSGI is not asked over TLS", Fix::Do(fix.to_owned()));
        }
        if let Some(address) = to.text.strip_prefix("uwsgi://") {
            to.text = address.to_owned();
        }
        let mut lines = Vec::new();
        let modifiers = ["uwsgi_modifier1", "uwsgi_modifier2"].map(|key| level.word(key).filter(|_| name == "uwsgi"));
        if modifiers.iter().flatten().any(|word| word.text != "0") {
            let words = modifiers.map(|one| one.cloned().unwrap_or_else(|| word(&line.words[0], "0")));
            lines.push(make(line, "modifier", words.into()));
        }
        for param in params(level, &format!("{name}_param")) {
            let is_told = match (&*param.0.text, &*param.1.text) {
                ("PATH_INFO", value) => matches!(value, "$document_uri" | "$uri"),
                ("SCRIPT_NAME", value) => value.is_empty(),
                ("SCGI", _) => name == "scgi",
                ("SCRIPT_FILENAME" | "PATH_TRANSLATED", _) => false,
                (name, value) => is_usual(name, value),
            };
            if !is_told {
                lines.push(self.param(line, param));
            }
        }
        let block = Some(lines).filter(|lines| !lines.is_empty());
        out.push(Line { block, ..make(line, name, vec![to]) });
    }

    fn param(&mut self, line: &Line, (name, value, only_if_there): Param) -> Line {
        let mut words = vec![name.clone(), self.fill(value)];
        words.extend(only_if_there.then(|| word(name, "if-not-empty")));
        make(line, "param", words)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        load::load,
        model::{Answer, Config, Dialect, IN_MEMORY, Links},
        tree::write,
        value::Text,
    };

    /// What the file says in our language, and the problems and notes about it.
    pub(super) fn say(text: &str) -> (String, Vec<String>, Vec<String>) {
        let mut sources = Sources::default();
        let file = sources.add(Path::new("nginx.conf"), text.to_owned());
        let lines = parse(&sources, file).unwrap_or_else(|problem| panic!("{}", sources.show(&problem)));
        let new = translate(&lines);
        let texts = |all: &[Problem]| all.iter().map(|problem| problem.text.clone()).collect();
        (write(&new.lines), texts(&new.problems), texts(&new.notes))
    }

    /// The same without anything to complain about, read again by our own loader.
    pub(super) fn good(text: &str) -> (String, Config) {
        let (new, problems, _) = say(text);
        assert_eq!(problems, Vec::<String>::new(), "{new}");
        let mut sources = Sources::default();
        let file = sources.add(Path::new("new.conf"), new.clone());
        let lines = crate::tree::parse(&sources, file).unwrap_or_else(|problem| panic!("{}\n{new}", sources.show(&problem)));
        let config = load(&lines, std::path::Path::new("")).unwrap_or_else(|problems| panic!("{}\n{new}", sources.show(&problems[0])));
        (new, config.0)
    }

    fn block<'a>(text: &'a str, head: &str) -> &'a str {
        let start = text.find(head).unwrap_or_else(|| panic!("no {head} in\n{text}"));
        let end = text[start..].find("\n    }").map_or(text.len(), |end| start + end);
        &text[start..end]
    }

    #[test]
    fn programs_behind_uwsgi_and_scgi_come_along() {
        // As the file `uwsgi_params` of nginx says it, and what others add.
        let usual = "uwsgi_param QUERY_STRING $query_string; uwsgi_param REQUEST_METHOD $request_method; uwsgi_param CONTENT_TYPE \
            $content_type; uwsgi_param CONTENT_LENGTH $content_length; uwsgi_param REQUEST_URI $request_uri; uwsgi_param PATH_INFO \
            $document_uri; uwsgi_param DOCUMENT_ROOT $document_root; uwsgi_param SERVER_PROTOCOL $server_protocol; uwsgi_param \
            REQUEST_SCHEME $scheme; uwsgi_param HTTPS $https if_not_empty; uwsgi_param REMOTE_ADDR $remote_addr; uwsgi_param \
            REMOTE_PORT $remote_port; uwsgi_param SERVER_PORT $server_port; uwsgi_param SERVER_NAME $server_name;";
        let (new, config) = good(&format!(
            "http {{ upstream django {{ server unix:///run/django.sock; server 10.0.0.5:3031; }} server {{ listen 80; server_name a.example; \
             location / {{ {usual} uwsgi_pass django; uwsgi_read_timeout 300; uwsgi_buffering off; }} \
             location /shop/ {{ {usual} uwsgi_param SCRIPT_NAME /shop; uwsgi_param APP_ENV $http_x_env if_not_empty; uwsgi_modifier1 30; \
                 uwsgi_pass uwsgi://127.0.0.1:3032; }} \
             location /old {{ scgi_param SCGI 1; scgi_param PATH_INFO $uri; scgi_param SCRIPT_NAME \"\"; scgi_pass localhost:4000; }} }} }}"
        ));
        assert!(new.contains("uwsgi django\n") && new.contains("scgi localhost:4000\n"), "{new}");
        assert!(new.contains("uwsgi 127.0.0.1:3032 {") && new.contains("modifier 30 0"), "{new}");
        assert!(new.contains("param SCRIPT_NAME /shop") && new.contains("param APP_ENV {header.x-env} if-not-empty"), "{new}");
        assert_eq!(new.matches("param ").count(), 2, "what every program is told needs no line\n{new}");
        let kind =
            |path: &str| config.sites[0].find(path.as_bytes()).answer.fcgi().map(|fcgi| (fcgi.dialect, fcgi.modifiers, fcgi.params.len()));
        assert_eq!(kind("/a"), Some((Dialect::Uwsgi, [0, 0], 0)));
        assert_eq!(kind("/shop/a"), Some((Dialect::Uwsgi, [30, 0], 2)));
        assert_eq!(kind("/old"), Some((Dialect::Scgi, [0, 0], 0)));
        // nginx sends whoever asks for the address without its slash there.
        assert!(new.contains("/shop {\n        redirect /shop/{?query}\n"), "{new}");
        let problems = say("http { server { listen 80; location / { uwsgi_pass suwsgi://10.0.0.5:3031; } } }").1;
        assert_eq!(problems, ["uWSGI is not asked over TLS"]);
    }

    #[test]
    fn pages_come_from_memcached() {
        let (new, config) = good(
            "http { upstream cache { server 10.0.0.5:11211; server 10.0.0.6:11211; } server { listen 80; server_name a.example; \
             location / { set $memcached_key \"page:$uri?$args\"; memcached_pass cache; memcached_gzip_flag 2; \
                 memcached_connect_timeout 2s; memcached_read_timeout 5s; memcached_send_timeout 5s; memcached_bind 10.0.0.1; \
                 memcached_next_upstream error timeout not_found; error_page 404 502 504 = @shop; } \
             location /plain/ { set $memcached_key $request_uri; memcached_pass unix:/run/memcached.sock; } \
             location @shop { proxy_pass http://127.0.0.1:3000; } } }",
        );
        assert!(new.contains("memcached cache {memcached_key} gzip 2\n"), "{new}");
        assert!(new.contains("retry failure timeout 404"), "{new}");
        assert!(new.contains("memcached unix:/run/memcached.sock {memcached_key}\n"), "{new}");
        let kind = |path: &str| config.sites[0].find(path.as_bytes()).answer.fcgi().map(|fcgi| (fcgi.dialect, fcgi.gzip));
        assert_eq!(kind("/a"), Some((Dialect::Memcached, 2)));
        assert_eq!(kind("/plain/a"), Some((Dialect::Memcached, 0)));
    }

    #[test]
    fn each_application_inherits_only_the_headers_for_its_protocol() {
        let (_, config) = good(
            "http { proxy_set_header X-Web site; grpc_set_header X-Call service;
                server { listen 80;
                    location /web { grpc_set_header X-Call ignored; proxy_pass http://localhost:8000; }
                    location /rpc { proxy_set_header X-Web ignored; grpc_pass grpc://localhost:9000; }
                    location /other { grpc_set_header X-Other own; grpc_pass grpc://localhost:9000; }
                    location /default { proxy_pass http://localhost:8001; }
                } }",
        );
        for (path, name, value) in
            [("/web", "X-Web", "site"), ("/rpc", "X-Call", "service"), ("/other", "X-Other", "own"), ("/default", "X-Web", "site")]
        {
            let area = config.sites[0].find(path.as_bytes());
            let headers: Vec<_> = area.settings.app_headers.iter().filter(|(name, _)| name.starts_with("X-")).cloned().collect();
            assert_eq!(headers, [(name.to_owned(), Some(Text::fixed(value)))], "{path}");
        }

        let (_, config) = good(
            "http { proxy_set_header X-Web site; server { location /rpc/ { grpc_pass grpc://localhost:9000;
                location /rpc/web { proxy_pass http://localhost:8000; } } } }",
        );
        let has_web = |path: &str| config.sites[0].find(path.as_bytes()).settings.app_headers.iter().any(|(name, _)| name == "X-Web");
        assert!(!has_web("/rpc/"));
        assert!(has_web("/rpc/web"));
    }

    #[test]
    fn joined_prefix_modifier_means_the_same_as_a_separate_one() {
        let (new, _) = good("server { location ^~/docs/ { return 200 docs; } }");
        assert!(new.contains("^~ /docs/*"), "{new}");
    }

    #[test]
    fn repeated_index_and_error_pages_keep_the_first_match_at_the_nearest_level() {
        let (_, config) = good(
            "http { index outer.html; error_page 500 /outer; server { root /srv; index home.html; error_page 404 /home;
                location /docs/ { index first.html; index second.html last.html;
                    error_page 404 410 /first; error_page 404 403 =405 /second;
                    location /docs/sub/ { } } } }",
        );
        let site = &config.sites[0];
        assert_eq!(site.find(b"/").settings.index, [Text::fixed("home.html")]);
        for path in ["/docs/", "/docs/sub/"] {
            let settings = &site.find(path.as_bytes()).settings;
            assert_eq!(settings.index, ["first.html", "second.html", "last.html"].map(Text::fixed));
            let page = |status| settings.errors.iter().find(|page| page.statuses.contains(&status));
            assert_eq!(page(404).unwrap().to, Text::fixed("/first"));
            assert_eq!(page(410).unwrap().to, Text::fixed("/first"));
            assert_eq!(page(403).unwrap().to, Text::fixed("/second"));
            assert!(page(500).is_none());
        }
    }

    #[test]
    fn uploads_have_the_limit_of_nginx() {
        let site = "server { listen 80; server_name a.example; root /var/www; }";
        let (new, config) = good(&format!("http {{ {site} }}"));
        assert!(new.contains("upload 1MB") && config.sites[0].area.settings.upload == 1 << 20, "{new}");
        for text in [format!("http {{ client_max_body_size 8m; {site} }}"), site.to_owned()] {
            assert!(!good(&text).0.contains("upload 1MB"), "{text}");
        }
    }

    #[test]
    fn explicit_temporary_redirects_survive_an_https_site() {
        for (expected, rule) in [
            ("redirect 302 https://", "return 302 https://$host$request_uri"),
            ("redirect 302 https://", "return https://$host$request_uri"),
            ("rewrite ^/(.*)$ https://{host}/{1} 302", "rewrite ^/(.*)$ https://$host/$1 redirect"),
            ("rewrite ^/(.*)$ https://{host}/{1} 302", "rewrite ^/(.*)$ https://$host/$1"),
            ("redirect 307 https://", "return 307 https://$host$request_uri"),
            ("redirect 308 https://", "return 308 https://$host$request_uri"),
        ] {
            let (new, _) = good(&format!(
                "server {{ listen 80; server_name shop.example.com; {rule}; }}\n\
                 server {{ listen 443 ssl; server_name shop.example.com; root /shop; }}"
            ));
            assert!(new.contains(expected), "{rule}: {new}");
        }
    }

    #[test]
    fn a_site_of_every_day() {
        let (new, config) = good(
            r#"
            server {
                listen 80;
                listen [::]:80;
                server_name example.com www.example.com;
                return 301 https://$host$request_uri;
            }
            server {
                listen 443 ssl http2;
                listen [::]:443 ssl http2;
                server_name example.com www.example.com;
                ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;
                ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
                ssl_protocols TLSv1.2 TLSv1.3;
                root /var/www;
                client_max_body_size 50M;
                add_header X-Frame-Options "SAMEORIGIN" always;
                location / { try_files $uri $uri/ /index.php?$args; }
                location ~ \.php$ {
                    include snippets/fastcgi-php.conf;
                    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
                    fastcgi_pass unix:/run/php/php-fpm.sock;
                }
                location /api/ {
                    proxy_set_header Host $host;
                    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
                    proxy_set_header X-Forwarded-Proto $scheme;
                    proxy_set_header Upgrade $http_upgrade;
                    proxy_pass http://127.0.0.1:3000/;
                }
                location ~ /\.ht { deny all; }
            }"#
            .replace("include snippets/fastcgi-php.conf;", "")
            .as_str(),
        );
        let renewed = "certificate /etc/letsencrypt/live/example.com/fullchain.pem /etc/letsencrypt/live/example.com/privkey.pem renew";
        assert!(new.contains(renewed) && !new.contains("301"), "{new}");
        assert!(new.contains("example.com, www.example.com, https://* {"), "{new}");
        assert!(new.contains("try {path} {path}/ /index.php{?query}"), "{new}");
        assert!(new.contains("php unix:/run/php/php-fpm.sock"), "{new}");
        let api = block(&new, "/api/*");
        assert!(api.contains("app-header Host {host}") && api.contains("app-header -X-Forwarded-Host"), "{new}");
        assert!(new.contains("app 127.0.0.1:3000/"), "{new}");
        assert!(new.contains("upload 50MB") && new.contains("rules watch"), "{new}");
        assert_eq!(config.sites.len(), 1);
        assert_eq!(config.listeners.len(), 4);
    }

    #[test]
    fn no_line_takes_the_safe_key_exchange_away() {
        let with = |curves: &str| {
            let file = format!("server {{ listen 443 ssl; server_name a.test; ssl_certificate a; ssl_certificate_key b; {curves} }}");
            let notes = say(&file).2.iter().filter(|text| text.contains("quantum")).count();
            (good(&file).1.sites[0].tls.quantum_safe, notes)
        };
        assert_eq!(with(""), (false, 0));
        assert_eq!(with("ssl_ecdh_curve auto;"), (false, 0));
        assert_eq!(with("ssl_ecdh_curve X25519:prime256v1:secp384r1;"), (false, 1));
        assert_eq!(with("ssl_ecdh_curve ?X25519MLKEM768/X25519:secp384r1;"), (false, 0));
        assert_eq!(with("ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768; ssl_protocols TLSv1.2 TLSv1.3;"), (true, 0));
        assert_eq!(with("ssl_ecdh_curve X25519MLKEM768; ssl_protocols TLSv1.3;"), (true, 0));
    }

    #[test]
    fn http3_is_on_unless_the_file_says_no() {
        let with = |line: &str| {
            let file = format!("server {{ listen 443 ssl; server_name a.test; ssl_certificate a; ssl_certificate_key b; {line} }}");
            good(&file).1.sites[0].tls.http3
        };
        assert!(with(""));
        assert!(with("listen 443 quic reuseport; add_header Alt-Svc 'h3=\":443\"';"));
        assert!(!with("http3 off;"));
    }

    /// There a block says by itself what its application gets, and the headers of a visitor go to the others as they are.
    #[test]
    fn a_header_of_one_location_is_left_alone_in_the_others() {
        let file = "server { listen 80; location / { proxy_pass http://127.0.0.1:3000; }
            location /a/ { proxy_set_header X-User $remote_user; proxy_pass http://127.0.0.1:3000; }
            location /b/ { auth_request /may; auth_request_set $who $upstream_http_x_role; proxy_set_header X-Role $who;
                           proxy_pass http://127.0.0.1:3000; } }";
        assert_eq!(good(file).1.sites[0].told, Vec::<String>::new());
    }

    #[test]
    fn a_server_in_front_says_who_comes() {
        let with = |lines: &str| {
            let file = format!("server {{ listen 8080 proxy_protocol; server_name a.test; {lines} return 200; }}");
            let config = good(&file).1;
            let settings = &config.sites[0].area.settings;
            assert!(config.listeners[0].proxy);
            (settings.trust_front.as_ref().unwrap().len(), settings.trust.len(), settings.trust_header.clone())
        };
        assert_eq!(with("set_real_ip_from 10.0.0.0/8; set_real_ip_from unix:; real_ip_header proxy_protocol;"), (2, 0, None));
        // Everybody who reaches the port could say to be anybody, so nginx does not believe the PROXY protocol without both lines.
        assert_eq!(with(""), (0, 0, None));
        assert_eq!(with("real_ip_header proxy_protocol;"), (0, 0, None));
        assert_eq!(with("set_real_ip_from 10.0.0.0/8; real_ip_header X-Real-IP;"), (0, 1, Some("x-real-ip".to_owned())));
    }

    #[test]
    fn only_the_last_address_counts_unless_the_file_says_otherwise() {
        let with = |above: &str, lines: &str| {
            let inner = "real_ip_header X-Forwarded-For; set_real_ip_from 10.0.0.0/8;";
            let file = format!("{above} server {{ listen 8080; server_name a.test; {inner} location / {{ {lines} return 200; }} }}");
            let config = good(&file).1;
            config.sites[0].find(b"/a").settings.trust_last
        };
        assert!(with("", "") && with("", "real_ip_recursive off;") && with("real_ip_recursive on;", "real_ip_recursive off;"));
        assert!(
            !with("real_ip_recursive on;", "")
                && !with("", "real_ip_recursive on;")
                && !with("real_ip_recursive off;", "real_ip_recursive on;")
        );
    }

    #[test]
    fn folders_of_blocks() {
        let (new, _) = good(
            r#"server {
                server_name a.test;
                root /var/www;
                location /img/ { root /data; }
                location /docs { alias /var/manual/; }
                location = /favicon.ico { alias /var/icons/f.ico; }
                location = /a/robots.txt { root /var/x; }
                location ~ ^/u/(.+\.png)$ { alias /var/users/$1; }
            }"#,
        );
        for line in
            ["files /data/img", "files /var/manual", "file /var/icons/f.ico", "files /var/x/a", "file /var/users/{1}", "files /var/www"]
        {
            assert!(new.contains(line), "{line}\n{new}");
        }
    }

    #[test]
    fn a_folder_beside_an_answer_is_never_sent() {
        let (new, config) = good(
            r#"
            server { listen 80; server_name old.test; root /data/old; index index.php; return 410 "gone"; }
            server {
                listen 80;
                server_name a.test;
                root /var/www;
                location /moved/ { root /data/moved; try_files $uri =404; return 301 /new/; }
                location /shop/ { root /data/shop; proxy_pass http://127.0.0.1:3000; }
                location /alias/ { alias /data/shop/; proxy_pass http://127.0.0.1:3000; }
                location /look/ { root /data/look; try_files $uri @shop; proxy_pass http://127.0.0.1:3000; }
                location /told/ { root /data/told; proxy_set_header X-Root $document_root; proxy_pass http://127.0.0.1:3000; }
                location /php/ { root /data/php; fastcgi_pass 127.0.0.1:9000; }
                location /outer/ { root /data/outer; proxy_pass http://127.0.0.1:3000; location /outer/img/ { expires 1d; } }
                location @shop { proxy_pass http://127.0.0.1:3000; }
            }"#,
        );
        for folder in ["/data/old", "/data/moved", "/data/shop"] {
            assert!(!new.contains(folder), "{folder}\n{new}");
        }
        assert!(new.contains("files /data/outer/outer/img"), "{new}");
        let find = |path: &str| config.sites[1].find(path.as_bytes());
        for path in ["/shop/a", "/alias/a", "/look/a", "/told/a", "/php/a.php", "/outer/a"] {
            assert!(matches!(find(path).answer, Answer::App(_)), "{path}\n{new}");
        }
        assert!(find("/look/a").settings.tries.is_some() && find("/told/a").settings.tries.is_none());
        assert!(matches!(config.sites[0].find(b"/index.php").answer, Answer::Respond(_)));
        assert!(matches!(find("/moved/a").answer, Answer::Respond(_)) && find("/moved/a").settings.tries.is_none());
        assert!(matches!(find("/outer/img/a").answer, Answer::Files) && matches!(find("/other").answer, Answer::Files));
    }

    #[test]
    fn a_path_without_its_slash_leads_to_the_application() {
        let new = good(
            "server { listen 8080; server_name a.test; deny 10.0.0.1; location / { proxy_pass http://127.0.0.1:1; }
                location /shop/ { proxy_pass http://127.0.0.1:1; location /shop/in/ { fastcgi_pass 127.0.0.1:1; } }
                location ~ ^/shop$ { return 403; }
                location ^~ '/a b/' { proxy_pass http://127.0.0.1:1; }
                location /own/ { proxy_pass http://127.0.0.1:1; } location = /own { return 200; }
                location /near/ { proxy_pass http://127.0.0.1:1; } location /near { return 200; }
                location /inner/ { internal; proxy_pass http://127.0.0.1:1; }
                location /files/ { root /w; } }",
        )
        .0;
        let sent: Vec<_> = new.lines().map(str::trim).filter(|line| line.starts_with("redirect")).collect();
        assert_eq!(sent, ["redirect /shop/in/{?query}", "redirect /shop/{?query}", "redirect /a%20b/{?query}"], "{new}");
        assert!(block(&new, "/shop {").contains("allow all"), "{new}");
        assert!(block(&new, "/inner {").contains("respond 404"), "{new}");
    }

    #[test]
    fn a_sign_is_only_taken_away_once() {
        let heads = |heads: &str| {
            let blocks: String = heads.lines().map(|head| format!("location {head} {{ return 404; }}")).collect();
            let new = good(&format!("server {{ server_name a.test; root /w; {blocks} }}")).0;
            new.lines()
                .filter(|line| line.starts_with("    ") && line.ends_with('{'))
                .map(|line| line.trim().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(heads("~* ~$\n~* \\.bak$\n~*\\.old$"), ["~* ~$ {", "~* \\.bak$ {", "~* \\.old$ {"]);
        assert_eq!(heads("~ ~$\n~ \\.a$\n~\\.b$"), ["~ ~$ {", "~ \\.a$ {", "~ \\.b$ {"]);
        assert_eq!(heads("= /a\n=/b\n/~c"), ["/a {", "/b {", "/~c* {"]);
    }

    #[test]
    fn a_server_that_is_back_starts_slowly_and_the_fastest_gets_most() {
        let (new, config) = good(
            "upstream shop { zone s 64k; least_time last_byte inflight; server 10.0.0.5:80 slow_start=30s; server 10.0.0.6:80 slow_start=0; } server { location / { proxy_pass http://shop; } }",
        );
        assert!(new.contains("10.0.0.5:80 slow-start 30s\n") && new.contains("10.0.0.6:80\n") && new.contains("pick fastest"), "{new}");
        let group = &config.groups[0];
        assert_eq!(group.pick, crate::model::Pick::Fastest);
        assert_eq!([0, 1].map(|n| group.members[n].slow_start.as_secs()), [30, 0]);
    }

    /// The files of Nginx Proxy Manager: each site brings the same tables along, and a site for nobody has a name of its own.
    #[test]
    fn what_programs_write_that_keep_a_file_for_each_site() {
        let site = |name: &str, age: u32| {
            format!(
                "map $scheme $hsts {{ https \"max-age={age}\"; }}
                server {{ listen 80; server_name {name}; add_header Strict-Transport-Security $hsts;
                    location / {{ proxy_pass http://127.0.0.1:3000; }} location /a/ {{ expires @30m; root /var/www; }} }}"
            )
        };
        let local = "server { listen 443 ssl default_server; server_name localhost; ssl_reject_handshake on; return 444; }";
        let (new, _) = good(&format!("http {{ {} {} {local} }}", site("a.example.com", 1), site("b.example.com", 2)));
        assert_eq!((new.matches("map {hsts}").count(), new.contains("max-age=2"), new.contains("max-age=1")), (1, true, false), "{new}");
        assert!(new.contains("expires at 00:30") && !new.contains("localhost"), "{new}");
        for (theirs, ours) in [("@3h", "at 03:00"), ("@23h59m30s", "at 23:59:30"), ("@0", "at 00:00")] {
            let (new, _) = good(&format!("server {{ listen 80; server_name a.test; root /var/www; expires {theirs}; }}"));
            assert!(new.contains(&format!("expires {ours}\n")), "{new}");
        }
        assert_eq!(say("server { listen 80; root /var/www; expires @24h; }").1.len(), 1);
        // One that others can ask for stays, whatever it does with them.
        assert!(say("server { listen 443 ssl; server_name a.example.com; return 444; }").0.contains("a.example.com"));
    }

    #[test]
    fn groups_maps_and_limits() {
        let (new, config) = good(
            r#"
            upstream shop { least_conn; server 10.0.0.5:8080 weight=3 max_fails=2 fail_timeout=10s; server 10.0.0.6; keepalive 32; }
            map $http_user_agent $mobile { default 0; ~*(android|iphone) 1; }
            map $host $client { default a; .example.org b; \default c; "\~x" d; =e f; "~*a \"b" g; '~ c' h; }
            geo $inner { default 0; 10.0.0.0/8 1; }
            limit_req_zone $binary_remote_addr zone=each:10m rate=10r/s;
            limit_conn_zone $server_name zone=all:10m;
            log_format short '$remote_addr "$request" $status $unknown_thing';
            server {
                listen 8080;
                server_name shop.test;
                access_log /var/log/shop.log short if=$mobile;
                location / {
                    limit_req zone=each burst=20 nodelay;
                    limit_conn all 100;
                    proxy_set_header X-Mobile $mobile;
                    proxy_set_header X-Client $client;
                    proxy_set_header Host $host;
                    proxy_pass http://shop;
                }
            }"#,
        );
        for line in [
            "pick least-busy",
            "10.0.0.5:8080 weight 3 failures 2 pause 10s",
            "10.0.0.6:80",
            "limit 10/s per {client} burst 20 as each",
            "limit 100 connections per {site} as all",
            "limit-status 503",
            "map {client_} from {host}",
            "\"default\" c",
            "\"~x\" d",
            "\"=e\" f",
            r#"~* "a \"b" g"#,
            "~ \" c\" h",
            "app-header X-Client {client_}",
            "by address",
            "app shop",
        ] {
            assert!(new.contains(line), "{line}\n{new}");
        }
        assert_eq!(config.groups.len(), 1);
        let map = config.maps.iter().find(|map| map.name == "client_").unwrap();
        let mut exact: Vec<_> = map.exact.keys().map(|key| String::from_utf8_lossy(key)).collect();
        exact.sort();
        assert_eq!((map.patterns.len(), exact.join(" ")), (2, ".example.org =e default ~x".to_owned()));
    }

    #[test]
    fn a_limit_and_its_queue_come_along() {
        let shop = |lines: &str| {
            let site = "server { listen 8080; server_name shop.test; location / { proxy_pass http://shop; } }";
            format!("upstream shop {{ {lines} }} {site}")
        };
        let file =
            "zone shop 64k; queue 50 timeout=10s; server 10.0.0.5:8080 max_conns=100 weight=2; server 10.0.0.6:8080 max_conns=0 backup;";
        let (new, config) = good(&shop(file));
        for line in ["10.0.0.5:8080 limit 100 weight 2", "10.0.0.6:8080 backup", "queue 50 10s"] {
            assert!(new.contains(line), "{line}\n{new}");
        }
        let group = &config.groups[0];
        assert_eq!(group.members.iter().map(|member| member.limit).collect::<Vec<_>>(), [100, 0]);
        assert_eq!(group.queue, Some((50, std::time::Duration::from_secs(10))));
        let of_workers = "this limit holds for all workers together. Without \"zone\", each worker of nginx counts for itself";
        assert!(!say(&shop(file)).2.iter().any(|text| text == of_workers));

        let file = shop("server 10.0.0.5:8080 max_conns=100; queue 50;");
        assert!(good(&file).0.contains("queue 50 60s"));
        assert!(say(&file).2.iter().any(|text| text == of_workers));

        let file = shop("server 10.0.0.5:8080 max_conns=0; queue 50;");
        assert!(!good(&file).0.contains("queue"));
        let why = "\"queue\" is not needed: no server here has \"max_conns\", so no request has to wait for one";
        assert!(say(&file).2.iter().any(|text| text == why));
    }

    #[test]
    fn visitors_stay_with_one_address() {
        let shop = |lines: &str| {
            let site = "server { listen 8080; server_name shop.test; location / { proxy_pass http://shop; } }";
            format!("upstream shop {{ server 10.0.0.5:8080 route=a; server 10.0.0.6:8080 sid=b; {lines} }} {site}")
        };
        let sticky = |lines: &str| good(&shop(lines)).1.groups[0].sticky.clone().unwrap();
        let hour = std::time::Duration::from_secs(3600);
        let named = |name: &str, time| (name.to_owned(), time);
        assert_eq!(sticky("sticky cookie srv_id;"), named("srv_id", None));
        assert_eq!(sticky("sticky cookie srv_id expires=1h path=/ httponly secure samesite=strict;"), named("srv_id", Some(hour)));
        assert_eq!(sticky("sticky cookie srv_id expires=max;"), named("srv_id", Some(hour * 24 * 3650)));
        assert_eq!(sticky("sticky cookie srv_id max-age=3600; sticky_secret x; sticky_strict off;"), named("srv_id", Some(hour)));
        assert!(say(&shop("sticky cookie srv_id expires=1h httponly;")).2.iter().all(|text| !text.contains("cookie")));

        // What the application says about its sessions is not read. The visitor stays all the same.
        for lines in
            ["sticky learn create=$upstream_cookie_sid lookup=$cookie_sid zone=sessions:1m;", "sticky route $cookie_route $arg_route;"]
        {
            assert_eq!(sticky(lines), named("shop-server", None));
            assert!(say(&shop(lines)).2.iter().any(|text| text.contains("by a cookie of jetgate, \"shop-server\"")), "{lines}");
        }
        let notes = say(&shop("sticky cookie srv_id domain=.shop.test samesite=none;")).2.join("\n");
        assert!(notes.contains("not for all of .shop.test") && notes.contains("from a page of another site"), "{notes}");

        let by_header = "sticky learn create=$upstream_http_x_session lookup=$http_x_session zone=sessions:1m;";
        for lines in [by_header, "sticky cookie;", "sticky_strict on;", "server 10.0.0.7:8080 drain;"] {
            assert_eq!(say(&shop(lines)).1.len(), 1, "{lines}");
        }
    }

    #[test]
    fn an_application_with_http2_is_asked_over_it() {
        let group = "upstream shop { server 10.0.0.5:8080; }";
        for (theirs, own) in [
            ("http://10.0.0.5:3000", "h2c://10.0.0.5:3000"),
            ("http://shop.internal/a/", "h2c://shop.internal/a/"),
            ("http://shop", "h2c://shop"),
            ("https://10.0.0.5", "h2://10.0.0.5"),
            ("http://unix:/run/app.sock:/a/", "h2c://unix:/run/app.sock:/a/"),
            ("http://$host.internal", "h2c://{host}.internal"),
        ] {
            let read = |above: &str, site: &str, here: &str| {
                let text = format!("{above} {group} server {{ listen 80; {site} location / {{ {here} proxy_pass {theirs}; }} }}");
                let (new, config) = good(&text);
                let app = new.lines().find_map(|line| line.trim().strip_prefix("app ")).unwrap_or_default().to_owned();
                let is_http2 = matches!(&config.sites[0].find(b"/").answer, crate::model::Answer::App(app) if app.is_http2());
                assert_eq!(is_http2, app == own, "{new}");
                (new, is_http2)
            };
            let (new, is_http2) = read("proxy_http_version 2;", "", "");
            assert!(is_http2 && read("", "proxy_http_version 2;", "").1 && read("", "", "proxy_http_version 2.0;").1, "{new}");
            let (old, is_http2) = read("proxy_http_version 2;", "proxy_http_version 1.1;", "");
            assert!(!is_http2, "{old}");
            if theirs.starts_with("https") {
                assert_eq!(new, old.replace("app https://", "app h2://"));
            }
        }
        let (_, problems, notes) =
            say("server { listen 80; proxy_http_version 2; set $to http://10.0.0.5:3000; location / { proxy_pass $to; } }");
        assert!(problems.len() == 1 && problems[0].contains("stands before the variable"), "{problems:?}");
        assert!(!notes.iter().any(|note| note.contains("proxy_http_version")), "{notes:?}");
    }

    #[test]
    fn calls_with_grpc_go_to_the_application() {
        let block = |lines: &str| {
            let head = "upstream calls { server 10.0.0.5:50051; } server { listen 80; server_name a.test; location /shop.Cart/ {";
            let (new, config) = good(&format!("{head} {lines} }} }}"));
            let found = config.sites[0].find(b"/shop.Cart/Get").clone();
            assert!(matches!(&found.answer, crate::model::Answer::App(app) if app.is_grpc()), "{new}");
            let line = new.lines().find(|line| line.trim_start().starts_with("app ")).map(|line| line.trim().to_owned());
            (line.unwrap_or_default(), found.settings.clone(), new)
        };
        for (theirs, own) in [
            ("grpc://127.0.0.1:50051", "grpc://127.0.0.1:50051"),
            ("127.0.0.1:50051", "grpc://127.0.0.1:50051"),
            ("grpcs://calls", "grpcs://calls"),
            ("calls", "grpc://calls"),
            ("unix:/run/calls.sock", "grpc://unix:/run/calls.sock"),
            ("grpc://$http_x_to.internal", "grpc://{header.x-to}.internal"),
        ] {
            assert_eq!(block(&format!("grpc_pass {theirs};")).0, format!("app {own}"));
        }
        let (_, settings, new) = block("grpc_pass calls; grpc_read_timeout 1h; grpc_connect_timeout 3s; grpc_set_header X-A b;");
        assert!(
            settings.times.is_answer_chosen && settings.times.answer.as_secs() == 3600 && settings.times.connect.as_secs() == 3,
            "{new}"
        );
        assert!(new.contains("app-header X-A b"), "{new}");
        assert!(!block("grpc_pass calls;").1.times.is_answer_chosen);
        let (_, problems, _) = say("server { listen 80; set $to grpcs://10.0.0.5:443; location / { grpc_pass $to; } }");
        assert!(problems.len() == 1 && problems[0].contains("stands before the variable"), "{problems:?}");
    }

    #[test]
    fn checks_move_to_the_group() {
        let checks = |lines: &str, location: &str| {
            let (new, config) = good(&format!(
                "{lines}
                upstream shop {{ zone shop 64k; server 10.0.0.5:8080; }}
                server {{ listen 80; server_name shop.test; location / {{ {location} }} }}"
            ));
            let line = new.lines().find(|line| line.trim_start().starts_with("check")).map(|line| line.trim().to_owned());
            assert_eq!(line.is_some(), config.groups[0].check.is_some(), "{new}");
            line.unwrap_or_default()
        };
        assert_eq!(checks("", "proxy_pass http://shop;"), "");
        assert_eq!(checks("", "proxy_pass http://shop; health_check;"), "check / every 5s fails 1 passes 1");
        let more = "proxy_pass http://shop; proxy_set_header Host shop.test; health_check uri=/up interval=10 fails=3 passes=2 jitter=1s;";
        assert_eq!(checks("", more), "check /up every 10 fails 3 passes 2 host shop.test");
        let both = "grpc_set_header Host rpc.test; proxy_set_header Host shop.test; proxy_pass http://shop; health_check;";
        assert_eq!(checks("", both), "check / every 5s fails 1 passes 1 host shop.test");
        let good = "proxy_pass http://shop; proxy_set_header Host $host; health_check match=good;";
        assert_eq!(checks("match good { status 200; }", good), "check / every 5s fails 1 passes 1 status 200");
        assert_eq!(checks("match good { status 200-399 404; }", good), "check / every 5s fails 1 passes 1 status 200-399 404");
        assert_eq!(checks("match good { status ! 500-599; }", good), "check / every 5s fails 1 passes 1 status 100-499");
        let grpc = "grpc_pass grpc://shop; health_check type=grpc grpc_service=shop.Cart grpc_status=12 mandatory;";
        assert_eq!(checks("", grpc), "check grpc shop.Cart status 12 every 5s fails 1 passes 1");
        // Nobody can ask for a path in FastCGI.
        assert_eq!(checks("", "fastcgi_pass shop; health_check uri=/up;"), "check every 5s fails 1 passes 1");
        let (new, problems, notes) = say("match good { status 200; body ~ fine; }
            upstream shop { server 10.0.0.5:8080; }
            server { listen 80; location / { proxy_pass http://shop; health_check match=good port=8081 mandatory; } }");
        assert_eq!(problems, ["jetgate cannot do \"port=8081\" in a check"], "{new}");
        assert!(notes.iter().any(|note| note.contains("looks at the status only, and not at \"body\"")), "{notes:?}");
        assert!(notes.iter().any(|note| note.contains("\"mandatory\" is not needed")), "{notes:?}");
    }

    #[test]
    fn returns_come_before_the_question_who_somebody_is() {
        let (new, _) = good(
            r#"server {
                listen 80 default_server;
                auth_basic "Staff";
                auth_basic_user_file /etc/users;
                allow 10.0.0.0/8;
                deny all;
                location / { proxy_pass http://127.0.0.1:9000; }
                location = /health { return 200 "fine"; }
                location /old/ { return 301 https://new.test$request_uri; }
            }"#,
        );
        let health = block(&new, "/health");
        assert!(health.contains("login off") && health.contains("allow all") && health.contains("respond 200 fine"), "{new}");
        assert!(new.contains("redirect https://new.test{uri}"), "{new}");
        assert!(new.contains("login /etc/users Staff"), "{new}");
    }

    #[test]
    fn steps_and_conditions() {
        let (new, _) = good(
            r#"server {
                server_name steps.test;
                root /var/www;
                set $skip 0;
                if ($request_method = POST) { set $skip 1; }
                if ($http_cookie ~* "session") { set $skip 1; }
                if (!-e $request_filename) { rewrite ^/(.*)$ /index.php?q=$1 last; }
                rewrite "^/a/(\d{2})$" /b/$1 permanent;
                location ~ ^/(?<user>[a-z]+)/$ { add_header X-Who $user; }
            }"#,
        );
        for line in [
            "set {skip} 0",
            "if {method} is POST",
            "~* session",
            "if not exists {file}",
            "rewrite ^/(.*)$ /index.php?q={1} again",
            "/b/{1} 301",
            "header +X-Who {user_} ok",
            "(?<user_>[a-z]+)",
        ] {
            assert!(new.contains(line), "{line}\n{new}");
        }
    }

    /// A newer nginx may know more words behind a line. They are not left out without a word about it.
    #[test]
    fn a_word_that_is_new_behind_a_line_is_said() {
        let file = |lines: &str| {
            format!(
                "limit_req_zone $binary_remote_addr zone=one:1m rate=5r/s; server {{ listen 80; {lines} proxy_pass http://127.0.0.1:1; }}"
            )
        };
        for (line, strange) in [
            ("listen 443 quic quick;", "\"quick\" behind \"listen\""),
            ("listen 81 cork=yes;", "\"cork=yes\" behind \"listen\""),
            ("limit_req zone=one burst=10 later;", "\"later\" behind \"limit_req\""),
            ("add_header X-A b sometimes;", "\"sometimes\" behind \"add_header\""),
            ("proxy_read_timeout 60s soft;", "\"soft\" behind \"proxy_read_timeout\""),
            ("proxy_next_upstream error http_418;", "\"http_418\" behind \"proxy_next_upstream\""),
            ("gzip auto;", "\"auto\" behind \"gzip\""),
            ("gzip ALWAYS;", "\"ALWAYS\" behind \"gzip\""),
        ] {
            let (_, problems, _) = say(&file(line));
            assert!(problems.iter().any(|problem| problem.contains(strange)), "{line}: {problems:?}");
        }
        for line in
            ["limit_req zone=one burst=10 nodelay;", "add_header X-A b always;", "access_log /tmp/x combined buffer=32k;", "gzip on;"]
        {
            assert_eq!(say(&file(line)).1, Vec::<String>::new(), "{line}");
        }
    }

    /// Whatever stands in a file of nginx, somebody has decided what becomes of it.
    #[test]
    fn every_line_of_nginx_has_an_answer() {
        let list = include_str!("../tests/nginx-directives.txt");
        let has_answer = |name: &str| {
            // Some may only stand in one place.
            let places = [
                format!("{name} a b;"),
                format!("server {{ {name} a b; }}"),
                format!("server {{ location / {{ {name} a b; }} }}"),
                format!("upstream u {{ {name} a b; }}"),
                format!("events {{}} {name} a b; http {{}}"),
                format!("stream {{ {name} a b; }}"),
            ];
            places.iter().any(|text| !say(text).1.iter().any(|problem| problem.contains("jetgate does not know the line")))
        };
        // If the message gets other words, this test must not go on without them.
        assert!(!has_answer("line_that_nobody_has"));
        let names = list.lines().filter(|line| !line.starts_with('#')).flat_map(|line| line.split_once(": ").unwrap().1.split(' '));
        let unknown: Vec<&str> = names.filter(|name| !has_answer(name)).collect();
        assert_eq!(unknown, Vec::<&str>::new());
    }

    #[test]
    fn a_block_that_nginx_never_reaches_is_left_out() {
        let file = r"server { server_name x.test; location ~ ^/in/ { location /in/a/ { } location = /in/b { } location ~ c$ { } } }";
        let (new, _) = good(file);
        assert!(new.contains("~ ^/in/") && new.contains("~ c$") && !new.contains("/in/a") && !new.contains("/in/b"), "{new}");
        assert_eq!(say(file).2.iter().filter(|text| text.contains("nginx never looks into this block")).count(), 2);
    }

    #[test]
    fn names_of_headers_pass_as_the_file_says() {
        let site =
            |line: &str| format!("server {{ {line} listen 8080; server_name a.test; location / {{ proxy_pass http://127.0.0.1:1; }} }}");
        for lines in
            ["underscores_in_headers on;", "ignore_invalid_headers off;", "ignore_invalid_headers off; underscores_in_headers off;"]
        {
            let new = good(&format!("{lines} {}", site(""))).0;
            assert_eq!(new.matches("app-underscore on").count(), 1, "{new}");
            let new = good(&site(lines)).0;
            assert_eq!(new.matches("app-underscore on").count(), 1, "{new}");
        }
        let new = good(&format!("underscores_in_headers on; {}", site("underscores_in_headers off;"))).0;
        assert!(new.contains("app-underscore on") && new.contains("app-underscore off"), "{new}");
        let new = good(&format!("underscores_in_headers off; ignore_invalid_headers on; {}", site(""))).0;
        assert!(!new.contains("app-underscore"), "{new}");
    }

    #[test]
    fn cookies_of_an_application_are_changed() {
        let file = r#"server { server_name x.test; proxy_cookie_domain inner.test x.test; proxy_cookie_flags ~ secure;
            location / { proxy_pass http://127.0.0.1:1; proxy_cookie_path /app/ /; proxy_cookie_path ~^/Old(.*) "$1; HttpOnly"; }
            location /b/ { proxy_pass http://127.0.0.1:2; proxy_cookie_domain off; proxy_cookie_flags one nosecure SameSite=Lax; }
            location /c/ { proxy_pass http://127.0.0.1:3; proxy_cookie_flags off; }
            location /d/ { proxy_pass http://127.0.0.1:4; } }"#;
        let (new, checked) = good(file);
        let lines: Vec<_> = new.lines().map(str::trim).filter(|line| line.starts_with("app-cookie")).collect();
        let (domain, all) = ("app-cookie domain inner.test x.test", "app-cookie flags * secure");
        let paths = ["app-cookie path /app/ /", "app-cookie path ~ ^/Old(.*) \"{1}; HttpOnly\""];
        let of_b = ["app-cookie off", "app-cookie flags one -secure same-site lax"];
        assert_eq!(lines, [&[domain, all, domain][..], &paths, &[all], &of_b, &[domain]].concat());
        let cookies = |path: &str| checked.sites[0].find(path.as_bytes()).settings.cookies.clone();
        let count = |path: &str| [cookies(path).domains.len(), cookies(path).paths.len(), cookies(path).flags.len()];
        assert_eq!([count("/"), count("/b/"), count("/c/"), count("/d/")], [[1, 2, 1], [0, 0, 1], [1, 0, 0], [1, 0, 1]]);
        let (_, problems, _) = say("server { proxy_cookie_flags one $flag; location / { proxy_pass http://127.0.0.1:1; } }");
        assert!(problems[0].contains("jetgate cannot choose the flags of a cookie with a variable"), "{problems:?}");
    }

    #[test]
    fn connections_go_out_from_the_address_that_nginx_uses() {
        let file = r"server { server_name x.test; proxy_bind 10.0.0.9; location / { proxy_pass http://127.0.0.1:1; }
            location /b/ { proxy_pass http://127.0.0.1:2; proxy_bind $server_addr; }
            location /c/ { proxy_pass http://127.0.0.1:3; proxy_bind off; }
            location /d/ { grpc_pass grpc://127.0.0.1:4; grpc_bind ::1; }
            location ~ \.php$ { fastcgi_pass 127.0.0.1:5; fastcgi_bind 127.0.0.2; } }";
        let (new, checked) = good(file);
        let from = |path: &str| checked.sites[0].find(path.as_bytes()).settings.app_from.clone();
        let fixed = |path: &str| from(path).and_then(|text| text.as_fixed().map(str::to_owned));
        assert_eq!(["/", "/d/", "/x.php"].map(fixed), ["10.0.0.9", "::1", "127.0.0.2"].map(|ip| Some(ip.to_owned())));
        assert!(from("/c/").is_none() && new.contains("app-from {server.address}\n"), "{new}");
        let problem = |line: &str| say(&format!("server {{ location / {{ proxy_pass http://127.0.0.1:1; {line} }} }}")).1.concat();
        let visitor = problem("proxy_bind $remote_addr transparent;");
        assert!(visitor.contains("nginx uses the address of the visitor here"), "{visitor}");
        for address in ["[::1]:5000", "10.0.0.9:$x"] {
            let problem = problem(&format!("proxy_bind {address};"));
            assert!(problem.contains("only one connection at a time"), "{problem}");
        }
    }

    #[test]
    fn headers_of_an_application_are_hidden_as_nginx_does_it() {
        let hidden = |lines: &str, more: &str| {
            let file = format!("server {{ server_name x.test; {lines} location / {{ {more} proxy_pass http://127.0.0.1:1; }} }}");
            let mut hidden = good(&file).1.sites[0].find(b"/").settings.hidden.clone();
            hidden.retain(|name| matches!(&**name, "server" | "x-powered-by" | "x-a" | "x-b" | "x-c"));
            hidden.sort();
            hidden.join(" ")
        };
        assert_eq!(hidden("", ""), "server x-powered-by");
        assert_eq!(hidden("proxy_hide_header X-A; proxy_hide_header X-Powered-By;", ""), "server x-a x-powered-by");
        assert_eq!(hidden("proxy_hide_header X-A;", "proxy_hide_header X-B;"), "server x-b x-powered-by");
        assert_eq!(hidden("proxy_hide_header X-A;", "proxy_pass_header Server; proxy_pass_header X-C;"), "x-a x-powered-by");
        assert_eq!(hidden("proxy_pass_header X-Powered-By;", ""), "server");
        assert_eq!(hidden("proxy_pass_header Server;", "proxy_pass_header Date;"), "server x-powered-by");
    }

    #[test]
    fn the_port_behind_the_name_is_known() {
        let (new, _) = good(
            "server { server_name x.test; location / { proxy_pass http://127.0.0.1:1; proxy_set_header X-Forwarded-Port $request_port;
                proxy_set_header X-Original-URL $scheme://$host$is_request_port$request_port$request_uri; } }",
        );
        let tables = "map {request_port} from {header.host} {\n    ~:([0-9]+)$ {1}\n}";
        assert!(new.contains(tables) && new.contains("map {is_request_port} from {header.host} {\n    ~:[0-9]+$ :\n}"), "{new}");
        assert!(new.contains("{scheme}://{host}{is_request_port}{request_port}{uri}"), "{new}");
        assert!(!good("server { server_name x.test; location / { proxy_pass http://127.0.0.1:1; } }").0.contains("map"));
    }

    #[test]
    fn a_question_about_a_visitor_has_no_body() {
        let site = |path: &str, more: &str| {
            say(&format!(
                "server {{ server_name x.test; location / {{ auth_request /auth; proxy_pass http://127.0.0.1:1; }}
                    location {path} {{ {more} proxy_pass http://127.0.0.1:2; proxy_pass_request_body off; }} }}"
            ))
            .1
        };
        assert_eq!(site("/auth", "internal;"), Vec::<String>::new());
        // Whoever else comes there may have a body.
        assert_eq!((site("/auth", "").len(), site("/other", "internal;").len()), (1, 1));
    }

    #[test]
    fn leaving_out_the_body_depends_on_who_uses_this_location_in_this_site() {
        let auth = "server { server_name a.test; location / { auth_request /auth; proxy_pass http://127.0.0.1:1; }
            location /auth { internal; proxy_pass http://127.0.0.1:2; proxy_pass_request_body off; } }";
        let copy = "server { server_name b.test; location / { mirror /auth; proxy_pass http://127.0.0.1:3; }
            location /auth { internal; proxy_pass http://127.0.0.1:4; proxy_pass_request_body off; } }";
        let refused = |text: &str| {
            let problems = say(text).1;
            assert!(problems.len() == 1 && problems[0].contains("proxy_pass_request_body"), "{text} {problems:?}");
        };
        for site in [copy.to_owned(), copy.replace("location /auth", "location = /auth")] {
            refused(&format!("http {{ {auth} {site} }}"));
            refused(&format!("http {{ {site} {auth} }}"));
            refused(&site.replace("mirror /auth;", "auth_request /auth; mirror /auth;"));
        }
        refused(&auth.replace("location /auth { internal;", "location = /auth {"));
        refused(&auth.replace("auth_request /auth;", "auth_request /auth; mirror /auth/log;"));
        refused(&format!("http {{ mirror /auth; {auth} }}"));
        good(&auth.replace("auth_request /auth;", "auth_request /auth; mirror /auth; mirror_request_body off;"));
        good(&format!("http {{ auth_request /auth; {} }}", auth.replace("auth_request /auth;", "")));
    }

    #[test]
    fn copies_go_where_the_closest_lines_say() {
        let (new, config) = good(
            "server { server_name x.test; mirror /one; mirror /two; proxy_pass_header X;
                location / { proxy_pass http://127.0.0.1:1; }
                location /own { mirror /three; mirror_request_body off; proxy_pass http://127.0.0.1:1; }
                location /short { mirror_request_body off; proxy_pass http://127.0.0.1:1; }
                location /none { mirror off; proxy_pass http://127.0.0.1:1; }
                location = /one { internal; proxy_pass http://127.0.0.1:2/new/; proxy_pass_request_body on; }
            }",
        );
        let copies = |path: &str| {
            let all = &config.sites[0].find(path.as_bytes()).settings.copies;
            let all = all.iter().map(|copy| match &copy.who {
                crate::model::Beside::Path(path) => format!("{} {}", path.as_fixed().unwrap(), copy.with_body),
                crate::model::Beside::App(_) => panic!("{new}"),
            });
            all.collect::<Vec<_>>().join(", ")
        };
        assert_eq!(
            [copies("/"), copies("/own"), copies("/short"), copies("/none")],
            ["/one true, /two true", "/three false", "/one false, /two false", ""]
        );
    }

    #[test]
    fn folders_that_can_be_written_open_as_drives() {
        let drive = |lines: &str| {
            let file = format!("server {{ server_name x.test; location /files/ {{ root /var/www; {lines} }} }}");
            let (new, config) = good(&file);
            let line = new.lines().find(|line| line.contains("webdav")).unwrap_or_default().trim().to_owned();
            (line, config.sites[0].find(b"/files/a").settings.drive)
        };
        let (line, found) = drive("dav_methods PUT DELETE MKCOL COPY MOVE; dav_access group:rw all:r; create_full_put_path on;");
        assert_eq!(line, "webdav PUT DELETE MKCOL COPY MOVE mode 664 parents");
        let found = found.unwrap();
        assert_eq!((found.mode, found.makes_parents), (Some(0o664), true));
        assert!(found.takes(b"MOVE") && !found.takes(b"PROPFIND") && !found.takes(b"GET"));
        let (line, found) = drive("dav_methods PUT; dav_ext_methods PROPFIND OPTIONS LOCK UNLOCK;");
        assert_eq!((&*line, found.unwrap().mode), ("webdav PUT PROPFIND LOCK UNLOCK mode 600", Some(0o600)));
        let deep = |least: u8| drive(&format!("dav_methods DELETE; min_delete_depth {least};")).0;
        assert_eq!([deep(1), deep(2), deep(4)], ["", "", " keep 2"].map(|end| format!("webdav DELETE mode 600{end}")));
        assert_eq!(drive("dav_methods off; min_delete_depth 4;"), ("webdav off".to_owned(), None));
        assert_eq!(drive("dav_methods off;"), ("webdav off".to_owned(), None));
        assert_eq!(drive("dav_access user:rw;"), ("webdav off".to_owned(), None));
    }

    #[test]
    fn pages_with_parts_come_along() {
        let (new, config) = good(
            r#"
            server {
                listen 80;
                root /var/www;
                ssi on;
                ssi_types text/xml text/html;
                ssi_silent_errors on;
                ssi_value_length 512;
                ssi_min_file_chunk 2k;
                location /plain/ { ssi off; }
                location /app/ { ssi_types *; proxy_pass http://127.0.0.1:3000; }
                location /off/ { ssi_types text/css; ssi off; }
            }"#,
        );
        let of = |path: &str| config.sites[0].find(path.as_bytes()).settings.includes.clone();
        let types = |path: &str| of(path).map(|includes| (includes.of_apps, includes.types.join(" ")));
        assert_eq!(types("/a.html"), Some((true, "text/html text/xml".to_owned())), "{new}");
        assert_eq!((types("/plain/a"), types("/off/a")), (None, None), "{new}");
        assert_eq!(types("/app/a"), Some((true, "*".to_owned())), "{new}");
        let (new, _) = good("server { listen 80; root /var/www; ssi_types text/css; location /a/ { ssi on; } }");
        assert!(new.contains("includes responses on in text/html text/css"), "{new}");
    }

    #[test]
    fn links_texts_and_signatures_come_along() {
        let (new, config) = good(
            r#"
            server {
                listen 80;
                root /var/www;
                disable_symlinks on;
                sub_filter one two;
                location /a/ {
                    disable_symlinks if_not_owner from=$document_root;
                    sub_filter '</head>' '<script src="$uri"></script></head>';
                    sub_filter 'http://' 'https://';
                    sub_filter_once off;
                    sub_filter_types text/css application/json;
                }
                location /b/ { disable_symlinks on from=/var; sub_filter_types *; sub_filter a b; }
                location /c/ {
                    disable_symlinks off;
                    secure_link $arg_md5,$arg_expires;
                    secure_link_md5 "$secure_link_expires$uri key";
                    if ($secure_link = "") { return 403; }
                    if ($secure_link = "0") { return 410; }
                    proxy_pass http://127.0.0.1:3000;
                    proxy_ignore_client_abort on;
                }
                location /d/ { secure_link $cookie_s; secure_link_md5 "$uri key"; if ($secure_link = 1) { return 204; } return 403; }
            }"#,
        );
        let site = &config.sites[0];
        let of = |path: &str| &site.find(path.as_bytes()).settings;
        assert_eq!((of("/").links, of("/").links_from.is_some()), (Links::Refused, true), "{new}");
        assert_eq!((of("/a/").links, of("/a/").links_from.is_some()), (Links::OfOneOwner, false));
        assert_eq!((of("/b/").links, of("/b/").links_from.is_some(), of("/c/").links), (Links::Refused, true, Links::Followed));
        assert!(new.contains("links off from /\n") && new.contains("links off from /var\n"), "{new}");
        let replaced = |path: &str| {
            let text = |text: &Text| text.0.iter().map(|piece| format!("{piece:?}")).collect::<Vec<_>>().len();
            of(path).replace.iter().map(|one| (text(&one.to), one.is_once, one.types.join(" "))).collect::<Vec<_>>()
        };
        let html = "text/html".to_owned();
        assert_eq!(replaced("/"), [(1, true, html.clone())]);
        assert_eq!(
            replaced("/a/"),
            [(3, false, "text/html text/css application/json".to_owned()), (1, false, "text/html text/css application/json".to_owned())]
        );
        assert_eq!(replaced("/b/"), [(1, true, "*".to_owned())]);
        assert_eq!(replaced("/c/"), [(1, true, html)]);
        assert!(
            block(&new, "/c/* {").contains("signed {query.md5} until {query.expires} of \"{signed.until}{path} key\" md5 pass"),
            "{new}"
        );
        assert!(block(&new, "/d/* {").contains("signed {cookie.s} of \"{path} key\" md5 pass"), "{new}");
        assert!(of("/c/").app_finishes && !of("/a/").app_finishes);
        let (_, _, notes) = say("server { sub_filter a b; sub_filter_last_modified on; }");
        assert!(notes.iter().any(|note| note.contains("no Last-Modified")), "{notes:?}");
        let (_, problems, _) = say("server { location / { secure_link_secret key; } }");
        assert!(problems[0].contains("secure_link_md5"), "{problems:?}");
    }

    #[test]
    fn texts_in_another_encoding_come_along() {
        for (lines, wanted) in [
            ("server { root /w; charset utf-8; source_charset windows-1251; }", "charset utf-8 from windows-1251"),
            ("server { root /w; source_charset windows-1251; charset utf-8; override_charset on; }", "charset utf-8 from windows-1251"),
            ("charset utf-8; server { root /w; source_charset koi8-r; }", "charset utf-8 from koi8-r"),
            ("charset utf-8; source_charset koi8-r; server { root /w; }", "charset utf-8 from koi8-r"),
            ("server { root /w; charset utf-8; override_charset on; }", "charset utf-8 from utf-8"),
            ("server { root /w; charset utf-8; source_charset utf-8; }", "charset utf-8"),
            ("server { root /w; charset off; source_charset koi8-r; }", "charset off"),
            ("server { root /w; charset koi8-r; source_charset windows-1251; }", "charset utf-8 from windows-1251"),
        ] {
            let (new, problems, notes) = say(lines);
            assert!(problems.is_empty() && new.lines().any(|line| line.trim() == wanted), "{lines}\n{new}\n{problems:?}");
            assert_eq!(
                notes.iter().any(|note| note.contains("texts leave as UTF-8")),
                lines.contains("charset koi8-r; source"),
                "{notes:?}"
            );
        }
        let (_, problems, notes) = say("charset_map windows-1251 utf-8 { 80 E282AC; C0 D090; } server { root /w; }");
        assert!(problems.is_empty() && notes.iter().any(|note| note.contains("\"charset_map\" is left out")), "{problems:?} {notes:?}");
        let (_, problems, _) = say("charset_map klingon utf-8 { 80 E282AC; } server { root /w; }");
        assert!(problems[0].contains("jetgate does not know the encoding \"klingon\""), "{problems:?}");
    }

    #[test]
    fn the_spelling_of_a_flag_does_not_change_its_meaning() {
        for line in [
            "autoindex on",
            "ssi on",
            "gzip off",
            "gzip_static always",
            "brotli_static always",
            "mirror_request_body on; mirror /part",
            "proxy_request_buffering off; proxy_pass http://127.0.0.1:8888",
            "proxy_buffering off; proxy_pass http://127.0.0.1:8888",
            "proxy_cache_lock on; proxy_pass http://127.0.0.1:8888",
            "proxy_ssl_verify on; proxy_ssl_trusted_certificate /etc/shop.pem; proxy_pass https://127.0.0.1:8888",
            "modsecurity on; modsecurity_rules_file /etc/shop-rules.conf",
        ] {
            let text = format!("server {{ root /srv; location / {{ {line}; }} }}");
            let mixed = text.replace(" on;", " ON;").replace(" off;", " OfF;").replace(" always;", " ALWAYS;");
            assert_ne!(text, mixed);
            assert_eq!(say(&text), say(&mixed), "{line}");
        }
        let mut sources = Sources::default();
        let file = sources.add(Path::new("nginx.conf"), "daemon OFF; map $host $answer { gzip ON; }".to_owned());
        let mut lines = parse(&sources, file).unwrap();
        assert!(stays_in_front(&lines));
        behind::nginx_flags(&mut lines);
        assert_eq!(lines[1].block.as_ref().unwrap()[0].words[1].text, "ON");
        assert_eq!(say("daemon on; http {}"), say("daemon ON; http {}"));
        let rules = "http { modsecurity on; server { listen 80; root /srv; } }";
        assert_eq!(say(rules), say(&rules.replace(" on;", " ON;")));
        let stream = "stream { server { listen 9000; proxy_pass 10.0.0.5:9000; proxy_ssl on; proxy_ssl_verify on; } }";
        assert_eq!(say(stream), say(&stream.replace(" on;", " ON;")));
    }

    #[test]
    fn the_mode_of_add_header_inherit_leaves_the_header_values_alone() {
        for mode in ["ON", "OfF", "MeRgE"] {
            let text = format!(
                r#"server {{ root /srv; add_header X-Mode "ON"; location /shop/ {{ add_header_inherit "{mode}"; add_header X-Shop "OfF"; }} }}"#
            );
            let (output, _) = good(&text);
            assert!(output.contains("+X-Shop OfF") && output.contains("+X-Mode ON"), "{output}");
            assert_eq!(output.matches("+X-Mode ON").count(), if mode == "MeRgE" { 2 } else { 1 });
        }
    }

    #[test]
    fn a_location_can_turn_compression_back_on() {
        for name in ["gzip", "brotli", "zstd"] {
            let (lines, _) = good(&format!("http {{ {name} off; server {{ root /srv; location /shop/ {{ {name} on; }} }} }}"));
            assert!(lines.contains("compress off") && lines.contains("compress on"), "{name}: {lines}");
            for setting in [name.to_owned(), format!("{name}_static")] {
                for value in ["maybe", "on twice"] {
                    let (_, problems, _) = say(&format!("server {{ root /srv; {setting} {value}; }}"));
                    assert!(problems.iter().any(|problem| problem.contains(&setting)), "{setting} {value}: {problems:?}");
                }
            }
            let (_, problems, notes) = say(&format!("server {{ root /srv; {name}_static off; }}"));
            assert!(problems.is_empty() && notes.iter().any(|note| note.contains("ready-made off")), "{problems:?} {notes:?}");
        }
    }

    #[test]
    fn mixed_compression_switches_say_which_methods_are_offered() {
        for (input, wanted) in [
            ("server { root /srv; gzip on; brotli off; gzip_types application/x-shop; }", "gzip"),
            ("http { zstd off; server { root /srv; gzip on; brotli on; } }", "gzip brotli"),
            ("server { root /srv; zstd on; location /shop { gzip OFF; brotli off; } }", "zstd"),
        ] {
            let (_, problems, notes) = say(input);
            assert!(problems.is_empty(), "{problems:?}");
            let hint = format!("\"compress {wanted}\"");
            assert_eq!(
                notes.iter().filter(|n| n.contains(&hint) && n.contains("extra types") && n.contains("ready-made off")).count(),
                1,
                "{notes:?}"
            );
            let (_, config) = good(input);
            let actual = &config.sites[0].find(b"/shop").settings.compress;
            assert!(actual.gzip.is_some() && actual.brotli.is_some() && actual.zstd.is_some());
        }
        for switches in ["gzip on", "brotli off", "gzip on; zstd on", "gzip off; zstd off"] {
            let (_, _, notes) = say(&format!("server {{ root /srv; {switches}; }}"));
            assert!(!notes.iter().any(|note| note.contains("all three compression methods")), "{notes:?}");
        }
    }

    #[test]
    fn what_nobody_would_get_any_more_is_said() {
        let (_, problems, notes) = say("server { gzip_static always; gunzip on; error_page 404 495 496 /none.html; root /srv; }");
        let has = |text: &str| notes.iter().filter(|note| note.contains(text)).count();
        assert_eq!((problems.len(), has("lies beside it"), has("while it connects")), (0, 1, 2), "{notes:?}");
        assert!(say("server { gzip_static on; error_page 404 497 499 /none.html; root /srv; }").2.iter().all(|note| !note.contains("it")));
    }

    #[test]
    fn tokens_come_with_the_lines_around_them() {
        let (new, problems, notes) = say(r#"map $jwt_claim_iss $valid { "https://id" 1; }
auth_jwt_claim_set $job info "job title";
auth_jwt_header_set $key kid;
server {
    server_name a.org;
    auth_jwt "closed site" token=$cookie_auth;
    auth_jwt_key_request /jwks;
    auth_jwt_key_cache 1h;
    location / { proxy_set_header X-User $jwt_claim_sub; proxy_set_header X-Job $job; proxy_set_header X-Key $key; proxy_pass http://127.0.0.1:3000; }
    location /admin { auth_jwt_require $valid $jwt_claim_admin error=403; auth_jwt_leeway 30s; proxy_pass http://127.0.0.1:3000; }
    location /open { auth_jwt off; proxy_pass http://127.0.0.1:3000; }
    location /old { return 200 old; }
    location = /jwks { internal; proxy_pass https://id.example.com/keys; }
}"#);
        assert!(problems.is_empty(), "{problems:?}");
        assert!(notes.iter().any(|note| note.contains("\"auth_jwt_key_cache\" is not needed")), "{notes:?}");
        let site = block(&new, "token https://id.example.com {");
        for line in
            ["leeway 0s", "without-end", "title \"closed site\"", "from {cookie.auth}", "issuer any", "keys https://id.example.com/keys"]
        {
            assert!(site.contains(line), "{line} in {new}");
        }
        let admin = block(&new, "/admin* {");
        for line in ["leeway 30s", "need {valid} status 403", "need {token.admin} status 403", "from {cookie.auth}"] {
            assert!(admin.contains(line), "{line} in {new}");
        }
        for line in ["X-User {token.sub}", "X-Job \"{token.info.job title}\"", "X-Key {token-header.kid}"] {
            assert!(new.contains(line), "{line} in {new}");
        }
        // nginx answers with "return" before it looks at the token.
        assert!(block(&new, "/open* {").contains("token off") && block(&new, "/old* {").contains("token off"), "{new}");
    }

    #[test]
    fn what_waits_for_slow_visitors_comes_along() {
        let app = "proxy_pass http://127.0.0.1:1;";
        let (new, config) = good(&format!(
            "http {{ proxy_temp_path /data/waits 1 2; fastcgi_temp_path /data/other; server {{ listen 80; server_name a.example; \
             location / {{ {app} }} \
             location /off/ {{ proxy_buffering off; proxy_request_buffering off; {app} \
                 location /off/inner/ {{ proxy_max_temp_file_size 20m; {app} }} }} \
             location /little/ {{ proxy_max_temp_file_size 0; {app} }} \
             location /some/ {{ proxy_buffering on; proxy_max_temp_file_size 20m; proxy_request_buffering on; {app} }} \
             location /script/ {{ fastcgi_buffering off; fastcgi_pass 127.0.0.1:2; }} }} }}"
        ));
        assert_eq!(config.temporary.as_deref(), Some(Path::new("/data/waits")), "{new}");
        // nginx takes in every request as a whole, and up to 1 GB of an answer.
        let (all, usual, memory) = (u64::MAX, 1 << 30, IN_MEMORY);
        for (path, requests, answers) in [
            ("/", all, usual),
            ("/off/", 0, 0),
            ("/off/inner/", 0, 0),
            ("/little/", all, memory),
            ("/some/", all, 20 << 20),
            ("/script/", all, 0),
        ] {
            let settings = &config.sites[0].find(path.as_bytes()).settings;
            let found = (settings.held_request(false, false), settings.held_request(false, true), settings.ahead());
            assert_eq!(found, (requests, requests, answers), "{path} in\n{new}");
        }
    }

    #[test]
    fn what_cannot_be_done_is_said_in_plain_words() {
        let (_, problems, notes) = say(r#"server {
                server_name x.test;
                sendfile on;
                large_client_header_buffers 4 32k;
                random_index on;
                valid_referers none server_names *.friend.test;
                if ($invalid_referer) { return 403; }
                proxy_pas http://127.0.0.1;
                location / { proxy_set_header X-A $remote_adr; proxy_pass http://127.0.0.1:1; }
            }"#);
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(problems.iter().any(|text| text.contains("does not know the line \"proxy_pas\"")), "{problems:?}");
        assert!(problems.iter().any(|text| text.contains("no value $remote_adr")), "{problems:?}");
        for wanted in ["\"sendfile\" is not needed", "the headers of a request may have 48 KB here, all of them together"] {
            assert!(notes.iter().any(|text| text == wanted), "{notes:?}");
        }
        assert_eq!(say("server { large_client_header_buffers 4 8k; }").2[0], "\"large_client_header_buffers\" is not needed");
    }

    #[test]
    fn certificates_with_a_star_stay_with_the_program_that_fetched_them() {
        let (new, _, notes) = say(r#"server {
                listen 443 ssl;
                server_name .example.com;
                ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;
                ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
                return 200;
            }"#);
        assert!(new.contains("certificate /etc/letsencrypt/live/example.com/fullchain.pem"), "{new}");
        assert!(new.contains("example.com, *.example.com"), "{new}");
        assert!(notes.iter().any(|text| text.contains("still renewed")), "{notes:?}");
    }

    #[test]
    fn a_locked_key_keeps_the_file_with_its_password() {
        let (new, _) = good(
            "ssl_password_file /etc/ssl/passwords;
            server {
                listen 443 ssl;
                server_name shop.example.com;
                ssl_certificate /etc/ssl/shop.pem;
                ssl_certificate_key /etc/ssl/shop.key;
                location / {
                    proxy_pass https://10.0.0.5:8443;
                    proxy_ssl_certificate /etc/ssl/own.pem;
                    proxy_ssl_certificate_key /etc/ssl/own.key;
                    proxy_ssl_password_file /etc/ssl/own.password;
                }
            }",
        );
        assert!(new.contains(" certificate /etc/ssl/shop.pem /etc/ssl/shop.key password /etc/ssl/passwords\n"), "{new}");
        assert!(new.contains("app-client-certificate /etc/ssl/own.pem /etc/ssl/own.key password /etc/ssl/own.password\n"), "{new}");
    }

    #[test]
    fn revoked_certificates_of_applications_are_refused_where_they_are_checked() {
        let (new, _) = good(
            "server {
                proxy_ssl_trusted_certificate /etc/ssl/ca.pem;
                proxy_ssl_crl /etc/ssl/revoked.pem;
                proxy_ssl_name shop.internal;
                location / { proxy_pass https://10.0.0.5:8443; proxy_ssl_verify on; }
                location /open/ { proxy_pass https://10.0.0.5:8443; }
                location /calls/ { grpc_pass grpcs://10.0.0.5:8443; grpc_ssl_verify on; grpc_ssl_crl /a.pem; grpc_ssl_trusted_certificate /b.pem; }
            }",
        );
        assert!(new.contains("app-certificate /etc/ssl/ca.pem as shop.internal revoked /etc/ssl/revoked.pem\n"), "{new}");
        assert!(new.contains("app-certificate any as shop.internal\n"), "{new}");
        assert!(new.contains("app-certificate /b.pem revoked /a.pem\n"), "{new}");
    }

    #[test]
    fn proofs_go_to_whoever_gets_the_certificate() {
        let folder = "default_type text/plain; root /var/www/html; allow all; access_log off; log_not_found off; try_files $uri =404;";
        let path = |lines: &str| format!("location ^~ /.well-known/acme-challenge/ {{ {lines} }}");
        let way = |start: &str, lines: &str| {
            let hidden = "location = /.well-known/acme-challenge/ { return 404; }";
            format!("server {{ {start} {hidden} {} location / {{ return 301 https://$host$request_uri; }} }}\n", path(lines))
        };
        let secure = |file: &str| {
            let certificate = format!("ssl_certificate {file}; ssl_certificate_key /etc/ssl/example.com.key;");
            let lines = format!("{certificate} {} location / {{ return 200; }}", path(folder));
            format!("server {{ listen 443 ssl; server_name example.com; {lines} }}\n")
        };
        let known = secure("/etc/letsencrypt/live/example.com/fullchain.pem");
        let (own, everybody) = ("listen 80; server_name example.com;", "listen 80 default_server; server_name _;");

        // Certbot leaves its files in a folder, and from now on jetgate gets the certificate.
        for start in [own, everybody] {
            let file = way(start, folder) + &known;
            let (new, _) = good(&file);
            assert!(!new.contains("acme-challenge"), "{new}");
            let notes = say(&file).2;
            assert!(notes.iter().any(|text| text == "certificates come by themselves, so this path is not needed"), "{notes:?}");
        }
        assert_eq!(good(&(way(own, folder) + &known)).1.sites.len(), 1);

        // Nobody can say who brings this certificate, or for whom one is fetched where no server has HTTPS.
        let (new, config) = good(&(way(own, folder) + &secure("/etc/ssl/example.com.pem")));
        assert!(new.contains("http://example.com") && new.matches("/var/www/html").count() == 2, "{new}");
        assert_eq!(config.sites.len(), 2);
        assert!(good(&way(own, folder)).0.contains("/var/www/html"));

        // Something else answers there, whoever gets the certificate of the site.
        for (lines, wanted) in [
            ("proxy_pass http://127.0.0.1:8888;", "app 127.0.0.1:8888"),
            ("return 301 http://proofs.example.net$request_uri;", "http://proofs.example.net"),
        ] {
            let (new, config) = good(&(way(own, lines) + &known));
            assert!(new.contains("http://example.com") && new.contains(wanted), "{new}");
            assert_eq!(config.sites.len(), 2);
            // The default server is asked for a name that only has HTTPS.
            let (new, _) = good(&(way(everybody, lines) + &known));
            assert!(new.contains("http://example.com, http://* {") && new.contains(wanted), "{new}");
        }
    }

    #[test]
    fn the_firewall_refuses_only_where_nginx_did() {
        let says = |all: &str, site: &str| {
            let (new, _) = good(&format!("http {{ {all} server {{ listen 80; server_name a.test; {site} return 200; }} }}"));
            new.lines().map(str::trim).filter(|line| line.starts_with("rules")).collect::<Vec<_>>().join(", ")
        };
        assert_eq!(says("", ""), "rules watch");
        assert_eq!(says("modsecurity off;", ""), "rules off");
        assert_eq!(says("", "modsecurity off;"), "rules watch, rules off");
        assert_eq!(says("modsecurity on;", "modsecurity off;"), "rules on, rules off");
        assert_eq!(says("modsecurity on;", ""), "rules on");
        assert_eq!(says("modsecurity ON;", ""), "rules on");
        assert_eq!(says("modsecurity On;", "modsecurity OFF;"), "rules on, rules off");
        assert_eq!(says("", "modsecurity on;"), "rules watch, rules on");
        // Files alone switch nothing on or off.
        assert_eq!(says("modsecurity_rules_file /etc/own.conf;", ""), "rules watch");
    }
}
