//! Runs the server in front of a small application.
#![allow(dead_code, reason = "no test needs all of it")]
pub mod authority;
pub mod bearer;
pub mod calls;
pub mod forms;
pub mod logins;
pub mod origin;
pub mod provider;
pub mod visitors;

use compress::{Coding, Encoder, Then};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    mem,
    net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket},
    os::{
        fd::AsRawFd,
        unix::{fs::PermissionsExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{self, Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{
            AtomicBool, AtomicU16, AtomicU32,
            Ordering::{self, Relaxed},
        },
    },
    thread,
    time::{Duration, Instant},
};

/// An address that nobody else uses. A free port of 127.0.0.1 may belong to another program by the time that the server wants it.
pub fn free() -> SocketAddr {
    static COUNT: AtomicU32 = AtomicU32::new(1);
    let [.., high, low] = process::id().to_be_bytes();
    SocketAddr::from(([127, high | 128, low, COUNT.fetch_add(1, Ordering::Relaxed) as u8], 8080))
}

/// Whether nobody listens there. A listener just to try it would live on for a moment in each program that another test starts at the same
/// time, and the address would be taken.
pub fn is_free(address: impl ToSocketAddrs) -> bool {
    TcpStream::connect(address).is_err()
}

/// How long a test waits for something that comes in milliseconds. On a busy machine a server may get no processor for seconds, and only a
/// test that fails waits this long.
pub const PATIENCE: Duration = Duration::from_secs(60);

pub const RULES: &str = r#"
SecRuleEngine On
SecRule ARGS "@contains attack" "id:1,phase:2,deny,status:403,log,msg:'An attack'"
SecRule REQUEST_FILENAME "@streq /old" "id:2,phase:1,redirect:https://example.org/new,status:302,nolog"
SecRule REQUEST_FILENAME "@streq /drop" "id:3,phase:1,drop,nolog"
SecRule RESPONSE_STATUS "@streq 500" "id:4,phase:3,deny,status:503,log,msg:'A broken application'"
"#;

/// The body the application sends for a size. Two bodies differ from their first bytes on, and no part of one is like the next, so that
/// nothing can change its place.
pub fn body(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i * 31 + (i >> 8) * 7 + (i >> 16) * 13 + size) as u8).collect()
}

/// Numbers that are the same in every run.
pub struct Random(pub u64);

impl Random {
    pub fn below(&mut self, most: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % most
    }

    pub fn one<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
}

/// What somebody sends who packs everything, in a coding with this name.
pub fn packed(name: &str, text: &str) -> Vec<u8> {
    let Some(coding) = Coding::ALL.into_iter().find(|coding| coding.name() == name) else {
        return miniz_oxide::deflate::compress_to_vec_zlib(text.as_bytes(), 6);
    };
    let (mut encoder, mut out) = (Encoder::new(coding, 5), Vec::new());
    encoder.begin(None);
    encoder.add(text.as_bytes(), Then::Nothing, &mut out);
    out
}

/// An application that keeps its connections open. The path says what it answers.
pub struct Application {
    pub address: SocketAddr,
    /// The request heads it got.
    pub seen: Arc<Mutex<Vec<String>>>,
    /// The paths below `/held/` that it answers by now.
    free: Arc<Mutex<Vec<String>>>,
}

impl Application {
    pub fn start() -> Self {
        room_for_sockets();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        // Thousands may come at once, and the system would turn some of them away.
        // SAFETY: it is a listener already, and only gets a longer queue.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 4096) }, 0);
        let application = Self { address: listener.local_addr().unwrap(), seen: Arc::default(), free: Arc::default() };
        let (seen, free) = (application.seen.clone(), application.free.clone());
        thread::spawn(move || {
            for stream in listener.incoming() {
                let (seen, free) = (seen.clone(), free.clone());
                thread::spawn(move || serve(stream.unwrap(), &seen, &free));
            }
        });
        application
    }

    /// Waits until it has got such a request.
    #[track_caller]
    pub fn wait_for(&self, text: &str) {
        let start = Instant::now();
        while !self.saw(text) {
            assert!(start.elapsed() < PATIENCE, "{text} does not come: {:?}", self.seen.lock().unwrap());
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Has it answer a path below `/held/`. Until then whoever asks for it waits, however slow the machine is.
    pub fn let_go(&self, path: &str) {
        self.free.lock().unwrap().push(path.to_owned());
    }

    pub fn saw(&self, text: &str) -> bool {
        self.seen.lock().unwrap().iter().any(|head| head.contains(text))
    }
}

/// Adds the next line, also one with bytes that are no text, and returns how long it was.
pub fn read_line(from: &mut impl BufRead, to: &mut String) -> usize {
    let mut line = Vec::new();
    let length = from.read_until(b'\n', &mut line).unwrap_or(0);
    to.push_str(&String::from_utf8_lossy(&line));
    length
}

/// The body that follows this head.
pub fn content(head: &str, from: &mut impl BufRead) -> std::io::Result<Vec<u8>> {
    let small = head.to_ascii_lowercase();
    let mut body = Vec::new();
    if let Some(length) = small.lines().find_map(|line| line.strip_prefix("content-length: ")) {
        body.resize(length.parse().unwrap(), 0);
        from.read_exact(&mut body)?;
    } else if small.contains("\r\ntransfer-encoding: chunked\r\n") {
        loop {
            let mut line = String::new();
            if from.read_line(&mut line)? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            let length = usize::from_str_radix(line.trim_end(), 16).unwrap_or_else(|_| panic!("{line:?} is no length"));
            let mut chunk = vec![0; length + 2];
            from.read_exact(&mut chunk)?;
            assert!(chunk.ends_with(b"\r\n"));
            body.extend_from_slice(&chunk[..length]);
            if length == 0 {
                break;
            }
        }
    }
    Ok(body)
}

pub fn chunked(body: &[u8], size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in body.chunks(size) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn serve(mut stream: TcpStream, seen: &Mutex<Vec<String>>, free: &Mutex<Vec<String>>) {
    stream.set_nodelay(true).unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    loop {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            if read_line(&mut reader, &mut head) == 0 {
                return;
            }
        }
        let path = head.split(' ').nth(1).unwrap().split('?').next().unwrap().to_owned();
        let (kind, number) = path[1..].split_once('/').unwrap_or((&path[1..], ""));
        let size = number.parse().unwrap_or(0);
        if kind == "early" {
            // It does not wait for a body that it will not take.
            let _ = stream.write_all(b"HTTP/1.1 413 No\r\nContent-Length: 3\r\n\r\nno!");
            seen.lock().unwrap().push(head);
            thread::sleep(Duration::from_millis(300));
            return;
        }
        if kind == "upgrade" {
            let to = head.lines().find(|line| line.to_ascii_lowercase().starts_with("upgrade: ")).unwrap();
            stream.write_all(format!("HTTP/1.1 101 Go\r\nConnection: Upgrade\r\n{to}\r\n\r\nHI").as_bytes()).unwrap();
            seen.lock().unwrap().push(head);
            let mut heard = [0; 1000];
            while let Ok(count @ 1..) = reader.read(&mut heard) {
                heard[..count].make_ascii_uppercase();
                stream.write_all(&heard[..count]).unwrap();
            }
            return;
        }
        let Ok(sent) = content(&head, &mut reader) else { return };
        // Whoever waits for a request wants to know at once that it is here.
        seen.lock().unwrap().push(head.clone());
        let (status, length, content) = match kind {
            "status" => (number.to_owned(), Some(0), Vec::new()),
            "slow" => {
                thread::sleep(Duration::from_millis(size as u64));
                ("200".to_owned(), Some(4), b"slow".to_vec())
            }
            "held" => {
                while !free.lock().unwrap().contains(&path) {
                    thread::sleep(Duration::from_millis(1));
                }
                ("200".to_owned(), Some(4), b"held".to_vec())
            }
            // It answers with the header line that the query holds.
            "says" => {
                let line = head.split(' ').nth(1).unwrap().split_once('?').unwrap().1.replace("%20", " ");
                (format!("{number} Fine\r\n{line}\r\nX-Skip:"), Some(4), b"said".to_vec())
            }
            "who" => {
                let who = stream.local_addr().unwrap().port().to_string();
                ("200".to_owned(), Some(who.len()), who.into_bytes())
            }
            "head" => ("200".to_owned(), Some(head.len()), head.clone().into_bytes()),
            "echo" => ("200".to_owned(), Some(sent.len()), sent),
            "chunks" => ("200".to_owned(), None, chunked(&body(size), 1 + size / 7)),
            "until-close" => ("200".to_owned(), None, body(size)),
            "cut" => ("200".to_owned(), Some(size), body(size)[..size / 2].to_vec()),
            "more" => ("200".to_owned(), Some(size), body(size + 100)),
            _ => ("200".to_owned(), Some(size), body(size)),
        };
        let mut answer = format!("HTTP/1.1 {status} Fine\r\nX-Application: yes\r\n").into_bytes();
        if let Some(line) = head.split(' ').nth(1).unwrap().split_once("?Content-Type:%20") {
            answer.extend_from_slice(format!("Content-Type: {}\r\n", line.1).as_bytes());
        }
        if let Some(length) = length {
            answer.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
        } else if kind == "chunks" {
            answer.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        }
        answer.extend_from_slice(b"\r\n");
        if !head.starts_with("HEAD ") {
            answer.extend_from_slice(&content);
        }
        let sent = if kind == "pieces" {
            // Some end within the head, and some right after it.
            let (head, content) = answer.split_at(answer.len() - content.len());
            let mut pieces = head.chunks(20).chain(content.chunks(1 + size / 5));
            pieces.try_for_each(|piece| {
                thread::sleep(Duration::from_micros(300));
                stream.write_all(piece)
            })
        } else {
            stream.write_all(&answer)
        };
        // `last` closes without a warning, as applications do when they restart.
        if sent.is_err() || matches!(kind, "last" | "cut" | "until-close") {
            return;
        }
    }
}

/// What has come of an answer over HTTP/2 or HTTP/3.
#[derive(Default, Debug, Clone)]
pub struct Answer {
    pub head: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Another answer came before the real one, such as `100`.
    pub interim: Vec<String>,
    pub is_over: bool,
    pub reset: Option<u64>,
}

impl Answer {
    pub fn begin<'a>(&mut self, fields: impl Iterator<Item = (&'a [u8], &'a [u8])>) {
        let text = |part: &[u8]| String::from_utf8(part.to_vec()).unwrap();
        let head: Vec<_> = fields.map(|(name, value)| (text(name), text(value))).collect();
        if !self.head.is_empty() {
            // They come after the body.
            self.head.extend(head);
        } else if head[0].1.starts_with('1') {
            self.interim.push(head.iter().map(|(_, value)| &**value).collect::<Vec<_>>().join(" "));
        } else {
            self.head = head;
        }
    }

    pub fn field(&self, name: &str) -> &str {
        self.head.iter().find(|(own, _)| own == name).map_or("", |(_, value)| value)
    }

    pub fn status(&self) -> &str {
        self.field(":status")
    }
}

/// A running server. It ends with this value.
pub struct Server {
    pub address: SocketAddr,
    /// The folder of its configuration.
    pub folder: PathBuf,
    /// The first process. It stays until the last server has ended, unless somebody else watches over them.
    process: Child,
    /// The process that serves now, which is another one after a restart.
    pub number: u32,
    pub log: Arc<Mutex<String>>,
    pub guarded: bool,
    /// The lines that stand above every configuration of a test.
    start: String,
    /// It has ended because the test wanted it to.
    has_ended: bool,
    program: PathBuf,
    variables: Vec<(String, String)>,
}

impl Server {
    /// Starts it in front of an application.
    pub fn start(application: &Application, rules: Option<&str>) -> Self {
        Self::answering(&format!("app http://{}", application.address), rules)
    }

    /// Starts it with these lines for its only site.
    pub fn answering(lines: &str, rules: Option<&str>) -> Self {
        let file = rules.map_or("off", |_| "rules.conf");
        // An application of a test shows its certificate as soon as it has its turn, and a busy machine may not give it one for seconds.
        let patience = if lines.contains("s://") && !lines.contains("timeout connect") { "timeout connect 1m\n" } else { "" };
        let site = format!("example.org {{\nlisten 127.0.0.1:0\nrules {file}\n{patience}{lines}\n}}\n");
        Self::with(&site, &[("rules.conf", rules.unwrap_or(""))])
    }

    /// Starts it with a configuration, which may be one of nginx, and with other files next to it.
    pub fn with(config: &str, files: &[(&str, &str)]) -> Self {
        Self::begin(config, files, true)
    }

    /// The same, but it may have to do without io_uring.
    pub fn begin(config: &str, files: &[(&str, &str)], has_ring: bool) -> Self {
        Self::launch(config, files, if has_ring { &[] } else { &[("JETGATE_WITHOUT_IO_URING", "1")] })
    }

    /// The same with these variables in its environment.
    pub fn launch(config: &str, files: &[(&str, &str)], variables: &[(&str, &str)]) -> Self {
        Self::of(Path::new(env!("CARGO_BIN_EXE_jetgate")), config, files, variables)
    }

    /// The same for a program that the test may change.
    pub fn of(program: &Path, config: &str, files: &[(&str, &str)], variables: &[(&str, &str)]) -> Self {
        loop {
            let server = Self::try_of(program, config, files, variables);
            // The system has given it a port that somebody else uses for UDP.
            if !config.contains("127.0.0.1:0") || !server.log.lock().unwrap().contains(" goes without HTTP/3") {
                return server;
            }
        }
    }

    fn try_of(program: &Path, config: &str, files: &[(&str, &str)], variables: &[(&str, &str)]) -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let name = format!("{}-{}", process::id(), COUNT.fetch_add(1, Ordering::Relaxed));
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        // A site that gets its certificate by itself must not do so for a test.
        let issuer = if config.contains("certificates ") { "" } else { "; certificates https://127.0.0.1:1/directory" };
        let workers = if ["http {", "stream {"].iter().any(|block| config.contains(block)) {
            "worker_processes 2;"
        } else if ["Listen ", "defaults\n"].iter().any(|start| config.starts_with(start)) {
            "# Lines of Apache or HAProxy"
        } else {
            &format!("workers 2{issuer}")
        };
        let start = format!("{workers}\n");
        for (name, text) in files.iter().chain([&("jetgate.conf", &*format!("{start}{config}"))]) {
            let file = folder.join(name);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, text).unwrap();
        }
        let variables: Vec<_> = variables.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect();
        let (process, address, log) = Self::run(program, &folder, &variables);
        let number = process.id();
        let guarded = !config.contains("rules off");
        Self { address, folder, process, number, log, guarded, start, has_ended: false, program: program.to_owned(), variables }
    }

    /// Starts it once more after its end, in the same folder.
    pub fn again(&mut self) {
        assert!(self.has_ended);
        (self.process, self.address, self.log) = Self::run(&self.program, &self.folder, &self.variables);
        (self.number, self.has_ended) = (self.process.id(), false);
    }

    /// Runs the program until it listens. What it says after that goes into the text.
    fn run(program: &Path, folder: &Path, variables: &[(String, String)]) -> (Child, SocketAddr, Arc<Mutex<String>>) {
        let mut command = Command::new(program);
        // With a group of its own, all that comes after it can be ended together.
        // What it keeps does not go to where a jetgate that serves this machine has its own.
        command
            .env("JETGATE_STATE", folder.join("state"))
            .envs(variables.iter().map(|(name, value)| (name, value)))
            .arg(folder)
            .stderr(Stdio::piped())
            .process_group(0);
        let mut process = command.spawn().unwrap();
        let mut stderr = BufReader::new(process.stderr.take().unwrap());
        let (mut said, begin) = (String::new(), Instant::now());
        let address = loop {
            let start = said.len();
            if stderr.read_line(&mut said).unwrap() == 0 {
                // The kernel closes the port of a server that was killed a moment later, on a busy machine after more than the server waits.
                assert!(
                    said.contains("Address already in use") && begin.elapsed().as_secs() < 20,
                    "the server ended before it listened:\n{said}"
                );
                process.wait().unwrap();
                process = command.spawn().unwrap();
                stderr = BufReader::new(process.stderr.take().unwrap());
                said.clear();
                continue;
            }
            // With `messages json`, the text stands in the middle of the line.
            if let Some((_, address)) = said[start..].split_once("listening on ") {
                break address.split([',', '"']).next().unwrap().trim().parse().unwrap_or(SocketAddr::from(([0; 4], 0)));
            }
        };
        let log = Arc::new(Mutex::new(said));
        let lines = log.clone();
        thread::spawn(move || stderr.lines().for_each(|l| *lines.lock().unwrap() += &(l.unwrap() + "\n")));
        (process, address, log)
    }

    /// Writes another configuration, which no server knows yet.
    pub fn write(&self, config: &str) {
        fs::write(self.folder.join("jetgate.conf"), format!("{}{config}", self.start)).unwrap();
    }

    /// Writes another configuration, and has the server take it over. Returns whether it did, and what it said.
    pub fn change(&self, config: &str) -> (bool, String) {
        self.write(config);
        self.say("reload")
    }

    /// Has another server take the place of this one. Returns whether it did, and what was said.
    pub fn restart(&mut self) -> (bool, String) {
        let (is_done, said) = self.say("restart");
        if let Some((_, rest)) = said.split_once(" has taken over as process ") {
            self.number = rest.split('.').next().unwrap().parse().unwrap();
        }
        (is_done, said)
    }

    /// Runs a command for this server.
    pub fn say(&self, word: &str) -> (bool, String) {
        let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(word.split(' ')).arg(self.number.to_string()).output().unwrap();
        (run.status.success(), String::from_utf8_lossy(&[run.stdout, run.stderr].concat()).into_owned())
    }

    /// The number of the first process, which is the one that somebody who has started it knows.
    pub fn first(&self) -> u32 {
        self.process.id()
    }

    /// The number of the process that serves the visitors.
    pub fn serving(&self) -> u32 {
        serving(self.number)
    }

    pub fn signal(&self, signal: i32) {
        assert_eq!(unsafe { libc::kill(self.number as i32, signal) }, 0);
    }

    /// Has the process that serves visitors stand still, or go on.
    pub fn hold(&self, is_held: bool) {
        let signal = if is_held { libc::SIGSTOP } else { libc::SIGCONT };
        // SAFETY: the call takes numbers only.
        assert_eq!(unsafe { libc::kill(self.serving() as i32, signal) }, 0);
    }

    /// Waits until it has ended, and returns how, and how long that took.
    pub fn ended(&mut self) -> (Option<i32>, Duration) {
        let start = Instant::now();
        self.has_ended = true;
        loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                return (status.code(), start.elapsed());
            }
            assert!(start.elapsed() < PATIENCE, "the server does not end");
            thread::sleep(Duration::from_millis(2));
        }
    }

    /// What a file next to the configuration holds, once this is in it.
    pub fn written(&self, name: &str, text: &str) -> String {
        let start = Instant::now();
        loop {
            let all = fs::read_to_string(self.folder.join(name)).unwrap_or_default();
            if all.contains(text) || start.elapsed() > PATIENCE {
                return all;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(self.address).unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream
    }

    /// Sends this and returns all that comes back until the server closes.
    pub fn send(&self, raw: &str) -> Vec<u8> {
        let mut stream = self.connect();
        stream.write_all(raw.as_bytes()).unwrap();
        let mut answer = Vec::new();
        if let Err(e) = stream.read_to_end(&mut answer) {
            panic!("{e} after {} bytes of the answer to {:?}", answer.len(), raw.lines().next());
        }
        answer
    }

    /// The status and the body of the answer to one request.
    pub fn get(&self, target: &str) -> (u16, Vec<u8>) {
        parts(&self.send(&request(target, "Connection: close\r\n")))
    }

    /// The resident anonymous memory of the running server in KiB. The per-CPU
    /// count in status can still be zero after the first request.
    pub fn memory(&self) -> u64 {
        let pages = fs::read_to_string(format!("/proc/{}/smaps_rollup", self.serving())).unwrap();
        pages
            .lines()
            .find_map(|line| line.strip_prefix("Anonymous:")?.trim().strip_suffix(" kB")?.parse().ok())
            .expect("the server's anonymous pages in smaps_rollup")
    }

    pub fn logged(&self, text: &str) -> bool {
        let start = Instant::now();
        while start.elapsed() < PATIENCE {
            if self.log.lock().unwrap().contains(text) {
                return true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        false
    }
}

/// The process that serves visitors, for a server with this number. One that was started as root has given that to a process of its own.
pub fn serving(number: u32) -> u32 {
    let is_child = |child: &u32| {
        let about = fs::read_to_string(format!("/proc/{child}/stat")).unwrap_or_default();
        let parent = about.rsplit_once(") ").and_then(|(_, rest)| rest.split(' ').nth(1)?.parse().ok());
        let given = fs::read(format!("/proc/{child}/environ")).unwrap_or_default();
        parent == Some(number) && given.split(|&sign| sign == 0).any(|one| one.starts_with(b"JETGATE_GUARD="))
    };
    let all = fs::read_dir("/proc").unwrap().flatten().filter_map(|entry| entry.file_name().to_str()?.parse().ok());
    all.into_iter().find(is_child).unwrap_or(number)
}

impl Drop for Server {
    fn drop(&mut self) {
        let ended = self.process.try_wait().unwrap();
        if thread::panicking() {
            eprintln!("the server ended: {ended:?}, its log:\n{}", self.log.lock().unwrap_or_else(|e| e.into_inner()));
        }
        // SAFETY: the call takes no pointers. The group is the one of the first process, which nobody has waited for if it is still there.
        unsafe { libc::kill(-(self.process.id() as i32), libc::SIGKILL) };
        let _ = self.process.wait();
        if !thread::panicking() {
            let _ = fs::remove_dir_all(&self.folder);
        }
        assert!(ended.is_none() || self.has_ended || thread::panicking(), "the server ended by itself: {ended:?}");
    }
}

pub fn request(target: &str, more: &str) -> String {
    format!("GET {target} HTTP/1.1\r\nHost: example.org\r\n{more}\r\n")
}

/// Reads the answer that comes next, which has a length.
pub fn next_answer(from: &mut impl BufRead) -> (u16, Vec<u8>) {
    let (head, body) = next_head(from);
    (head[9..12].parse().unwrap(), body)
}

/// The same with the whole head.
pub fn next_head(from: &mut impl BufRead) -> (String, Vec<u8>) {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert!(from.read_line(&mut head).unwrap() > 0, "the connection ended after {head:?}");
    }
    let length = head.lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length: ").map(str::to_owned));
    let mut body = vec![0; length.expect(&head).parse().unwrap()];
    from.read_exact(&mut body).unwrap();
    (head, body)
}

pub fn parts(answer: &[u8]) -> (u16, Vec<u8>) {
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n").expect("an answer with a head") + 4;
    let (head, mut body) = (std::str::from_utf8(&answer[..end]).unwrap(), &answer[end..]);
    let body = if head.contains("\r\ntransfer-encoding: chunked\r\n") { content(head, &mut body).unwrap() } else { body.to_vec() };
    (head[9..12].parse().unwrap(), body)
}

/// The whole answer to one request, as text.
pub fn ask(server: &Server, target: &str, more: &str) -> String {
    String::from_utf8_lossy(&server.send(&request(target, &format!("{more}Connection: close\r\n")))).into_owned()
}

/// Checks that an answer has all of this in it.
#[track_caller]
pub fn has(answer: &str, all: &[&str]) {
    for part in all {
        assert!(answer.contains(part), "no {part:?} in\n{answer}");
    }
}

/// Asks for files and answers of an application in all their forms, over HTTP/2 or HTTP/3.
pub fn check_forms(small: &str, large: &str, mut ask: impl FnMut(&str, &str, &[(&str, &str)]) -> Answer) {
    let texts = [("/", small.as_bytes().to_vec()), ("/large.css", large.as_bytes().to_vec())];
    let lines = "?Content-Type:%20text/x-own";
    let kinds = ["bytes/5000", "chunks/200000", "until-close/90000", "pieces/200000", "bytes/0"];
    let answers = kinds.iter().flat_map(|kind| {
        let size = kind.split_once('/').unwrap().1.parse().unwrap();
        ["app", "kept"].map(|block| (format!("/{block}/{kind}{lines}"), body(size)))
    });
    for (path, text) in texts.iter().map(|(path, text)| ((*path).to_owned(), text.clone())).chain(answers) {
        for coding in ["zstd", "br", "gzip", "identity", "zstd", "br", "gzip"] {
            let answer = ask("GET", &path, &[("accept-encoding", coding)]);
            let wanted = if coding == "identity" || text.is_empty() { "" } else { coding };
            assert_eq!((answer.status(), answer.field("content-encoding")), ("200", wanted), "{path}");
            assert!(answer.is_over && answer.reset.is_none() && forms::open(wanted, &answer.body) == text, "{path} as {coding}");
            assert_eq!(answer.field("transfer-encoding"), "");
            let length = answer.field("content-length");
            assert!(length.is_empty() || length == answer.body.len().to_string(), "{path} as {coding}");
        }
        if !text.is_empty() {
            let preferences = [("accept-encoding", "br;q=0.4, zstd;q=0"), ("accept-encoding", "gzip;q=0.9")];
            let answer = ask("GET", &path, &preferences);
            assert_eq!(answer.field("content-encoding"), "gzip", "{path}");
            assert!(forms::open("gzip", &answer.body) == text, "{path}");
            if path.starts_with("/app/") || path.starts_with("/kept/") {
                let answer = ask("GET", &path, &[("accept-encoding", "gzip"), ("cache-control", "no-transform")]);
                assert_eq!(answer.field("content-encoding"), "", "{path}");
                assert!(answer.body == text, "{path}");
            }
        }
        let answer = ask("HEAD", &path, &[("accept-encoding", "zstd")]);
        assert!(answer.is_over && answer.body.is_empty(), "{path}");
    }
}

/// Checks that requests over HTTP/2 or HTTP/3 are counted like all others. The site answers with 204, and with its numbers at `/numbers`.
#[track_caller]
pub fn check_counts(protocol: &str, get: &mut dyn FnMut(&str) -> Answer) -> String {
    (0..3).for_each(|_| assert_eq!(get("/").status(), "204"));
    let start = Instant::now();
    loop {
        let answer = get("/numbers");
        assert_eq!((answer.status(), answer.field("cache-control")), ("200", "no-store"));
        let page = String::from_utf8(answer.body).unwrap();
        if page.contains(&format!(",protocol=\"{protocol}\",code=\"204\"}} 3\n")) {
            return page;
        }
        assert!(start.elapsed() < PATIENCE, "{page}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// The lines of a site whose answers below `/slow/` get 1 MB in a second.
pub const LIMITED: &str = "files www\n/slow/* speed 1MB";

/// Fetches 3 MB twice on one connection. One answer gets 1 MB in a second, and the other one does not wait for it.
pub fn check_speed<C, S>(client: &mut C, get: impl Fn(&mut C, &str) -> S, end: impl Fn(&mut C, S) -> usize) {
    let mut times = Vec::new();
    // It is never faster. A busy machine makes it slower, but not every time.
    while times.len() < 5 {
        let start = Instant::now();
        let (slow, fast) = (get(client, "/slow/large"), get(client, "/large"));
        assert_eq!(end(client, fast), 3 << 20);
        let free = start.elapsed().as_secs_f64();
        assert_eq!(end(client, slow), 3 << 20);
        let limited = start.elapsed().as_secs_f64();
        assert!(limited >= 2.0, "3 MB took {limited} s");
        if limited < 4.0 && free < limited / 2.0 {
            return;
        }
        times.push((free, limited));
    }
    panic!("the free answer and the limited one took {times:?} s");
}

/// What newer OWASP rules have that the ones in the program do not.
const NEWER: &str = r#"
SecRule ARGS_GET_NAMES "@contains new-attack" "id:999001,phase:1,deny,status:403,log,msg:'A new attack'"
SecRule ARGS_POST "@contains new-attack" "id:999002,phase:2,deny,status:403,log,msg:'A new attack in a form'"
SecRule RESPONSE_STATUS "@streq 500" "id:999003,phase:3,deny,status:503,log,msg:'A new fault'"
SecRule RESPONSE_BODY "@contains new-leak" "id:999004,phase:4,deny,status:403,log,msg:'A new leak'"
"#;

/// The configuration for `newer_rules`.
pub fn guarded(address: impl std::fmt::Display) -> String {
    format!("example.org {{\nlisten 127.0.0.1:0\nrules owasp own.conf\napp http://{address}\n}}\n")
}

/// An operator of a rule that asks a program. It needs a while to say whether a value is good.
pub fn slow_look(name: &str) -> String {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("look.sh"), "#!/bin/sh\nsleep 0.1\n[ \"$1\" = good ] && echo 1 || echo 0\n").unwrap();
    fs::set_permissions(folder.join("look.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    format!("@inspectFile {}", folder.join("look.sh").display())
}

/// How long somebody else waits for `/free` in the middle, while some do this all the time. The server has one worker.
pub fn others_wait_while(server: &Server, busy: impl Fn(&AtomicBool) + Sync) -> Duration {
    let is_over = AtomicBool::new(false);
    thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| busy(&is_over));
        }
        thread::sleep(Duration::from_millis(100));
        let mut times: Vec<_> = (0..15)
            .map(|_| {
                let begin = Instant::now();
                has(&ask(server, "/free", "Connection: close\r\n"), &["HTTP/1.1 200 "]);
                thread::sleep(Duration::from_millis(5));
                begin.elapsed()
            })
            .collect();
        is_over.store(true, Relaxed);
        times.sort_unstable();
        times[times.len() / 2]
    })
}

/// Starts a server that finds this state of the OWASP rules, and the newer ones with the version 4.99.0.
pub fn newer_rules(address: impl std::fmt::Display, state: &str) -> Server {
    newer_rules_beside(&guarded(address), "SecResponseBodyAccess On\n", state)
}

/// The same with a configuration and a file `own.conf` of its own.
pub fn newer_rules_beside(config: &str, own_rules: &str, state: &str) -> Server {
    let own = Path::new(env!("CARGO_MANIFEST_DIR")).join("../firewall/crs");
    let rules = fs::read_dir(own.join("rules")).unwrap().map(|file| format!("rules/{}", file.unwrap().file_name().to_str().unwrap()));
    let mut files = vec![("state/rules/state".to_owned(), state.to_owned()), ("own.conf".to_owned(), own_rules.to_owned())];
    for name in ["crs-setup.conf.example".to_owned(), "jetgate.conf".to_owned()].into_iter().chain(rules) {
        let more = if name == "jetgate.conf" { NEWER } else { "" };
        files.push((format!("state/rules/4.99.0/{name}"), fs::read_to_string(own.join(&name)).unwrap() + more));
    }
    let files: Vec<_> = files.iter().map(|(name, text)| (&**name, &**text)).collect();
    Server::with(config, &files)
}

/// The state in which the newer rules are on trial since now.
pub fn on_trial() -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    format!("used 4.99.0\ntrial {now}\n")
}

/// The client and the test application share a file limit. They can hold thousands of sockets at once.
pub fn room_for_sockets() {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: both calls use a valid struct. Only this test process's soft limit may grow.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit), 0);
        let wanted = limit.rlim_max.min(16_384);
        if limit.rlim_cur < wanted {
            limit.rlim_cur = wanted;
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit), 0);
        }
    }
}

/// An address where nobody listens. The system could give one that it has chosen to somebody else a moment later, but not these.
pub fn nobody() -> SocketAddr {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    loop {
        let port = 61_000 + (process::id() as u16 % 40 * 100 + NEXT.fetch_add(1, Ordering::Relaxed)) % 4_000;
        // Other tests that run at the same time see this mark, and take another port until this process ends.
        let Ok(mark) = UdpSocket::bind(("127.0.0.9", port)) else { continue };
        if is_free(("127.0.0.1", port)) {
            mem::forget(mark);
            return SocketAddr::from(([127, 0, 0, 1], port));
        }
    }
}
