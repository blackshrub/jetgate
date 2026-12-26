//! The server where io_uring is missing or forbidden.
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
};

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn get(from: &mut BufReader<TcpStream>, host: &str, path: &str) -> Vec<u8> {
    write!(from.get_mut(), "GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
    let mut length = 0;
    loop {
        let mut line = String::new();
        assert!(from.read_line(&mut line).unwrap() > 0, "the connection ended");
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length: ") {
            length = value.trim().parse().unwrap();
        }
        if line == "\r\n" {
            break;
        }
    }
    let mut body = vec![0; length];
    from.read_exact(&mut body).unwrap();
    body
}

#[test]
fn it_serves_files_with_epoll() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("epoll-{}", std::process::id()));
    fs::create_dir_all(folder.join("www")).unwrap();
    let large: Vec<u8> = (0..3_000_000_u32).map(|i| ((i * 31) >> 3) as u8).collect();
    fs::write(folder.join("www/index.html"), "hello").unwrap();
    fs::write(folder.join("www/large.bin"), &large).unwrap();
    fs::write(folder.join("jetgate.conf"), "workers 2\nhttp://127.0.0.1:0 {\n    files www\n    rules off\n}\n").unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_jetgate"));
    let mut server = Server(command.arg(&folder).env("JETGATE_WITHOUT_IO_URING", "1").stderr(Stdio::piped()).spawn().unwrap());
    let mut stderr = BufReader::new(server.0.stderr.take().unwrap());
    let mut said = String::new();
    let address = loop {
        let start = said.len();
        assert!(stderr.read_line(&mut said).unwrap() > 0, "the server ended before it listened:\n{said}");
        if let Some(address) = said[start..].strip_prefix("listening on ") {
            break address.trim().to_owned();
        }
    };
    assert_eq!(said.matches("using epoll instead of io_uring").count(), 1, "{said}");
    // So many at once that the workers have to pass some of them on to each other.
    let visitors: Vec<_> = (0..40)
        .map(|_| {
            let (address, large) = (address.clone(), large.clone());
            thread::spawn(move || {
                let mut stream = BufReader::new(TcpStream::connect(&address).unwrap());
                for _ in 0..3 {
                    assert_eq!(get(&mut stream, &address, "/"), b"hello");
                    assert!(get(&mut stream, &address, "/large.bin") == large, "the large file is not the same");
                }
            })
        })
        .collect();
    visitors.into_iter().for_each(|visitor| visitor.join().unwrap());
    fs::remove_dir_all(&folder).unwrap();
}
