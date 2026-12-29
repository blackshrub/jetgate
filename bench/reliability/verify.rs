//! Fixed loopback client for endurance.py. One outstanding GET per connection.
//! Stop the run on any I/O error or unexpected response. No retries.
use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    sync::{Arc, Barrier},
    thread,
    time::{Duration, Instant},
};

// A failure before the barrier must also stop the other clients.
#[cfg(not(panic = "abort"))]
compile_error!("build this test with -C panic=abort");

const CLIENTS: u64 = 128;
const SIZES: [usize; 4] = [256, 1024, 4096, 16384];

fn visit(client: u64, start: &Barrier, count: u64, duration: Duration) -> (Vec<u64>, u128) {
    let mut stream = BufReader::new(TcpStream::connect("127.0.0.1:18080").unwrap());
    let timeout = Some(Duration::from_secs(10));
    stream.get_ref().set_nodelay(true).unwrap();
    stream.get_ref().set_read_timeout(timeout).unwrap();
    stream.get_ref().set_write_timeout(timeout).unwrap();
    let mut buckets = vec![0u64; 10001];
    let mut longest = 0;
    let mut line = String::new();
    let mut body = [0; 16384];
    let pages = SIZES.map(|size| vec![b'a' + size.trailing_zeros() as u8; size]);
    start.wait();
    let since = Instant::now();
    for n in 0..count {
        let page = ((client + n) % 4) as usize;
        let id = n * CLIENTS + client;
        let request = format!(
            "GET /{page}.txt?seq={id} HTTP/1.1\r\nHost: files.test\r\nUser-Agent: jetgate-test\r\nAccept: */*\r\n\r\n"
        );
        // Spread the work over the whole run, even when the machine has spare capacity.
        let due = duration.as_nanos() * n as u128 / count as u128;
        if let Some(wait) = Duration::from_nanos(due as u64).checked_sub(since.elapsed()) {
            thread::sleep(wait);
        }
        let sent = Instant::now();
        stream.get_mut().write_all(request.as_bytes()).unwrap();
        line.clear();
        stream.read_line(&mut line).unwrap();
        assert_eq!(line, "HTTP/1.1 200 OK\r\n", "request {id}");
        let (mut length, mut sequence) = (None, None);
        loop {
            line.clear();
            stream.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
            let (key, value) = line.split_once(':').expect("expected a response header");
            if key.eq_ignore_ascii_case("content-length") {
                assert!(
                    length
                        .replace(value.trim().parse::<usize>().unwrap())
                        .is_none()
                );
            } else if key.eq_ignore_ascii_case("x-sequence") {
                assert!(
                    sequence
                        .replace(value.trim().parse::<u64>().unwrap())
                        .is_none()
                );
            }
            assert!(!key.eq_ignore_ascii_case("transfer-encoding"));
        }
        assert_eq!(sequence, Some(id));
        assert_eq!(length, Some(SIZES[page]), "request {id}");
        let got = &mut body[..SIZES[page]];
        stream.read_exact(got).unwrap();
        assert!(got == pages[page], "incorrect body for request {id}");
        let micros = sent.elapsed().as_nanos().div_ceil(1000);
        buckets[micros.min(10000) as usize] += 1;
        longest = longest.max(micros);
    }
    (buckets, longest)
}

fn main() {
    assert_ne!(
        fs::read_link("/proc/1/ns/net").unwrap(),
        fs::read_link("/proc/self/ns/net").unwrap()
    );
    let devices = fs::read_to_string("/proc/net/dev").unwrap();
    assert_eq!(devices.lines().skip(2).count(), 1);
    assert!(
        devices
            .lines()
            .nth(2)
            .unwrap()
            .trim_start()
            .starts_with("lo:")
    );
    let (total, seconds) = match env::args().nth(1).as_deref() {
        Some("smoke") => (4096, 1),
        Some("trial") => (4_166_656, 30),
        Some("full") => (1_000_000_000, 7200),
        _ => panic!("run endurance.py"),
    };
    assert_eq!(total % CLIENTS, 0);
    let start = Arc::new(Barrier::new(CLIENTS as usize));
    let clients: Vec<_> = (0..CLIENTS)
        .map(|client| {
            let start = start.clone();
            thread::spawn(move || {
                visit(
                    client,
                    &start,
                    total / CLIENTS,
                    Duration::from_secs(seconds),
                )
            })
        })
        .collect();
    let mut merged = vec![0u64; 10001];
    let mut longest = 0;
    for client in clients {
        let (buckets, maximum) = client.join().unwrap();
        for (sum, n) in merged.iter_mut().zip(buckets) {
            *sum += n;
        }
        longest = longest.max(maximum);
    }
    assert_eq!(merged.iter().sum::<u64>(), total);
    for p in [50, 95, 99] {
        let mut seen = 0;
        for (us, n) in merged.iter().enumerate() {
            seen += n;
            if seen * 100 >= p * total {
                println!("p{p}_us {}{us}", if us == 10000 { ">=" } else { "" });
                break;
            }
        }
    }
    println!("max_us {longest}\nverified {total}");
}
