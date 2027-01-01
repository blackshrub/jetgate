//! Talks to a real PHP-FPM: `PHP_FPM=/path/of/socket cargo test -p fastcgi`. It has to see the folder of the socket
//! under the same path, where the test puts its script. Without `PHP_FPM` nothing is tested here.
use fastcgi::{Params, Part, Reader, body_end, head, log_line, stdin};
use std::{
    env, fs,
    io::{self, ErrorKind, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

const SCRIPT: &str = r#"<?php
http_response_code(404);
header('X-Test: ' . $_SERVER['HTTP_X_FORWARDED_FOR'] . ' ' . ($_SERVER['HTTP_X_DOT'] ?? 'no dot'));
setcookie('a', '1');
setcookie('b', '2');
header('X-Log: ' . (ini_get('fastcgi.logging') && !ini_get('error_log') ? 'here' : 'elsewhere'));
error_log("first\nsecond");
$many = array_filter($_SERVER, fn($name) => str_starts_with($name, 'MANY_'), ARRAY_FILTER_USE_KEY);
echo count($many), ' ', strlen(implode($many)), ' ', strlen($_SERVER['LONG'] ?? ''), "\n";
echo file_get_contents('php://input');
"#;

#[derive(Debug)]
struct Answer {
    status: u16,
    lines: Vec<String>,
    log: String,
    content: Vec<u8>,
}

fn ask(connection: &mut UnixStream, number: u16, script: &str, body: &[u8], fill: impl Fn(&mut Params)) -> io::Result<Answer> {
    let mut out = vec![];
    let mut params = Params::fastcgi(number, Some(body.len() as u64), true, &mut out);
    for (name, value) in [("REQUEST_METHOD", "POST"), ("SCRIPT_FILENAME", script), ("SCRIPT_NAME", "/a.php"), ("REQUEST_URI", "/a")] {
        params.add(name.as_bytes(), value.as_bytes());
    }
    params.header(b"X-Forwarded-For", b"192.0.2.1");
    fill(&mut params);
    params.end().unwrap();
    for piece in body.chunks(65_535) {
        let (head, padding) = stdin(number, piece.len()).unwrap();
        [&head, piece, padding].iter().for_each(|part| out.extend_from_slice(part));
    }
    out.extend_from_slice(&body_end(number));
    connection.write_all(&out)?;

    let (mut reader, mut buffer, mut content, mut log) = (Reader::new(number), vec![0; 10_000], vec![], vec![]);
    'read: loop {
        let n = connection.read(&mut buffer)?;
        if n == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        let mut at = 0;
        loop {
            match reader.next(&buffer[..n], &mut at).map_err(io::Error::other)? {
                Part::Content(part) => content.extend_from_slice(&buffer[part]),
                Part::Log(part) => log.extend_from_slice(&buffer[part]),
                Part::More => break,
                Part::End(end) => {
                    assert_eq!((end.status, end.refused, at), (0, None, n));
                    break 'read;
                }
            }
        }
    }
    let head = head(&content, 8000).map_err(io::Error::other)?.ok_or_else(|| io::Error::other("no head"))?;
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    assert_eq!(head.reason, Some(&b"Not Found"[..]));
    let lines = head.lines().map(|(name, value)| text(name) + ": " + &text(value)).collect();
    Ok(Answer { status: head.status, lines, log: log_line(&log), content: content[head.length..].to_vec() })
}

#[test]
fn talks_to_php() {
    let Some(socket) = env::var_os("PHP_FPM") else { return eprintln!("skipped: PHP_FPM is not set") };
    let script = Path::new(&socket).with_file_name("jetgate-test.php");
    fs::write(&script, SCRIPT).unwrap();
    let path = script.to_str().unwrap();
    let connect = || {
        let connection = UnixStream::connect(&socket).unwrap();
        connection.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        connection
    };

    let mut connection = connect();
    let body: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
    // Two on the same connection. The second has no body, and params for one record.
    let first = ask(&mut connection, 1, path, &body, |params| {
        (0..3000).for_each(|n| params.add(format!("MANY_{n}").as_bytes(), &[b'v'; 90]));
        params.add(b"LONG", &[b'v'; 60_000]);
        params.add(b"HTTP_X.DOT", b"a dot becomes an underscore");
    })
    .unwrap();
    assert_eq!(first.status, 404);
    assert!(first.content == [b"3000 270000 60000\n", &body[..]].concat());
    assert!(first.lines.contains(&"X-Test: 192.0.2.1 a dot becomes an underscore".into()), "{:?}", first.lines);
    let cookies: Vec<_> = first.lines.iter().filter(|line| line.starts_with("Set-Cookie: ")).collect();
    assert_eq!(cookies, ["Set-Cookie: a=1", "Set-Cookie: b=2"]);
    println!("the log of PHP: {:?}", first.log);
    // The settings of PHP decide whether its log comes to the web server.
    let here = first.lines.contains(&"X-Log: here".into());
    assert_eq!(first.log.contains("first") && first.log.contains("second"), here, "{:?}", first.log);

    let second = ask(&mut connection, 40_000, path, b"", |_| {}).unwrap();
    assert_eq!(second.content, b"0 0 0\n");
    assert!(second.lines.contains(&"X-Test: 192.0.2.1 no dot".into()));

    // A pool with one worker cannot accept a new connection while this one stays open.
    drop(connection);
    // PHP closes the connection for a pair longer than a record. A timeout proves nothing.
    let error = ask(&mut connect(), 1, path, b"", |params| params.add(b"LONG", &[b'v'; 70_000])).expect_err("PHP accepted the pair");
    assert!(matches!(error.kind(), ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe), "{error}");
    fs::remove_file(script).unwrap();
}
