//! The same sequence of application answers must reach the client intact,
//! regardless of where the application ends a chunk or a write.
mod common;

use common::{
    Random, Server, body, chunked, content,
    origin::{Origin, field, target},
    request,
};
use std::io::{BufRead, BufReader, Write};

#[test]
fn lengths_and_chunks_on_one_connection() {
    let mut random = Random(0x2871_03b2);
    let mut sizes = vec![0, 1, 15, 16, 255, 256, 4095, 4096, 16383, 16384, 65535, 65536, 65537];
    sizes.extend((0..19).map(|_| random.below(65536)));
    let mut cases = Vec::new();
    for size in sizes {
        let status = random.one(&["200 OK", "201 Created", "202 Accepted", "404 Not Found"]);
        for chunk in [None, Some(1 + random.below(8192))] {
            cases.push((size, status, chunk));
        }
    }

    let answers = cases.clone();
    let app = Origin::new(move |head, _, stream| {
        let index: usize = target(head)[1..].parse().unwrap();
        let (size, status, chunk) = answers[index];
        let data = body(size);
        let (framing, data) = match chunk {
            None => (format!("Content-Length: {size}"), data),
            Some(n) => ("Transfer-Encoding: chunked".to_owned(), chunked(&data, n)),
        };
        let mut response = format!("HTTP/1.1 {status}\r\nX-Case: {index}\r\n{framing}\r\n\r\n").into_bytes();
        let mut random = Random(0xa236_b402 + index as u64);
        let split = 1 + random.below(response.len() - 1);
        response.extend_from_slice(&data);
        stream.write_all(&response[..split]).unwrap();
        for part in response[split..].chunks(1 + random.below(4096)) {
            stream.write_all(part).unwrap();
        }
    });

    let site = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp http://{}\n}}\n", app.address);
    for ring in [true, false] {
        let server = Server::begin(&site, &[], ring);
        let mut client = BufReader::new(server.connect());
        for (index, &(size, status, chunk)) in cases.iter().enumerate() {
            let path = format!("/{index}");
            client.get_mut().write_all(request(&path, "").as_bytes()).unwrap();
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert!(client.read_line(&mut head).unwrap() > 0, "case {index} ended after {head:?}");
            }
            assert!(head.starts_with(&format!("HTTP/1.1 {} ", &status[..3])), "case {index}: {head}");
            assert_eq!(field(&head, "x-case"), Some(&path[1..]));
            let received = content(&head, &mut client).unwrap();
            assert_eq!(received.len(), size, "case {index} with chunk {chunk:?}");
            assert!(received == body(size), "case {index} with chunk {chunk:?} changed bytes");
        }
    }
    assert_eq!(app.seen.lock().unwrap().len(), 2 * cases.len());
}
