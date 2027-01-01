//! Sites that come and go with containers, asked for by a Docker that this test plays.
mod common;

use common::{Application, Server};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    os::unix::net::{UnixListener, UnixStream},
    path::PathBuf,
    process::Command,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

/// Sites of containers have port 80, which may belong to somebody else on this machine. Whoever may not make a network of their own
/// cannot try this.
fn has_network() -> bool {
    // SAFETY: only this thread changes, and what it starts from now on.
    let is_alone = unsafe { libc::unshare(libc::CLONE_NEWNET) } == 0;
    is_alone && Command::new("ip").args(["link", "set", "lo", "up"]).status().is_ok_and(|status| status.success())
}

struct Docker {
    path: PathBuf,
    list: Arc<Mutex<String>>,
    /// The ports that the image of every container names.
    ports: Arc<Mutex<String>>,
    listeners: Arc<Mutex<Vec<UnixStream>>>,
}

impl Docker {
    fn start(name: &str) -> Self {
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}.sock", std::process::id()));
        let _ = fs::remove_file(&path);
        let docker = Self { list: Arc::new(Mutex::new("[]".to_owned())), ports: Arc::default(), listeners: Arc::default(), path };
        docker.open();
        docker
    }

    fn open(&self) {
        let socket = UnixListener::bind(&self.path).unwrap();
        let (list, ports, listeners) = (self.list.clone(), self.ports.clone(), self.listeners.clone());
        thread::spawn(move || {
            for stream in socket.incoming() {
                let mut stream = stream.unwrap();
                let mut first = String::new();
                let mut head = BufReader::new(stream.try_clone().unwrap());
                head.read_line(&mut first).unwrap();
                while head.read_line(&mut String::new()).unwrap() > 2 {}
                assert!(first.ends_with(" HTTP/1.0\r\n"), "{first}");
                let _ = stream.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n");
                if first.starts_with("GET /events?") {
                    assert!(first.contains("%22rename%22"), "{first}");
                    listeners.lock().unwrap().push(stream);
                } else if first.starts_with("GET /containers/1/json ") {
                    let _ = write!(stream, r#"{{"Id":"1","Config":{{"ExposedPorts":{{{}}}}}}}"#, ports.lock().unwrap());
                } else {
                    assert!(first.starts_with("GET /containers/json?filters=%7B%7D "), "{first}");
                    let _ = stream.write_all(list.lock().unwrap().as_bytes());
                }
            }
        });
    }

    /// From now on these containers run.
    fn runs(&self, containers: &[String]) {
        self.changed(containers, "start");
    }

    fn changed(&self, containers: &[String], action: &str) {
        *self.list.lock().unwrap() = format!("[{}]", containers.join(","));
        let event = format!("{{\"Action\":\"{action}\"}}\n");
        self.listeners.lock().unwrap().retain_mut(|stream| stream.write_all(event.as_bytes()).is_ok());
    }
}

/// A container of the service `shop`, as Docker lists it.
fn shop(number: u32, application: &Application, labels: &str) -> String {
    format!(
        r#"{{"Id":"{number}","Names":["/shop-web-{number}"],"Created":{number},"State":"running","Status":"Up 1 second","Ports":[],
        "Labels":{{"com.docker.compose.project":"shop","com.docker.compose.service":"web","jetgate.port":"{}",{labels}}},
        "HostConfig":{{"NetworkMode":"shop"}},"NetworkSettings":{{"Networks":{{"shop":{{"NetworkID":"1","IPAddress":"127.0.0.1"}}}}}}}}"#,
        application.address.port()
    )
}

const SITE: &str = r#""jetgate.site":"http://shop.example.com""#;

/// What a visitor of this site gets, or nothing if nobody listens.
fn visit(host: &str, target: &str) -> Option<String> {
    let mut stream = TcpStream::connect("127.0.0.1:80").ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(stream, "GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").ok()?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).ok()?;
    Some(String::from_utf8_lossy(&answer).into_owned())
}

#[track_caller]
fn until(what: &str, is_so: impl Fn() -> bool) {
    let start = Instant::now();
    while !is_so() {
        assert!(start.elapsed() < Duration::from_secs(20), "not within 20 seconds: {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn is_there(host: &str) -> bool {
    visit(host, "/bytes/3").is_some_and(|answer| answer.starts_with("HTTP/1.1 200"))
}

/// Whether requests come to this application from now on.
fn answers(application: &Application) -> bool {
    let before = application.seen.lock().unwrap().len();
    (0..4).for_each(|_| _ = visit("shop.example.com", "/bytes/3"));
    application.seen.lock().unwrap().len() > before
}

/// An application by the name of its container, which gets another address when it starts again.
#[test]
fn an_application_is_found_by_the_name_of_its_container() {
    if !has_network() {
        return;
    }
    let docker = Docker::start("names");
    let application = Application::start();
    let config = format!(
        "docker {}\nhttp://own.example.com {{\nlisten 127.0.0.1:80\napp shop-web-1:{}\n}}\n",
        docker.path.display(),
        application.address.port()
    );
    let _server = Server::with(&config, &[]);
    assert!(!is_there("own.example.com"));
    let container = shop(1, &application, r#""a":"b""#);
    let refused = || visit("own.example.com", "/bytes/3").is_some_and(|answer| answer.starts_with("HTTP/1.1 502"));
    // Nothing listens at the first address.
    docker.runs(&[container.replace("\"127.0.0.1\"", "\"127.0.0.9\"")]);
    until("a refusal", refused);
    docker.runs(std::slice::from_ref(&container));
    let start = Instant::now();
    until("the new address", || is_there("own.example.com"));
    assert!(start.elapsed() < Duration::from_secs(8), "{:?}", start.elapsed());

    // Only the name changes. The same application still answers at the same address.
    docker.changed(&[container.replace("shop-web-1", "shop-web-2")], "rename");
    until("the old name to stop working", refused);
    docker.changed(&[container], "rename");
    until("the original name to work again", || is_there("own.example.com"));
}

/// Podman lists only the ports that are published.
#[test]
fn a_port_that_only_the_image_names_is_found() {
    if !has_network() {
        return;
    }
    let docker = Docker::start("ports");
    let application = Application::start();
    let port = application.address.port();
    *docker.ports.lock().unwrap() = format!(r#""{port}/tcp":{{}},"53/udp":{{}}"#);
    docker.runs(&[shop(1, &application, SITE).replace(&format!(r#""jetgate.port":"{port}","#), "")]);
    let _server = Server::with(&format!("docker {}\n", docker.path.display()), &[]);
    until("the site", || is_there("shop.example.com"));
}

#[test]
fn a_site_comes_and_goes_with_its_containers() {
    if !has_network() {
        return;
    }
    let docker = Docker::start("comes");
    let [first, second, third] = [(); 3].map(|()| Application::start());
    let config = format!("docker {}\nhttp://own.example.com {{\nlisten 127.0.0.1:0\nrespond 204\n}}\n", docker.path.display());
    let mut server = Server::with(&config, &[]);
    assert!(visit("shop.example.com", "/").is_none());

    docker.runs(&[shop(1, &first, SITE)]);
    until("the first container", || is_there("shop.example.com"));
    assert!(server.logged(&format!("Containers: http://shop.example.com goes to 127.0.0.1:{}.", first.address.port())));
    // Somebody edits the configuration, and is not done. The containers go on without it.
    server.write("half a li");
    docker.runs(&[shop(1, &first, SITE), shop(2, &second, SITE)]);
    until("the second container", || answers(&second) && answers(&first));
    docker.runs(&[shop(2, &second, SITE)]);
    until("the end of the first one", || !answers(&first));
    // The new version is there a moment after the old one.
    docker.runs(&[]);
    thread::sleep(Duration::from_millis(600));
    assert!(is_there("shop.example.com"));
    docker.runs(&[shop(3, &third, SITE)]);
    until("the new version", || answers(&third));
    assert!(!answers(&second));

    // An error of a person changes nothing, and the containers stay when it is mended.
    let (is_taken, said) = server.say("reload");
    assert!(!is_taken, "{said}");
    assert!(is_there("shop.example.com"));
    let (is_taken, said) = server.change(&config);
    assert!(is_taken && is_there("shop.example.com"), "{said}");

    // After a restart, nobody waits for Docker.
    let _ = fs::remove_file(&docker.path);
    server.signal(libc::SIGTERM);
    server.ended();
    server.again();
    until("the site after a restart", || is_there("shop.example.com"));
    assert!(server.logged("cannot be reached"));
    docker.open();
    docker.runs(&[shop(4, &first, SITE)]);
    until("Docker again", || answers(&first));
    assert!(server.logged("The containers are heard again."));
}

#[test]
fn a_container_cannot_take_what_belongs_to_others() {
    if !has_network() {
        return;
    }
    let docker = Docker::start("takes");
    let [mine, other] = [(); 2].map(|()| Application::start());
    // The second one has no certificate that anybody would give.
    docker.runs(&[
        shop(1, &other, r#""jetgate.site":"http://own.example.com""#),
        shop(2, &other, r#""jetgate.site":"https://printer""#),
        shop(3, &other, r#""jetgate.site":"shop.example.com { rules off }""#),
        shop(4, &mine, r#""jetgate.site":"http://shop.example.com","jetgate.prot":"80""#),
    ]);
    let config = format!("docker {}\nhttp://own.example.com {{\napp {}\n}}\n", docker.path.display(), mine.address);
    let server = Server::with(&config, &[]);
    until("the good one", || is_there("shop.example.com"));
    assert!(is_there("own.example.com"));
    assert!(other.seen.lock().unwrap().is_empty());
    for text in [
        "a container asks for own.example.com too, and gets none of its visitors",
        "the container of https://printer is left out",
        "Container shop-web-3 gets no visitors: jetgate.site is \"{\"",
        "Container shop-web-4: the label jetgate.prot is unknown.",
        "Containers: http://shop.example.com goes to ",
    ] {
        assert!(server.logged(text), "{text}\n{}", server.log.lock().unwrap());
    }
}
