//! What TLS costs the server: processor time per handshake, size of the first flight, memory of a quiet connection and
//! the speed of a long answer. The visitor runs in the same thread and is joined by memory, but only the time and the
//! memory of calls into the server's side count. Needs Linux with 64 bits and the program `openssl`.
//!
//!     cargo run --release -p tls --example tls_speed
//!
//! A word behind it, such as `resumed`, runs only what begins with it. That helps with a profile.

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::cipher_suite::{TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, HandshakeKind, SignatureScheme};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::ops::Range;
use std::process::{self, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicUsize, Ordering::Relaxed};
use std::time::Duration;
use std::{env, fs};
use tls::{Certificate, Connection, Rules, Site, Sites, Tls};

const BATCHES: usize = 60;
const RECORD: usize = 16_384;

fn main() {
    let sites = |kind: &[&str]| {
        let site = Site { names: vec!["example.com".into()], certificates: vec![certificate(kind)], rules: Rules::default() };
        Tls::new(Sites::new(vec![site]).unwrap())
    };
    let ecdsa = sites(&["ec", "-pkeyopt", "ec_paramgen_curve:P-256"]);
    // Browsers send both keys at once.
    let browser: &[_] = &[kx_group::X25519MLKEM768, kx_group::X25519];
    let older: &[_] = &[kx_group::X25519];
    let fresh = |groups| visitor(groups, Resumption::disabled());

    println!("{:<34}{:>10}{:>12}{:>15}{:>26}", "handshakes, server side", "a second", "each", "first flight", "allocated");
    handshakes("full, P-256", &ecdsa, &fresh(browser), HandshakeKind::Full, 50);
    handshakes("full with X25519 only, P-256", &ecdsa, &fresh(older), HandshakeKind::Full, 50);
    handshakes("full, RSA 2048", &sites(&["rsa:2048"]), &fresh(browser), HandshakeKind::Full, 20);
    handshakes("full, Ed25519", &sites(&["ed25519"]), &fresh(browser), HandshakeKind::Full, 50);
    let returning = visitor(browser, Resumption::in_memory_sessions(8));
    handshake(&ecdsa, &returning, &mut Wire::default(), &mut Cost::default());
    handshakes("resumed", &ecdsa, &returning, HandshakeKind::Resumed, 50);

    if wanted("quiet") {
        quiet(&ecdsa, &fresh(browser));
    }
    if wanted("records") {
        long_answer(&ecdsa, &fresh(browser));
    }
    if wanted("parts") {
        parts();
    }
}

fn wanted(name: &str) -> bool {
    env::args().nth(1).is_none_or(|start| name.starts_with(&start))
}

/// What the calls into the server's side cost.
#[derive(Default)]
struct Cost {
    time: Duration,
    allocations: usize,
    allocated: usize,
    /// Still in use after the calls.
    held: isize,
    first_flight: Option<usize>,
}

impl Cost {
    /// Never inlined, so that everything below it in a profile is the server's.
    #[inline(never)]
    fn of<T>(&mut self, call: impl FnOnce() -> T) -> T {
        let before = (ALLOCATIONS.load(Relaxed), ALLOCATED.load(Relaxed), HELD.load(Relaxed));
        COUNTING.store(true, Relaxed);
        let start = processor_time();
        let result = call();
        self.time += processor_time() - start;
        COUNTING.store(false, Relaxed);
        self.allocations += ALLOCATIONS.load(Relaxed) - before.0;
        self.allocated += ALLOCATED.load(Relaxed) - before.1;
        self.held += HELD.load(Relaxed) - before.2;
        result
    }
}

/// The buffers of the server. It keeps them for the next visitor, so they are not counted.
struct Wire {
    input: Vec<u8>,
    output: Vec<u8>,
    plain: Vec<Range<usize>>,
}

impl Default for Wire {
    fn default() -> Self {
        Self { input: Vec::with_capacity(64 * 1024), output: Vec::with_capacity(2 * 1024 * 1024), plain: Vec::with_capacity(16) }
    }
}

fn handshake(tls: &Tls, visitor: &Arc<ClientConfig>, wire: &mut Wire, cost: &mut Cost) -> Connection {
    let mut client = ClientConnection::new(visitor.clone(), "example.com".try_into().unwrap()).unwrap();
    let mut server = cost.of(|| tls.connection());
    wire.input.clear();
    while client.wants_write() {
        client.write_tls(&mut wire.input).unwrap();
        wire.output.clear();
        let received = cost.of(|| server.receive(&mut wire.input, &mut wire.plain, &mut wire.output)).unwrap();
        wire.input.drain(..received.used);
        cost.first_flight.get_or_insert(wire.output.len());
        let mut output = &wire.output[..];
        while !output.is_empty() {
            client.read_tls(&mut output).unwrap();
            client.process_new_packets().unwrap();
        }
    }
    assert!(server.ready());
    server
}

/// From the first byte of a visitor until the memory is free again.
fn handshakes(name: &str, tls: &Tls, visitor: &Arc<ClientConfig>, kind: HandshakeKind, rounds: usize) {
    if !wanted(name) {
        return;
    }
    let mut wire = Wire::default();
    let cost = fastest(|| {
        let mut cost = Cost::default();
        for _ in 0..rounds {
            let server = handshake(tls, visitor, &mut wire, &mut cost);
            assert_eq!(server.handshake(), Some(kind));
            cost.of(|| drop(server));
        }
        cost
    });
    let each = cost.time.as_secs_f64() / rounds as f64;
    let flight = format!("{} bytes", cost.first_flight.unwrap());
    let allocated = format!("{} times, {} bytes", cost.allocations / rounds, cost.allocated / rounds);
    println!("{name:<34}{:>10.0}{:>9.1} µs{flight:>15}{allocated:>26}", 1.0 / each, each * 1e6);
}

/// Other programs can only add time, so the fastest batch is the closest to the truth.
fn fastest(mut batch: impl FnMut() -> Cost) -> Cost {
    (0..BATCHES).map(|_| batch()).min_by_key(|cost| cost.time).unwrap()
}

fn quiet(tls: &Tls, visitor: &Arc<ClientConfig>) {
    const VISITORS: usize = 100;
    let (mut wire, mut cost) = (Wire::default(), Cost::default());
    let servers: Vec<_> = (0..VISITORS).map(|_| handshake(tls, visitor, &mut wire, &mut cost)).collect();
    let held = cost.held as usize / VISITORS;
    println!("quiet connection: {held} bytes allocated, and {} in the connection itself", size_of_val(&servers[0]));
}

fn long_answer(tls: &Tls, visitor: &Arc<ClientConfig>) {
    const TIMES: usize = 20;
    let body = vec![b'a'; 64 * RECORD];
    let mut wire = Wire::default();
    let mut server = handshake(tls, visitor, &mut wire, &mut Cost::default());
    assert_eq!(server.cipher(), Some(TLS13_AES_128_GCM_SHA256.suite()));
    let answers = fastest(|| {
        let mut cost = Cost::default();
        for _ in 0..TIMES {
            wire.output.clear();
            cost.of(|| server.send(&[&body], &mut wire.output)).unwrap();
        }
        cost
    });
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &[7; 16]).unwrap());
    let mut record = vec![b'a'; RECORD];
    let cipher = fastest(|| {
        let mut cost = Cost::default();
        cost.of(|| {
            for _ in 0..TIMES * 64 {
                let nonce = Nonce::assume_unique_for_key([1; 12]);
                let _ = black_box(key.seal_in_place_separate_tag(nonce, Aad::from([0; 5]), &mut record).unwrap());
            }
        });
        cost
    });
    let speed = |cost: &Cost| (TIMES * body.len()) as f64 / 1e6 / cost.time.as_secs_f64();
    println!("records of 16 KB: {:.0} MB/s, AES-128-GCM alone {:.0} MB/s", speed(&answers), speed(&cipher));
}

/// The work that no server can leave out.
fn parts() {
    let (key, random) = (EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(), SystemRandom::new());
    // As long as what a handshake of TLS 1.3 signs.
    let message = [b' '; 130];
    println!("parts alone");
    part("signature with P-256", || {
        black_box(key.sign(&random, &message).unwrap());
    });
    let exchange = |group: &'static dyn SupportedKxGroup| {
        let visitor = group.start().unwrap();
        move || {
            black_box(group.start_and_complete(visitor.pub_key()).unwrap());
        }
    };
    part("key exchange with X25519", exchange(kx_group::X25519));
    part("key exchange with X25519MLKEM768", exchange(kx_group::X25519MLKEM768));
}

fn part(name: &str, mut call: impl FnMut()) {
    const TIMES: usize = 100;
    let cost = fastest(|| {
        let mut cost = Cost::default();
        cost.of(|| (0..TIMES).for_each(|_| call()));
        cost
    });
    println!("{name:<34}{:>19.1} µs", cost.time.as_secs_f64() * 1e6 / TIMES as f64);
}

/// A certificate that signs itself.
fn certificate(kind: &[&str]) -> Certificate {
    let folder = env::temp_dir().join(format!("tls-speed-{}", process::id()));
    fs::create_dir_all(&folder).unwrap();
    let (chain, key) = (folder.join("certificate"), folder.join("key"));
    let mut command = Command::new("openssl");
    command.args(["req", "-x509", "-nodes", "-days", "30", "-subj", "/CN=example.com"]);
    command.args(["-addext", "subjectAltName=DNS:example.com", "-newkey"]).args(kind);
    command.arg("-out").arg(&chain).arg("-keyout").arg(&key).stderr(Stdio::null());
    assert!(command.status().expect("openssl is needed for the certificates").success());
    let certificate = Certificate::from_files(&chain, &key).unwrap();
    fs::remove_dir_all(folder).unwrap();
    certificate
}

fn visitor(groups: &[&'static dyn SupportedKxGroup], resumption: Resumption) -> Arc<ClientConfig> {
    let mut provider = default_provider();
    provider.kx_groups = groups.to_vec();
    // In the order of browsers.
    provider.cipher_suites = vec![TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384];
    let builder = ClientConfig::builder_with_provider(Arc::new(provider)).with_safe_default_protocol_versions().unwrap();
    let builder = builder.dangerous().with_custom_certificate_verifier(Arc::new(Trusting));
    let mut config = builder.with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.resumption = resumption;
    Arc::new(config)
}

/// Checks nothing, because the visitor's side is not measured. The tests check the signatures.
#[derive(Debug)]
struct Trusting;

impl ServerCertVerifier for Trusting {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::RSA_PSS_SHA256, SignatureScheme::ED25519]
    }
}

unsafe extern "C" {
    fn clock_gettime(clock: i32, time: *mut [i64; 2]) -> i32;
}

/// The time that this thread has spent on a processor.
fn processor_time() -> Duration {
    const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
    let mut time = [0; 2];
    // SAFETY: the array has the layout of `timespec` on Linux with 64 bits.
    assert_eq!(unsafe { clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut time) }, 0);
    Duration::new(time[0] as u64, time[1] as u32)
}

static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
static HELD: AtomicIsize = AtomicIsize::new(0);

#[global_allocator]
static COUNTER: Counter = Counter;

struct Counter;

impl Counter {
    fn note(old: usize, new: usize) {
        if COUNTING.load(Relaxed) {
            HELD.fetch_add(new as isize - old as isize, Relaxed);
            ALLOCATED.fetch_add(new.saturating_sub(old), Relaxed);
            ALLOCATIONS.fetch_add(usize::from(new > 0), Relaxed);
        }
    }
}

// SAFETY: every call goes to the allocator of the system unchanged.
unsafe impl GlobalAlloc for Counter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Self::note(0, layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        Self::note(0, layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        Self::note(layout.size(), size);
        unsafe { System.realloc(pointer, layout, size) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        Self::note(layout.size(), 0);
        unsafe { System.dealloc(pointer, layout) }
    }
}
