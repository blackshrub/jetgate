//! Checks that a site with `https://` and a name that is not public has a certificate of this machine.
mod common;

use common::*;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
    process::{self, Command},
    sync::Arc,
};

/// The protocol that was agreed on, and the first bytes of the answer. It fails if the client does not trust the certificate.
fn visit(server: &Server, root: &Path, name: &str, protocol: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(root).unwrap()).unwrap();
    let client = ClientConfig::builder_with_provider(default_provider().into()).with_safe_default_protocol_versions().unwrap();
    let mut client = client.with_root_certificates(roots).with_no_client_auth();
    client.alpn_protocols = vec![protocol.to_vec()];
    let connection = ClientConnection::new(Arc::new(client), ServerName::try_from(name.to_owned()).unwrap()).unwrap();
    let mut stream = StreamOwned::new(connection, server.connect());
    let hello = if protocol == b"h2" {
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0".to_vec()
    } else {
        format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n").into_bytes()
    };
    stream.write_all(&hello).unwrap();
    let mut answer = vec![0; 9];
    stream.read_exact(&mut answer).unwrap();
    (stream.conn.alpn_protocol().unwrap_or_default().to_vec(), answer)
}

#[test]
fn a_name_in_the_house_has_https_with_the_same_root_after_a_restart() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("local-{}", process::id()));
    let (state, authority) = (folder.join("state"), folder.join("state/authority"));
    let root = authority.join("root.pem");
    let variables = [("JETGATE_STATE", state.to_str().unwrap())];
    let config = "https://shop.localhost, https://127.0.0.1 {\n listen 127.0.0.1:0 tls\n respond 200 home\n}\n";
    // A look at the configuration makes nothing.
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("jetgate.conf"), config).unwrap();
    let check = Command::new(env!("CARGO_BIN_EXE_jetgate")).arg("check").arg(folder.join("jetgate.conf")).envs(variables).output().unwrap();
    assert!(check.status.success() && !authority.exists(), "{}", String::from_utf8_lossy(&check.stderr));
    let mut kept = Vec::new();
    for _ in 0..2 {
        let mut server = Server::launch(config, &[], &variables);
        for _ in 0..2 {
            // The frame of the settings comes first in HTTP/2.
            let (protocol, answer) = visit(&server, &root, "shop.localhost", b"h2");
            assert_eq!((&*protocol, answer[3]), (&b"h2"[..], 4), "{answer:?}");
            assert_eq!(visit(&server, &root, "127.0.0.1", b"http/1.1").1, b"HTTP/1.1 ");
            let (is_fine, list) = server.say("certificates");
            assert!(is_fine && list.matches("  by this machine, about 20").count() == 2, "{list}");
            let (is_shown, shown) = server.say("trust show");
            assert!(is_shown && shown == fs::read_to_string(&root).unwrap(), "{shown}");
            let files = ["root.pem", "root.key"].map(|name| fs::read(authority.join(name)).unwrap());
            kept.push(files);
            let (is_done, said) = server.say("reload");
            assert!(is_done, "{said}");
            visit(&server, &root, "shop.localhost", b"h2");
            let (is_done, said) = server.restart();
            assert!(is_done, "{said}");
        }
    }
    assert!(kept.iter().all(|files| files == &kept[0]));
    let mode = |path: &Path| fs::metadata(path).unwrap().mode() & 0o777;
    assert_eq!((mode(&authority), mode(&authority.join("root.key"))), (0o700, 0o600));
    fs::remove_dir_all(folder).unwrap();
}
