//! The client of this crate and an application talk in memory. The certificates are made for each run.
#![allow(dead_code)] // No file of tests uses all of it.

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, SerialNumber};
use rustls::pki_types::PrivateKeyDer;
use tls::*;

pub type Issuer = CertifiedIssuer<'static, KeyPair>;

pub fn issuer(name: &str) -> Issuer {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

/// A certificate for example.com, and its key.
pub fn issued(issuer: &Issuer, number: u64) -> Certificate {
    let (key, mut params) = (KeyPair::generate().unwrap(), CertificateParams::new(vec!["example.com".to_owned()]).unwrap());
    params.serial_number = Some(SerialNumber::from(number));
    let made = params.signed_by(&key, issuer).unwrap();
    Certificate::from_der(vec![made.der().clone()], &PrivateKeyDer::Pkcs8(key.serialize_der().into())).unwrap()
}

/// It has one site, for every name.
pub fn application(certificate: Certificate, rules: Rules) -> Tls {
    Tls::new(Sites::new(vec![Site { certificates: vec![certificate], rules }], |_| None).unwrap())
}

/// Both ends of a connection after the handshake, and all that the application has sent.
pub fn reach(client: &Client, name: &str, application: &Tls) -> Result<(Connection, Connection, Vec<u8>), Error> {
    let (mut client, mut server, mut sent) = (client.connect(name)?, application.connection(None), Vec::new());
    let mut to_server = Vec::new();
    client.receive(&mut [], &mut Vec::new(), &mut to_server)?;
    while !to_server.is_empty() {
        let mut to_client = Vec::new();
        server.receive(&mut std::mem::take(&mut to_server), &mut Vec::new(), &mut to_client)?;
        sent.extend_from_slice(&to_client);
        client.receive(&mut to_client, &mut Vec::new(), &mut to_server)?;
    }
    assert!(client.ready() && server.ready());
    Ok((client, server, sent))
}
