//! The smallest proxy that Pingora allows. LISTEN and APPLICATION are addresses in the environment. With CERTIFICATE and KEY, two files, it speaks HTTPS.
use async_trait::async_trait;
use pingora::prelude::*;
use pingora::proxy::{http_proxy_service, ProxyHttp, Session};
struct P(std::net::SocketAddr);
#[async_trait]
impl ProxyHttp for P {
    type CTX = ();
    fn new_ctx(&self) {}
    async fn upstream_peer(&self, _s: &mut Session, _c: &mut ()) -> Result<Box<HttpPeer>> {
        Ok(Box::new(HttpPeer::new(self.0, false, String::new())))
    }
}
fn main() {
    let mut s = Server::new(Some(Opt::parse_args())).unwrap();
    s.bootstrap();
    let application = std::env::var("APPLICATION").unwrap().parse().unwrap();
    let mut svc = http_proxy_service(&s.configuration, P(application));
    let listen = std::env::var("LISTEN").unwrap();
    match (std::env::var("CERTIFICATE"), std::env::var("KEY")) {
        (Ok(certificate), Ok(key)) => {
            let mut tls = pingora::listeners::tls::TlsSettings::intermediate(&certificate, &key).unwrap();
            tls.enable_h2();
            svc.add_tls_with_settings(&listen, None, tls);
        }
        _ => svc.add_tcp(&listen),
    }
    s.add_service(svc);
    s.run_forever();
}
