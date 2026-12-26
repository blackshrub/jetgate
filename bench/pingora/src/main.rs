//! The smallest proxy that Pingora allows. LISTEN and APPLICATION are addresses in the environment.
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
    svc.add_tcp(&std::env::var("LISTEN").unwrap());
    s.add_service(svc);
    s.run_forever();
}
