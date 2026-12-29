//! `zone_sync` of nginx: servers that tell each other what they count. They become the line `cluster`.
use super::{Level, Translator, make, option, word};
use crate::tree::{Fix, Line, Word};
use std::net::SocketAddr;

/// nginx has no key for its servers, and jetgate asks for one. It is at the same place on every server.
const KEY: &str = "/etc/jetgate/cluster.key";

/// Whether this block of `stream` is for the servers themselves, and not for visitors.
pub(super) fn is_sync(server: &Line) -> bool {
    server.block.iter().flatten().any(|line| line.name() == "zone_sync")
}

impl Translator<'_> {
    pub(super) fn zone_sync(&mut self, server: &Line, out: &mut Vec<Line>) {
        let lines = server.block.as_deref().unwrap_or_default();
        if out.iter().any(|line| line.name() == "cluster") {
            let fix = Fix::Do("Write the addresses of all servers into one of them.".to_owned());
            return self.wrong(server.at(), "another block has \"zone_sync\" already, and a server belongs to one cluster only", fix);
        }
        for line in lines {
            let name = line.name();
            // Only a server with the key is heard, whatever its address.
            let is_known = ["zone_sync", "listen", "allow", "deny", "resolver", "resolver_timeout", "access_log", "error_log"]
                .contains(&name)
                || name.starts_with("zone_sync_")
                || name.starts_with("ssl_");
            if !is_known {
                let fix = Fix::Do("Take it out, or write it into a server of its own.".to_owned());
                self.wrong(line.at(), format!("\"{name}\" has no place in a server with \"zone_sync\", which has no visitors"), fix);
            }
        }
        let named = Level { up: None, lines }.here(&["zone_sync_server"]);
        let mut members: Vec<Word> = Vec::new();
        let mut port = None;
        for to in named.iter().filter_map(|line| line.words.get(1)) {
            // The line "cluster" has no place for the interface in fe80::1%3.
            let Some(member) = to.text.parse::<SocketAddr>().ok().filter(|_| !to.text.contains('%')) else {
                let text = format!("\"{}\" is no address with a port, and servers know each other here only by address", to.text);
                let fix = Fix::Do("Write one line for each server, this one included: zone_sync_server 10.0.0.2:12345;".to_owned());
                return self.wrong(to.at, text, fix);
            };
            if *port.get_or_insert(member.port()) != member.port() {
                let fix = Fix::Do("Give all of them the same port.".to_owned());
                return self.wrong(to.at, "the servers of a cluster have one port for all of them", fix);
            }
            members.push(Word { text: member.ip().to_string(), ..to.clone() });
        }
        let Some(port) = port else {
            let fix = Fix::Add("into this server".to_owned(), "        zone_sync_server 10.0.0.2:12345;".to_owned());
            return self.wrong(server.at(), "nobody knows the other servers of this cluster", fix);
        };
        let at = named[0];
        let block = vec![make(at, "key", vec![word(&at.words[0], KEY)]), make(at, "port", vec![word(&at.words[0], port.to_string())])];
        out.push(make(at, "cluster", members).with_block(block));
        let text = format!(
            "these servers share what they count over UDP, port {port}, all encrypted with one key: write it with \"jetgate cluster-key > \
             {KEY}\", and copy this file to all of them"
        );
        self.note(at.at(), text);
        // nginx shares what says "sync". Here every limit counts for all servers.
        let mut own: Vec<&Line> = self.zones.values().copied().filter(|line| line.name() == "limit_req_zone").collect();
        own.retain(|line| !line.words.iter().any(|word| word.text == "sync"));
        own.sort_by_key(|line| (line.at().file, line.at().line));
        for line in own {
            let zone = option(line, "zone").and_then(|zone| zone.split(':').next()).unwrap_or_default();
            let text = format!("the servers of a cluster count together here, and \"{zone}\" counts on each of them alone in nginx");
            let words = line.words.iter().map(|word| &*word.text).collect::<Vec<_>>().join(" ");
            self.wrong(line.at(), text, Fix::Line(format!("{words} sync;")));
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::nginx::tests::{good, say};

    /// Two servers with one limit, and what else stands in the block for the servers.
    fn two(limit: &str, server: &str) -> String {
        format!(
            "http {{ limit_req_zone $binary_remote_addr zone=one:10m rate=5r/s{limit}; server {{ listen 80; server_name example.org; \
             location / {{ limit_req zone=one; proxy_pass http://127.0.0.1:3000; }} }} }} stream {{ server {{ {server} }} }}"
        )
    }

    #[test]
    fn servers_that_count_together_become_a_cluster() {
        let (new, config) = good(&two(
            " sync",
            "listen 10.0.0.1:12345 ssl; ssl_certificate a.crt; ssl_certificate_key a.key; zone_sync; zone_sync_server 10.0.0.1:12345; \
             zone_sync_server 10.0.0.2:12345; zone_sync_ssl on; zone_sync_buffers 256 4k; allow 10.0.0.0/24; deny all;",
        ));
        assert!(new.contains("cluster 10.0.0.1 10.0.0.2 {\n    key /etc/jetgate/cluster.key\n    port 12345\n}\n"), "{new}");
        assert!(!new.contains("tcp://") && !new.contains("10.0.0.0/24"), "{new}");
        let cluster = config.cluster.unwrap();
        assert_eq!((cluster.members.len(), cluster.port), (2, 12345));
        let (_, problems, notes) = say(&two(" sync", "zone_sync; zone_sync_server [fd00::1]:7000; zone_sync_server [fd00::2]:7000;"));
        assert!(
            problems.is_empty() && notes.iter().any(|text| text.contains("UDP, port 7000") && text.contains("cluster-key")),
            "{notes:?}"
        );
    }

    #[test]
    fn what_a_cluster_cannot_be_is_said() {
        let list = "zone_sync; zone_sync_server 10.0.0.1:7000; zone_sync_server 10.0.0.2:7000;";
        for (limit, server, what) in [
            ("", list, "\"one\" counts on each of them alone in nginx"),
            (" sync", "zone_sync; zone_sync_server cluster.example.com:7000 resolve;", "is no address with a port"),
            (" sync", "zone_sync; zone_sync_server 10.0.0.1:7000; zone_sync_server 10.0.0.2:7001;", "have one port for all of them"),
            (" sync", "zone_sync; zone_sync_server [fd00::1:7000;", "is no address with a port"),
            (" sync", "zone_sync; zone_sync_server 10.0.0.1]:7000;", "is no address with a port"),
            (" sync", "zone_sync; zone_sync_server [[fd00::1]]:7000;", "is no address with a port"),
            (" sync", "zone_sync; zone_sync_server [fe80::1%3]:7000;", "is no address with a port"),
            (" sync", "zone_sync; zone_sync_server fd00::1:7000;", "is no address with a port"),
            (" sync", "zone_sync; zone_sync_server 10.0.0.1;", "is no address with a port"),
            (" sync", "zone_sync; listen 7000;", "nobody knows the other servers"),
            (" sync", &format!("{list} proxy_pass 10.0.0.9:1;"), "\"proxy_pass\" has no place in a server with \"zone_sync\""),
            (" sync", &format!("{list} }} server {{ {list}"), "a server belongs to one cluster only"),
        ] {
            let (_, problems, _) = say(&two(limit, server));
            assert!(problems.iter().any(|text| text.contains(what)), "{what}: {problems:?}");
        }
    }
}
