//! What a device's open ports say to anyone who connects: the titles of its
//! web pages, the certificates behind its HTTPS ports and its SSH greeting.
//!
//! Only ports known to serve these are asked. Others stay unasked, since
//! not everything takes a stray request well: a printer's port 9100 prints it.

use crate::http::{self, Banner};
use crate::ssh;
use crate::tls::{self, Cert};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::task::JoinSet;

/// Ports that serve web pages over plain HTTP: `probe`'s, but for 9999,
/// which is a Kasa plug's own protocol more often than a web page.
const HTTP: &[u16] = &[
    80, 5000, 8000, 8001, 8080, 8081, 8096, 8123, 8888, 9090, 9091, 32400,
];

/// Ports that serve them over HTTPS.
const HTTPS: &[u16] = &[443, 5001, 8006, 8443, 9443];

const SSH: u16 = 22;

/// What one device's ports said.
#[derive(Clone, Debug, Default)]
pub struct Said {
    /// Its web pages, by port.
    pub pages: BTreeMap<u16, Banner>,
    pub certs: BTreeMap<u16, Cert>,
    pub ssh: Option<String>,
}

impl Said {
    pub fn extend(&mut self, more: Said) {
        self.pages.extend(more.pages);
        self.certs.extend(more.certs);
        self.ssh = self.ssh.take().or(more.ssh);
    }
}

enum Answer {
    Page(u16, Option<Banner>),
    Secure(u16, Option<Cert>, Option<Banner>),
    Ssh(Option<String>),
}

/// Ask whichever of `open` have something to say, all at once, for at most
/// `wait`. `advertised` are the web ports it gave over Bonjour, by service.
pub async fn ask(
    ip: Ipv4Addr,
    open: &[u16],
    advertised: &BTreeMap<String, u16>,
    wait: Duration,
) -> Said {
    let mut set = JoinSet::new();
    let (http, https) = web_ports(open, advertised);
    for port in http {
        set.spawn(async move { Answer::Page(port, http::banner(ip, port, wait).await) });
    }
    for port in https {
        set.spawn(async move {
            let (cert, page) = tls::look(ip, port, wait).await;
            Answer::Secure(port, cert, page)
        });
    }
    if open.contains(&SSH) {
        set.spawn(async move { Answer::Ssh(ssh::greeting(ip, SSH, wait).await) });
    }
    let mut said = Said::default();
    while let Some(joined) = set.join_next().await {
        let (port, page) = match joined {
            Ok(Answer::Page(port, page)) => (port, page),
            Ok(Answer::Secure(port, cert, page)) => {
                said.certs.extend(cert.map(|c| (port, c)));
                (port, page)
            }
            Ok(Answer::Ssh(greeting)) => {
                said.ssh = greeting;
                continue;
            }
            Err(_) => continue,
        };
        said.pages.extend(page.map(|p| (port, p)));
    }
    said
}

/// The ports to ask over HTTP and over HTTPS.
fn web_ports(open: &[u16], advertised: &BTreeMap<String, u16>) -> (BTreeSet<u16>, BTreeSet<u16>) {
    let of = |known: &[u16]| -> BTreeSet<u16> {
        open.iter().copied().filter(|p| known.contains(p)).collect()
    };
    let (mut http, mut https) = (of(HTTP), of(HTTPS));
    // It says itself that these are web pages, wherever they are. Its word
    // for which kind isn't as good: some advertise port 443 as "http".
    for (service, &port) in advertised {
        match service.as_str() {
            _ if port == 0 || HTTP.contains(&port) || HTTPS.contains(&port) => {}
            "http" => _ = http.insert(port),
            "https" => _ = https.insert(port),
            _ => {}
        }
    }
    (http, https)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asks_only_web_ports() {
        let advertised = BTreeMap::from([
            ("http".to_string(), 8090),
            ("https".to_string(), 443),
            ("ssh".to_string(), 2222),
        ]);
        let (http, https) = web_ports(&[22, 80, 5432, 8443, 9100, 9999], &advertised);
        assert_eq!(Vec::from_iter(http), [80, 8090]);
        assert_eq!(Vec::from_iter(https), [8443]);
    }
}
