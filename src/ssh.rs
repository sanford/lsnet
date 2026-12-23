//! The line an SSH server greets everyone with, before any login:
//! `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5` names the system it runs on.

use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::time::{Instant, timeout_at};

/// RFC 4253's limit on the line is 255 characters. A server may send others
/// first, so there's room for a few.
const MAX: usize = 2048;

/// Connect, read the greeting and hang up. Nothing is sent.
pub async fn greeting(ip: Ipv4Addr, port: u16, wait: Duration) -> Option<String> {
    let deadline = Instant::now() + wait;
    let mut stream = timeout_at(deadline, crate::probe::connect_again(ip, port))
        .await
        .ok()?
        .ok()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 256];
    while buf.len() < MAX {
        match timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => break,
        }
        if let Some(line) = parse(&buf) {
            return Some(line);
        }
    }
    None
}

/// The greeting in `buf`, once all of its line has arrived.
fn parse(buf: &[u8]) -> Option<String> {
    let end = buf.iter().rposition(|&b| b == b'\n')?;
    buf[..end]
        .split(|&b| b == b'\n')
        .find(|l| l.starts_with(b"SSH-"))
        .map(|l| crate::http::clip(String::from_utf8_lossy(l).trim_end()))
}

/// The system or product a greeting names, for people to read.
pub fn system(greeting: &str) -> Option<&'static str> {
    // "SSH-2.0-" says nothing; what's after it does.
    let software = greeting.splitn(3, '-').nth(2)?.to_ascii_lowercase();
    [
        ("openssh_for_windows", "Windows"),
        ("raspbian", "Raspberry Pi OS"),
        ("ubuntu", "Ubuntu"),
        ("debian", "Debian"),
        ("freebsd", "FreeBSD"),
        ("netbsd", "NetBSD"),
        ("rosssh", "MikroTik"),
        ("cisco", "Cisco"),
        ("mpssh", "HP iLO"),
        // Made for routers, cameras and the like.
        ("dropbear", "embedded Linux"),
    ]
    .into_iter()
    .find(|(word, _)| software.contains(word))
    .map(|(_, system)| system)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greetings() {
        assert_eq!(parse(b"SSH-2.0-dropbear_2022.8"), None, "unfinished");
        assert_eq!(
            parse(b"Welcome\r\nSSH-2.0-dropbear_2022.83\r\n\x00\x00\x01").as_deref(),
            Some("SSH-2.0-dropbear_2022.83")
        );
        assert_eq!(parse(b"220 ftp ready\r\n"), None);
        let is = |g, s| assert_eq!(system(g), s, "{g}");
        is("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", Some("Ubuntu"));
        is("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", Some("Debian"));
        is(
            "SSH-2.0-OpenSSH_8.4p1 Raspbian-5+deb11u1",
            Some("Raspberry Pi OS"),
        );
        is("SSH-2.0-OpenSSH_for_Windows_9.5", Some("Windows"));
        is("SSH-2.0-dropbear_2022.83", Some("embedded Linux"));
        is("SSH-2.0-OpenSSH_9.9", None);
        is("nonsense", None);
    }

    #[tokio::test]
    async fn reads_a_greeting_and_gives_up_on_silence() {
        use std::io::Write;
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut first, _) = server.accept().unwrap();
            // In two pieces, as networks do.
            first.write_all(b"SSH-2.0-Open").unwrap();
            std::thread::sleep(Duration::from_millis(50));
            first.write_all(b"SSH_9.9\r\n").unwrap();
            let second = server.accept().unwrap();
            std::thread::sleep(Duration::from_secs(5));
            drop(second);
        });
        let wait = Duration::from_millis(600);
        let greeting = |wait| super::greeting(Ipv4Addr::LOCALHOST, port, wait);
        assert_eq!(greeting(wait).await.as_deref(), Some("SSH-2.0-OpenSSH_9.9"));
        let start = Instant::now();
        assert_eq!(greeting(Duration::from_millis(200)).await, None);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
