//! UDP sockets for asking questions, which can't hang on sending one.
//!
//! macOS keeps what's sent to an address it's still looking up in the
//! socket's send buffer, and once that's full, sometimes never says there's
//! room again. Waiting for it, as `UdpSocket::send_to` does, then takes
//! forever, and the scan with it.

use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

/// Room for a question to every address of a large network.
const SEND_BUFFER: usize = 512 * 1024;

/// How long to wait for room to send one packet. Losing it is better: every
/// question's asked twice, or asked some other way too.
const SEND_WAIT: Duration = Duration::from_millis(5);

/// A socket on any free port of `local_ip`.
pub async fn bind(local_ip: Ipv4Addr) -> Option<UdpSocket> {
    let sock = UdpSocket::bind((local_ip, 0)).await.ok()?;
    let _ = socket2::SockRef::from(&sock).set_send_buffer_size(SEND_BUFFER);
    Some(sock)
}

/// Send, or give up. Whether it was sent: an address with nobody at it can
/// refuse to be sent to, which is no reason to stop.
pub async fn send(sock: &UdpSocket, packet: &[u8], to: (Ipv4Addr, u16)) -> bool {
    matches!(
        timeout(SEND_WAIT, sock.send_to(packet, to)).await,
        Ok(Ok(_))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// The smallest buffer there is, and packets to addresses nobody has.
    #[tokio::test]
    async fn never_waits_long_to_send() {
        let sock = bind(Ipv4Addr::UNSPECIFIED).await.unwrap();
        let _ = socket2::SockRef::from(&sock).set_send_buffer_size(1);
        let start = Instant::now();
        for host in 1..=20 {
            // TEST-NET-1, which is nobody's.
            send(&sock, &[0; 1000], (Ipv4Addr::new(192, 0, 2, host), 9)).await;
        }
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
