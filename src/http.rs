//! Just enough HTTP to read a UPnP description or a web UI's banner.

use crate::probe::connect_again;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};

const MAX_BODY: usize = 64 * 1024;

pub struct Response {
    pub headers: String,
    pub body: String,
}

impl Response {
    /// The status code, e.g. 200.
    fn status(&self) -> Option<u16> {
        self.headers.split_whitespace().nth(1)?.parse().ok()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }
}

/// HTTP/1.0 GET. Many embedded servers ignore `Connection: close` and hold the
/// socket open, so rather than read to EOF we stop once the body is complete
/// and, at the deadline, keep whatever has arrived.
pub async fn get(ip: Ipv4Addr, port: u16, path: &str, wait: Duration) -> Option<Response> {
    let deadline = Instant::now() + wait;
    let stream = timeout_at(deadline, connect_again(ip, port))
        .await
        .ok()?
        .ok()?;
    request(stream, ip, port, path, deadline).await
}

/// `get`, over a connection already made: plain, or TLS (see `tls`).
async fn request<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    ip: Ipv4Addr,
    port: u16,
    path: &str,
    deadline: Instant,
) -> Option<Response> {
    let req = format!(
        "GET {path} HTTP/1.0\r\nHost: {ip}:{port}\r\nUser-Agent: lsnet\r\nConnection: close\r\n\r\n"
    );
    timeout_at(deadline, stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;

    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    while buf.len() < MAX_BODY && !complete(&buf) {
        match timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }

    let split = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let headers = String::from_utf8_lossy(&buf[..split]).to_string();
    let mut body = buf[split + 4..].to_vec();
    // Some embedded servers (ESP32 web UIs) send chunked gzip no matter what we ask for.
    if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body = dechunk(&body);
    }
    if body.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        let _ = GzDecoder::new(&body[..]).read_to_end(&mut out);
        body = out;
    }
    Some(Response {
        headers,
        body: String::from_utf8_lossy(&body).to_string(),
    })
}

/// Whether `buf` holds a full response per its Content-Length or chunked terminator.
fn complete(buf: &[u8]) -> bool {
    let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let headers = String::from_utf8_lossy(&buf[..split]).to_ascii_lowercase();
    let body = &buf[split + 4..];
    if headers.contains("transfer-encoding: chunked") {
        return body.ends_with(b"0\r\n\r\n");
    }
    headers
        .lines()
        .find_map(|l| {
            l.strip_prefix("content-length:")?
                .trim()
                .parse::<usize>()
                .ok()
        })
        .is_some_and(|len| body.len() >= len)
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Banner {
    pub server: Option<String>,
    pub title: Option<String>,
}

/// What a device's web UI says about itself.
pub async fn banner(ip: Ipv4Addr, port: u16, wait: Duration) -> Option<Banner> {
    banner_with(ip, port, "http", Instant::now() + wait, |port| async move {
        connect_again(ip, port).await.ok()
    })
    .await
}

/// How many times a page may send us on to another before we stop.
const MAX_REDIRECTS: usize = 2;

/// `banner`, over connections made with `connect`. Follows the redirects many
/// web UIs start with (`/` to `/login`, or to the port they're really on),
/// but only by the same `scheme` and to the same device: nothing it says
/// sends us anywhere else.
pub async fn banner_with<S, F>(
    ip: Ipv4Addr,
    port: u16,
    scheme: &str,
    deadline: Instant,
    connect: impl Fn(u16) -> F,
) -> Option<Banner>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = Option<S>>,
{
    let mut banner = Banner::default();
    let (mut port, mut path) = (port, "/".to_string());
    for _ in 0..=MAX_REDIRECTS {
        let Ok(Some(stream)) = timeout_at(deadline, connect(port)).await else {
            break;
        };
        let Some(resp) = request(stream, ip, port, &path, deadline).await else {
            break;
        };
        banner.server = banner.server.or_else(|| resp.header("server").map(clip));
        banner.title = page_title(&resp);
        let next = matches!(resp.status(), Some(301 | 302 | 303 | 307 | 308))
            .then(|| resp.header("location"))
            .flatten()
            .and_then(|to| same_device(to, scheme, ip, port, &path));
        match next {
            Some(next) if next != (port, path.clone()) => (port, path) = next,
            _ => break,
        }
    }
    (banner != Banner::default()).then_some(banner)
}

/// The page's title, unless it only says how the request went ("301 Moved
/// Permanently", "404 Not Found"), which tells nobody what it is.
fn page_title(resp: &Response) -> Option<String> {
    let title = tag(&resp.body, "title")?;
    let status = resp.status().unwrap_or(200);
    let boilerplate = (300..400).contains(&status)
        || status >= 400 && {
            let reason = resp.headers.lines().next().unwrap_or("");
            let reason = reason.splitn(3, ' ').nth(2).unwrap_or("").trim();
            title.contains(&status.to_string())
                || !reason.is_empty() && title.eq_ignore_ascii_case(reason)
                || title.to_ascii_lowercase().starts_with("error")
        };
    (!boilerplate).then(|| clip(&title))
}

/// As much of `s` as anyone would read: a device can send any amount.
pub fn clip(s: &str) -> String {
    const MOST: usize = 200;
    match s.char_indices().nth(MOST) {
        Some((end, _)) => format!("{}…", &s[..end]),
        None => s.to_string(),
    }
}

/// The port and path a redirect goes to, if they're on `ip` and by `scheme`
/// like the page that sent it, at `from` on `port`.
fn same_device(
    location: &str,
    scheme: &str,
    ip: Ipv4Addr,
    port: u16,
    from: &str,
) -> Option<(u16, String)> {
    let mut port = port;
    let path = if let Some((to_scheme, rest)) = location.split_once("://") {
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, at) = match authority.split_once(':') {
            Some((host, at)) => (host, at.parse().ok()?),
            None if scheme == "https" => (authority, 443),
            None => (authority, 80),
        };
        if host.parse() != Ok(ip) || !to_scheme.eq_ignore_ascii_case(scheme) {
            return None;
        }
        port = at;
        format!("/{path}")
    } else if location.starts_with("//") {
        return None;
    } else if location.starts_with('/') {
        location.to_string()
    } else {
        // Relative to the page's folder.
        let folder = &from[..from.rfind('/')? + 1];
        format!("{folder}{location}")
    };
    let path = path.split('#').next().unwrap_or("").to_string();
    // It goes into the request line verbatim; a CR or space would break it.
    let bad = |c: char| c.is_control() || c.is_whitespace();
    (!path.is_empty() && !path.chars().any(bad)).then_some((port, path))
}

fn dechunk(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(eol) = data.windows(2).position(|w| w == b"\r\n") {
        let size_str = String::from_utf8_lossy(&data[..eol]);
        let Ok(size) = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
        else {
            break;
        };
        let start = eol + 2;
        if size == 0 || start >= data.len() {
            break;
        }
        let end = (start + size).min(data.len());
        out.extend_from_slice(&data[start..end]);
        data = &data[(end + 2).min(data.len())..];
    }
    out
}

/// Split `http://host:port/path` into its parts (IPv4 hosts only).
pub fn parse_url(url: &str) -> Option<(Ipv4Addr, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    let (host, port) = authority
        .split_once(':')
        .map_or((authority, "80"), |(h, p)| (h, p));
    // The path goes into the request line verbatim; a CR or space would break it.
    if path.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    Some((host.parse().ok()?, port.parse().ok()?, format!("/{path}")))
}

/// Contents of the first `<tag>…</tag>`, whitespace-collapsed and lightly unescaped.
pub fn tag(xml: &str, name: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let open = format!("<{}", name.to_ascii_lowercase());
    let start = lower.find(&open)?;
    let content_start = start + lower[start..].find('>')? + 1;
    let end = content_start + lower[content_start..].find('<')?;
    let text = xml[content_start..end]
        .replace("&nbsp;", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A web server that answers each request with what `answer` makes of it.
    fn serve(answer: impl Fn(&str, u16) -> String + Send + 'static) -> u16 {
        use std::io::Write;
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in server.incoming() {
                let mut stream = stream.unwrap();
                let mut buf = [0; 1024];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = request.split(' ').nth(1).unwrap_or("").to_string();
                let _ = stream.write_all(answer(&path, port).as_bytes());
            }
        });
        port
    }

    #[tokio::test]
    async fn follows_a_page_to_its_login() {
        let port = serve(|path, port| match path {
            "/" => format!(
                "HTTP/1.1 302 Found\r\nServer: nginx\r\nLocation: http://127.0.0.1:{port}/ui\r\n\r\n<title>302 Found</title>"
            ),
            "/ui" => "HTTP/1.1 302 Found\r\nLocation: login?next=1#top\r\n\r\n".into(),
            "/login?next=1" => {
                "HTTP/1.1 200 OK\r\nContent-Length: 28\r\n\r\n<title>UniFi Network</title>".into()
            }
            _ => "HTTP/1.1 404 Not Found\r\n\r\n<title>404 Not Found</title>".into(),
        });
        let said = banner(Ipv4Addr::LOCALHOST, port, Duration::from_secs(3)).await;
        let said = said.unwrap();
        assert_eq!(said.title.as_deref(), Some("UniFi Network"));
        assert_eq!(said.server.as_deref(), Some("nginx"));
    }

    #[tokio::test]
    async fn a_loop_of_redirects_ends() {
        let port = serve(|path, _| {
            format!("HTTP/1.1 302 Found\r\nServer: x\r\nLocation: {path}a\r\n\r\n")
        });
        let said = banner(Ipv4Addr::LOCALHOST, port, Duration::from_secs(3)).await;
        assert_eq!(said.unwrap().title, None);
    }

    #[test]
    fn redirects_stay_on_the_device() {
        let ip = Ipv4Addr::new(192, 168, 1, 16);
        let to = |location| same_device(location, "http", ip, 80, "/a/b");
        let at = |port, path: &str| Some((port, path.to_string()));
        assert_eq!(to("/login"), at(80, "/login"));
        assert_eq!(to("c"), at(80, "/a/c"));
        assert_eq!(to("http://192.168.1.16"), at(80, "/"));
        assert_eq!(to("http://192.168.1.16:9999/"), at(9999, "/"));
        // Another device, another protocol, a name that could be anyone's.
        assert_eq!(to("http://192.168.1.17/"), None);
        assert_eq!(to("https://192.168.1.16/"), None);
        assert_eq!(to("//192.168.1.17/"), None);
        assert_eq!(to("http://example.com/"), None);
        assert_eq!(to("/a\rX-Evil: 1"), None);
    }

    #[test]
    fn titles_that_only_say_what_went_wrong() {
        let title = |status: &str, title: &str| {
            page_title(&Response {
                headers: format!("HTTP/1.1 {status}"),
                body: format!("<title>{title}</title>"),
            })
        };
        assert_eq!(title("200 OK", "Router"), Some("Router".into()));
        assert_eq!(title("301 Moved Permanently", "Moved"), None);
        assert_eq!(title("404 Not Found", "404 Not Found"), None);
        assert_eq!(title("403 Forbidden", "Forbidden"), None);
        assert_eq!(
            title("401 Unauthorized", "RT-AX88U"),
            Some("RT-AX88U".into())
        );
        assert_eq!(
            title("200 OK", &"x".repeat(9000)).unwrap().chars().count(),
            201
        );
    }

    #[test]
    fn parses_urls() {
        assert_eq!(
            parse_url("http://192.168.1.1:41389/rootDesc.xml"),
            Some((
                "192.168.1.1".parse().unwrap(),
                41389,
                "/rootDesc.xml".into()
            ))
        );
        assert_eq!(
            parse_url("http://10.0.0.2"),
            Some(("10.0.0.2".parse().unwrap(), 80, "/".into()))
        );
        assert_eq!(parse_url("http://10.0.0.2/a\rX-Evil: 1"), None);
    }

    #[test]
    fn dechunks() {
        assert_eq!(
            dechunk(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"),
            b"hello world"
        );
    }

    #[test]
    fn extracts_tags() {
        let xml =
            "<root><device><friendlyName>Den  TV &amp; more</friendlyName><Title x='1'>Hi</Title>";
        assert_eq!(tag(xml, "friendlyName").as_deref(), Some("Den TV & more"));
        assert_eq!(tag(xml, "title").as_deref(), Some("Hi"));
        assert_eq!(tag(xml, "missing"), None);
        let nas = "<title>Den&nbsp;Fileserver</title>";
        assert_eq!(tag(nas, "title").as_deref(), Some("Den Fileserver"));
    }
}
