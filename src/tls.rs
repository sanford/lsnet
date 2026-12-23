//! Just enough TLS to read a device's certificate, and its web page if that's
//! only served over HTTPS.
//!
//! Devices sign their own certificates, so there's nothing to check one
//! against, and nothing is: what a certificate says is shown as what the
//! device says of itself, like its Bonjour name. No secrets are sent.

use crate::http::Banner;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

/// Who a certificate says it's for.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Cert {
    /// The subject's common name, e.g. "synology".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub common_name: Option<String>,
    /// The subject's organization, e.g. "Synology Inc.".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    /// The DNS names it covers, other than the common name.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
}

/// The most DNS names kept from one certificate.
const MAX_NAMES: usize = 8;

/// What one HTTPS port says of itself: its certificate, and the page behind
/// it. Either can be missing. A handshake that fails after the certificate
/// arrives has still told us that much.
pub async fn look(ip: Ipv4Addr, port: u16, wait: Duration) -> (Option<Cert>, Option<Banner>) {
    let deadline = Instant::now() + wait;
    let seen = Arc::new(Seen::default());
    let banner = crate::http::banner_with(ip, port, "https", deadline, |to| {
        let seen = seen.clone();
        // Another port's certificate would be mistaken for this one's.
        async move {
            if to == port {
                connect(ip, port, seen).await
            } else {
                None
            }
        }
    })
    .await;
    let der = seen.0.lock().expect("never poisoned").take();
    (der.and_then(|der| parse(&der)), banner)
}

async fn connect(ip: Ipv4Addr, port: u16, seen: Arc<Seen>) -> Option<TlsStream<TcpStream>> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(seen)
        .with_no_client_auth();
    // Each look is a full handshake, so that each sees the certificate.
    config.resumption = tokio_rustls::rustls::client::Resumption::disabled();
    let tcp = crate::probe::connect_again(ip, port).await.ok()?;
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::IpAddress(IpAddr::V4(ip).into()), tcp)
        .await
        .ok()
}

fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(aws_lc_rs::default_provider()))
        .clone()
}

/// Takes any certificate, and keeps the server's own.
#[derive(Debug, Default)]
struct Seen(Mutex<Option<Vec<u8>>>);

impl ServerCertVerifier for Seen {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        *self.0.lock().expect("never poisoned") = Some(end_entity.to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    /// Everything, since nothing's checked: old devices only have SHA-1.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        use SignatureScheme::*;
        vec![
            ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384,
            ECDSA_NISTP521_SHA512,
            ED25519,
            RSA_PSS_SHA256,
            RSA_PSS_SHA384,
            RSA_PSS_SHA512,
            RSA_PKCS1_SHA256,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA512,
            ECDSA_SHA1_Legacy,
            RSA_PKCS1_SHA1,
        ]
    }
}

/// The subject and names of a DER certificate, if it has any worth telling.
fn parse(der: &[u8]) -> Option<Cert> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let text = |s: &str| {
        let s = s.trim();
        (!s.is_empty()).then(|| crate::http::clip(s))
    };
    let subject = cert.subject();
    let common_name = subject
        .iter_common_name()
        .find_map(|a| text(a.as_str().ok()?));
    let organization = subject
        .iter_organization()
        .find_map(|a| text(a.as_str().ok()?));
    let mut names: Vec<String> = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(n) = name
                && let Some(n) = text(n)
                && Some(&n) != common_name.as_ref()
                && !names.contains(&n)
                && names.len() < MAX_NAMES
            {
                names.push(n);
            }
        }
    }
    let cert = Cert {
        common_name,
        organization,
        names,
    };
    (cert != Cert::default()).then_some(cert)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::PrivateKeyDer;

    /// A device with a certificate it signed itself, and a login page.
    async fn device() -> u16 {
        let mut params =
            rcgen::CertificateParams::new(vec!["glkvm.local".into(), "glkvm".into()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let name = &mut params.distinguished_name;
        name.push(rcgen::DnType::CommonName, "glkvm");
        name.push(rcgen::DnType::OrganizationName, "GL.iNet");
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = server.accept().await {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    continue;
                };
                let _ = stream.read(&mut [0; 1024]).await;
                let page = "HTTP/1.0 200 OK\r\nContent-Length: 20\r\n\r\n<title>GLKVM</title>";
                let _ = stream.write_all(page.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        port
    }

    #[tokio::test]
    async fn reads_a_self_signed_devices_certificate_and_page() {
        let port = device().await;
        let (cert, page) = look(Ipv4Addr::LOCALHOST, port, Duration::from_secs(5)).await;
        assert_eq!(
            cert.unwrap(),
            Cert {
                common_name: Some("glkvm".into()),
                organization: Some("GL.iNet".into()),
                names: vec!["glkvm.local".into()],
            }
        );
        assert_eq!(page.unwrap().title.as_deref(), Some("GLKVM"));
    }

    #[tokio::test]
    async fn gives_up_on_a_port_that_never_answers() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let start = Instant::now();
        let said = look(Ipv4Addr::LOCALHOST, port, Duration::from_millis(200)).await;
        assert_eq!(said, (None, None));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn nonsense_is_no_certificate() {
        assert_eq!(parse(b""), None);
        assert_eq!(parse(&[0x30, 0x82, 0xff, 0xff, 1, 2, 3]), None);
    }
}
