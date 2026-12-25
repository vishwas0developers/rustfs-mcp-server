//! Optional pinning of the server certificate (`RUSTFS_MCP_TLS_FINGERPRINT`).
//!
//! With a pin set, the leaf certificate's SHA-256 replaces the chain, CA flag
//! and hostname checks, for a self-signed certificate that WebPKI rejects. The
//! handshake signature is still verified, so the server has to hold the private
//! key. The SDK's client cannot take a certificate verifier, hence the small
//! connector here. It speaks HTTPS only and never goes through a proxy.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use aws_smithy_runtime_api::client::http::{
    HttpConnector, HttpConnectorFuture, SharedHttpClient, SharedHttpConnector, http_client_fn,
};
use aws_smithy_runtime_api::client::orchestrator::{HttpRequest, HttpResponse};
use aws_smithy_runtime_api::client::result::ConnectorError;
use aws_smithy_types::body::SdkBody;
use hyper_util::client::legacy::{Client, connect};
use hyper_util::rt::TokioExecutor;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::config::Config;

/// Parse 64 hex digits, colons allowed.
fn parse_fingerprint(value: &str) -> Result<[u8; 32]> {
    let hex: String = value.trim().chars().filter(|c| *c != ':').collect();
    anyhow::ensure!(
        hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "RUSTFS_MCP_TLS_FINGERPRINT must be the SHA-256 of the server certificate: \
         64 hex digits, colons allowed"
    );
    let mut pin = [0u8; 32];
    for (index, byte) in pin.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)?;
    }
    Ok(pin)
}

/// The configured pin. A set but unusable value, or an endpoint that is not
/// `https://`, is an error rather than an unpinned connection.
pub(crate) fn pin(config: &Config) -> Result<Option<[u8; 32]>> {
    let Some(value) = config.tls_fingerprint.as_deref() else {
        return Ok(None);
    };
    let pin = parse_fingerprint(value)?;
    let https = config.endpoint_url.as_deref().is_some_and(|url| {
        url.get(..8)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
    });
    anyhow::ensure!(
        https,
        "RUSTFS_MCP_TLS_FINGERPRINT needs an https:// --endpoint-url"
    );
    Ok(Some(pin))
}

/// The HTTP client for an SDK config, or `None` when no pin is set.
pub(crate) fn http_client(
    config: &Config,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<Option<SharedHttpClient>> {
    let Some(pin) = pin(config)? else {
        return Ok(None);
    };
    let connector = connector(pin, connect_timeout, read_timeout)?;
    Ok(Some(http_client_fn(move |_, _| connector.clone())))
}

/// A connector that only talks to the server holding the pinned certificate.
pub(crate) fn connector(
    pin: [u8; 32],
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<SharedHttpConnector> {
    let mut tcp = connect::HttpConnector::new();
    tcp.enforce_http(false);
    tcp.set_connect_timeout(Some(connect_timeout));
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(client_config(pin)?)
        .https_only()
        .enable_http1()
        .wrap_connector(tcp);
    Ok(SharedHttpConnector::new(PinnedConnector {
        client: Client::builder(TokioExecutor::new()).build(https),
        read_timeout,
    }))
}

fn client_config(pin: [u8; 32]) -> Result<ClientConfig> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = PinnedCertificate {
        pin,
        algorithms: provider.signature_verification_algorithms,
    };
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("Failed to configure TLS")?
        // "dangerous" is rustls's name for any caller-supplied verifier.
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth())
}

#[derive(Debug)]
struct PinnedCertificate {
    pin: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if Sha256::digest(end_entity.as_ref()).as_slice() == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[derive(Debug)]
struct PinnedConnector {
    client: Client<hyper_rustls::HttpsConnector<connect::HttpConnector>, SdkBody>,
    read_timeout: Duration,
}

impl HttpConnector for PinnedConnector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let request = match request.try_into_http1x() {
            Ok(request) => request,
            Err(error) => {
                return HttpConnectorFuture::ready(Err(ConnectorError::user(error.into())));
            }
        };
        let response = self.client.request(request);
        let read_timeout = self.read_timeout;
        HttpConnectorFuture::new(async move {
            let response = tokio::time::timeout(read_timeout, response)
                .await
                .map_err(|error| ConnectorError::timeout(error.into()))?
                .map_err(|error| ConnectorError::io(error.into()))?;
            HttpResponse::try_from(response.map(SdkBody::from_body_1_x))
                .map_err(|error| ConnectorError::other(error.into(), None))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject;
    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;
    use rustls::{ClientConnection, ServerConfig, ServerConnection, SupportedProtocolVersion};

    #[derive(Debug)]
    struct Fixed(Arc<CertifiedKey>);

    impl ResolvesServerCert for Fixed {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    /// A throwaway self-signed `CA:TRUE` certificate, as the real server has.
    fn certificate(
        dir: &std::path::Path,
        name: &str,
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let (key, cert) = (
            dir.join(format!("{name}.key")),
            dir.join(format!("{name}.pem")),
        );
        let output = std::process::Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            ])
            .args(["-subj", "/CN=pin-test", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .output()
            .expect("openssl on PATH");
        assert!(output.status.success());
        (
            CertificateDer::from_pem_file(cert).unwrap(),
            PrivateKeyDer::from_pem_file(key).unwrap(),
        )
    }

    /// In-memory handshake; returns what the pinning client made of it.
    fn handshake(
        version: &'static SupportedProtocolVersion,
        presented: &CertificateDer<'static>,
        key: &PrivateKeyDer<'static>,
        pinned: &CertificateDer<'static>,
    ) -> Result<(), rustls::Error> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let signer = provider
            .key_provider
            .load_private_key(key.clone_key())
            .unwrap();
        let server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Fixed(Arc::new(CertifiedKey::new(
                vec![presented.clone()],
                signer,
            )))));
        let pin = Sha256::digest(pinned.as_ref()).into();
        let mut server = ServerConnection::new(Arc::new(server))?;
        let mut client = ClientConnection::new(
            Arc::new(client_config(pin).unwrap()),
            ServerName::try_from("127.0.0.1").unwrap(),
        )?;
        for _ in 0..10 {
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            let mut unread = wire.as_slice();
            while !unread.is_empty() {
                server.read_tls(&mut unread).unwrap();
                server.process_new_packets()?;
            }
            let mut wire = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut wire).unwrap();
            }
            let mut unread = wire.as_slice();
            while !unread.is_empty() {
                client.read_tls(&mut unread).unwrap();
                client.process_new_packets()?;
            }
            if !client.is_handshaking() {
                return Ok(());
            }
        }
        panic!("handshake did not finish");
    }

    #[test]
    fn pinned_certificate_still_needs_its_private_key() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = certificate(dir.path(), "server");
        let (other_cert, other_key) = certificate(dir.path(), "other");
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            assert_eq!(handshake(version, &cert, &key, &cert), Ok(()));
            assert_eq!(
                handshake(version, &cert, &other_key, &cert),
                Err(rustls::Error::InvalidCertificate(
                    CertificateError::BadSignature
                ))
            );
            assert_eq!(
                handshake(version, &other_cert, &other_key, &cert),
                Err(rustls::Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure
                ))
            );
        }
    }

    #[test]
    fn fingerprint_formats_and_endpoint_rules() {
        let plain = "ab".repeat(32);
        let colons = ["AB"; 32].join(":");
        assert_eq!(parse_fingerprint(&plain).unwrap(), [0xab; 32]);
        assert_eq!(parse_fingerprint(&colons).unwrap(), [0xab; 32]);
        for bad in [
            "",
            " ",
            "ab",
            &"zz".repeat(32),
            &"+a".repeat(32),
            &"é".repeat(32),
        ] {
            assert!(parse_fingerprint(bad).is_err(), "{bad:?}");
        }

        let mut config = Config {
            tls_fingerprint: Some(plain),
            ..Config::default()
        };
        for refused in [None, Some("http://127.0.0.1:9000")] {
            config.endpoint_url = refused.map(str::to_string);
            assert!(pin(&config).is_err(), "{refused:?}");
        }
        config.endpoint_url = Some("HTTPS://127.0.0.1:9000".to_string());
        assert!(pin(&config).unwrap().is_some());
    }
}
