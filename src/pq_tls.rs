//! Post-quantum key exchange for identity's TLS listeners (TCP and QUIC).
//!
//! The listeners use aws-lc-rs and offer ML-KEM-1024 first (CNSA 2.0), then the
//! X25519MLKEM768 hybrid, which is the only post-quantum group Apple's OS 26
//! stacks and today's browsers send. Classical groups stay last for now so no
//! existing client is refused; a later phase of the post-quantum plan drops them.
//!
//! Outbound clients (reqwest, the AWS SDK) use the process-wide aws-lc-rs default
//! that `main` installs, which leads with X25519MLKEM768 and falls back to
//! classical for third-party servers.

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};

/// Key-exchange groups for identity's own listeners, most preferred first.
pub const SERVER_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    aws_lc_rs::kx_group::MLKEM1024,
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::X25519,
    aws_lc_rs::kx_group::SECP384R1,
    aws_lc_rs::kx_group::SECP256R1,
];

/// The aws-lc-rs provider with [`SERVER_KX_GROUPS`], for server configs.
pub fn server_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: SERVER_KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    }
}

/// Installs the process-wide default for outbound clients: aws-lc-rs as shipped,
/// X25519MLKEM768 first with classical fallback for third-party servers. reqwest
/// is built without a provider of its own and refuses to build a client until one
/// is installed, so every place that builds one calls this first. Idempotent.
pub fn install_client_default() {
    let _ = aws_lc_rs::default_provider().install_default();
}

/// A reqwest client builder with the outbound default installed.
pub fn http_client_builder() -> reqwest::ClientBuilder {
    install_client_default();
    reqwest::Client::builder()
}

/// `reqwest::Client::new()` with the outbound default installed.
pub fn http_client() -> reqwest::Client {
    install_client_default();
    reqwest::Client::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;
    use std::sync::Arc;

    fn server(provider: CryptoProvider) -> (Arc<rustls::ServerConfig>, rustls::RootCertStore) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = certified.cert.der().clone();
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        (Arc::new(cfg), roots)
    }

    /// Runs one in-memory handshake and returns the group it settled on.
    fn negotiated(client_groups: &[&'static dyn SupportedKxGroup]) -> NamedGroup {
        let (server_cfg, roots) = server(server_provider());
        let client_provider = CryptoProvider {
            kx_groups: client_groups.to_vec(),
            ..aws_lc_rs::default_provider()
        };
        let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(client_provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client =
            rustls::ClientConnection::new(Arc::new(client_cfg), "localhost".try_into().unwrap())
                .unwrap();
        let mut server = rustls::ServerConnection::new(server_cfg).unwrap();
        let mut buf = Vec::new();
        for _ in 0..10 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            buf.clear();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            server.read_tls(&mut buf.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            client.read_tls(&mut buf.as_slice()).unwrap();
            client.process_new_packets().unwrap();
        }
        assert!(!server.is_handshaking(), "handshake did not finish");
        server.negotiated_key_exchange_group().unwrap().name()
    }

    #[test]
    fn an_arkavo_client_gets_mlkem1024() {
        assert_eq!(
            negotiated(&[aws_lc_rs::kx_group::MLKEM1024]),
            NamedGroup::MLKEM1024
        );
    }

    #[test]
    fn an_apple_or_browser_client_gets_the_hybrid() {
        assert_eq!(
            negotiated(&[
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::X25519
            ]),
            NamedGroup::X25519MLKEM768
        );
    }

    /// rustls takes a group the client sent a key share for rather than ask for
    /// another (no extra round trip), so a client wanting ML-KEM-1024 must list it
    /// first, as Arkavo's own clients do.
    #[test]
    fn a_client_leading_with_the_hybrid_keeps_it() {
        assert_eq!(
            negotiated(&[
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::MLKEM1024,
                aws_lc_rs::kx_group::X25519
            ]),
            NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn a_classical_client_is_still_served() {
        assert_eq!(
            negotiated(&[aws_lc_rs::kx_group::X25519]),
            NamedGroup::X25519
        );
    }
}
