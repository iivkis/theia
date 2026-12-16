//! Composition aliases for the shared typed transport outcomes.
pub use theia_transport::error::*;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_transport_error_aliases_keep_stable_classification() {
        let server = ServerError::Tls;
        let client: crate::client::ClientError = ClientError::Tls;
        assert_eq!(server_error_kind(server), "tls");
        #[cfg(feature = "server-runtime")]
        {
            let public: crate::server::ServerError = server;
            assert_eq!(crate::server::error_kind(public), "tls");
        }
        assert_eq!(error_kind(&client), "tls");
        assert_eq!(server.to_string(), "TLS handshake or certificate failed");
        assert_eq!(
            client.to_string(),
            "TLS identity or ALPN verification failed"
        );
    }

}
