//! Shared verified TLS configuration primitives. Identity and trust anchors
//! are chosen by callers, never inferred from the peer or mixed between modes.
use super::error::ServerError;
use std::path::Path;

pub(crate) const MAX_PEM_BYTES: u64 = 1024 * 1024;

pub(crate) fn pem_data(
    reference: &str,
    private_key: bool,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ServerError> {
    let path = reference.strip_prefix("file:").ok_or(ServerError::Config)?;
    crate::bounded_input::read(Path::new(path), MAX_PEM_BYTES, true, private_key)
        .map_err(|_| ServerError::Config)
}

pub(crate) fn native_roots() -> crate::pki::TrustRoots {
    let mut roots = crate::pki::TrustRoots::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    roots
}

#[cfg(test)]
mod tests {
    use crate::{
        net::boringssl::{self, Profile},
        own_tls::Trust,
        pki::TrustRoots,
        transport_policy::Carrier,
    };
    #[test]
    fn empty_trust_is_rejected_by_all_tls_profiles() {
        for profile in [
            Profile::Carrier(Carrier::H2),
            Profile::Carrier(Carrier::H3),
            Profile::ReferenceH2,
            Profile::Application,
            Profile::ApplicationH2,
            Profile::ApplicationHttp11,
        ] {
            assert!(
                boringssl::connector("localhost", &Trust::Roots(TrustRoots::empty()), profile)
                    .is_err()
            );
        }
    }
}
