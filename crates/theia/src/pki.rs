//! Provider-independent trust anchors. This store holds parsed public
//! trust anchors only, never TLS configuration, sessions, or peer secrets.
use rustls_pki_types::{CertificateDer, TrustAnchor};

#[derive(Clone, Debug, Default)]
pub struct TrustRoots {
    anchors: Vec<TrustAnchor<'static>>,
}

impl TrustRoots {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    pub fn add(&mut self, cert: CertificateDer<'_>) -> Result<(), webpki::Error> {
        let anchor = webpki::anchor_from_trusted_cert(&cert)?;
        self.anchors.push(anchor.to_owned());
        Ok(())
    }

    pub fn add_parsable_certificates<'a>(
        &mut self,
        certs: impl IntoIterator<Item = CertificateDer<'a>>,
    ) -> (usize, usize) {
        let mut accepted = 0;
        let mut refused = 0;
        for cert in certs {
            if self.add(cert).is_ok() {
                accepted += 1;
            } else {
                refused += 1;
            }
        }
        (accepted, refused)
    }

    pub(crate) fn from_anchors(anchors: Vec<TrustAnchor<'static>>) -> Self {
        Self { anchors }
    }

    pub(crate) fn anchors(&self) -> &[TrustAnchor<'static>] {
        &self.anchors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_parsed_roots_enter_the_store() {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = TrustRoots::empty();
        assert_eq!(
            roots.add_parsable_certificates([
                certificate.cert.der().clone(),
                CertificateDer::from(vec![0]),
            ]),
            (1, 1)
        );
        assert_eq!(roots.len(), 1);
        assert!(!roots.is_empty());
    }
}
