//! Server-owned descriptor signing and invitation issuance.
use super::*;
use crate::{descriptor::Descriptor, identity_tls::Identity, reference_health};
use ring::rand::{SecureRandom, SystemRandom};

pub(super) fn scope_of(state: &reference_health::State) -> Scope {
    Scope {
        inbound: state.plan().inbound.clone(),
        endpoint: state.plan().endpoint.clone(),
    }
}

/// Generate once at initial provisioning; a normal refresh retains the
/// routing prefix and the identity, endpoint, grants and reference order.
/// Numeric parameters are provisional v1 implementation choices.
pub fn initial_descriptor(
    state: &reference_health::State,
    identity: &Identity,
    now: u64,
) -> Result<String, Error> {
    let scope = scope_of(state);
    if identity.scope() != &scope {
        return Err(Error::Scope);
    }
    let references = state.eligible_references(now).map_err(|_| Error::Health)?;
    let mut random = [0u8; 16];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| Error::Identity)?;
    let value = Descriptor {
        schema_version: 1,
        wire_version: 1,
        security_mode: descriptor::SecurityMode::SmartReality,
        revision: 1,
        not_before: now,
        not_after: now.checked_add(VALIDITY).ok_or(Error::Clock)?,
        active_reference: 0,
        h3: references[0].h3,
        stream_one: true,
        stream_up: true,
        path_prefix: format!("/v1/{}", URL_SAFE_NO_PAD.encode(random)),
        next_identity: None,
        scope,
        padding: descriptor::Padding {
            header_min: 0,
            header_max: 256,
            frame_min: 0,
            frame_max: 1024,
        },
        rotation: descriptor::Rotation {
            lifetime_min_s: 300,
            lifetime_max_s: 900,
            volume_min_bytes: 16 * 1024 * 1024,
            volume_max_bytes: 64 * 1024 * 1024,
        },
        references,
    };
    identity
        .sign_descriptor(&value)
        .map_err(|_| Error::Descriptor)
}

/// Refresh expiry/revision of the exact previous signed descriptor without
/// resetting its revision floor or publishing a different bootstrap target.
/// A transport removed by reference degradation must not silently break
/// previously enrolled H3-only profiles. Reserve switching is not performed.
pub fn validate_publication(
    state: &reference_health::State,
    identity: &Identity,
    signed: &str,
    now: u64,
) -> Result<(), Error> {
    if identity.scope() != &scope_of(state) {
        return Err(Error::Scope);
    }
    let value = verify(
        signed,
        identity.scope(),
        identity.public_key(),
        1,
        auto_policy(),
        now,
    )?;
    state
        .validate_active(value.descriptor(), now)
        .map_err(|_| Error::Health)
}

pub fn refresh_descriptor(
    state: &reference_health::State,
    identity: &Identity,
    previous: &str,
    now: u64,
) -> Result<String, Error> {
    let scope = scope_of(state);
    if identity.scope() != &scope {
        return Err(Error::Scope);
    }
    let anchor = Anchor::new(scope, identity.public_key(), 1, auto_policy())
        .map_err(|_| Error::Descriptor)?;
    let old = descriptor::verify(previous, &anchor).map_err(|_| Error::Descriptor)?;
    let mut next = old.descriptor().clone();
    if now <= next.not_before {
        return Err(Error::Clock);
    }
    state
        .validate_active(&next, now)
        .map_err(|_| Error::Health)?;
    // Do not enable a previously unavailable transport by refresh alone.
    next.revision = next.revision.checked_add(1).ok_or(Error::Descriptor)?;
    next.not_before = now;
    next.not_after = now.checked_add(VALIDITY).ok_or(Error::Clock)?;
    identity
        .sign_descriptor(&next)
        .map_err(|_| Error::Descriptor)
}

impl Invitation {
    pub fn public(identity: &Identity, signed: &str, now: u64) -> Result<Self, Error> {
        let value = verify(
            signed,
            identity.scope(),
            identity.public_key(),
            1,
            auto_policy(),
            now,
        )?;
        Ok(Self {
            scope: identity.scope().clone(),
            public: identity.public_key(),
            revision: value.descriptor().revision,
            signed: signed.to_owned(),
            reference_name: value.descriptor().references
                [usize::from(value.descriptor().active_reference)]
            .server_name
            .clone(),
            path_prefix: value.descriptor().path_prefix.clone(),
            bearer: None,
            admission: None,
        })
    }

    /// A confidential invitation is issued only for an existing exact
    /// enabled user grant. Never mint a credential from a stored digest.
    pub fn issued(
        identity: &Identity,
        signed: &str,
        document: &config::ServerDocument,
        user_id: &str,
        bearer: &[u8; 32],
        admission: &crate::reality_admission::Secret,
        now: u64,
    ) -> Result<Self, Error> {
        config::Config::Server(document.clone())
            .validate()
            .map_err(|_| Error::Grant)?;
        let mut invitation = Self::public(identity, signed, now)?;
        if !document.server.enabled {
            return Err(Error::Grant);
        }
        let inbound = document
            .server
            .inbounds
            .iter()
            .find(|item| item.id == invitation.scope.inbound)
            .ok_or(Error::Grant)?;
        let h2: std::net::SocketAddr = inbound.h2_listen.parse().map_err(|_| Error::Scope)?;
        let h3: std::net::SocketAddr = inbound.quic_listen.parse().map_err(|_| Error::Scope)?;
        if h2.port() != h3.port()
            || format!("{}:{}", inbound.server_name, h2.port()) != invitation.scope.endpoint
        {
            return Err(Error::Scope);
        }
        let user = document
            .server
            .users
            .iter()
            .find(|user| user.id == user_id && !user.disabled)
            .ok_or(Error::Grant)?;
        if !inbound.allowed_user_ids.iter().any(|id| id == user_id) {
            return Err(Error::Grant);
        }
        let digest = format!("{:x}", Sha256::digest(bearer));
        if !bool::from(user.token_sha256.as_bytes().ct_eq(digest.as_bytes())) {
            return Err(Error::Credential);
        }
        invitation.bearer = Some(Zeroizing::new(*bearer));
        invitation.admission = Some(admission.invitation_key());
        Ok(invitation)
    }
}
