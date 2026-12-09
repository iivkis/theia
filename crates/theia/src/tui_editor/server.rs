//! Server-only grant mutation, credential issuance and confidential export.
use super::*;
use crate::{client_import, config::User};
use zeroize::Zeroizing;

pub(super) fn server_invitation(
    config: &Config,
    id: &str,
    credential: Option<(&str, &[u8; 32])>,
) -> Result<IssuedInvitation, &'static str> {
    let Config::Server(document) = config else {
        return Err("Server configuration required");
    };
    let inbound = document
        .server
        .inbounds
        .iter()
        .find(|entry| entry.id == id)
        .ok_or("Inbound missing")?;
    if inbound.security_mode == SecurityMode::SmartReality {
        let now = crate::reference_health::unix_now().map_err(|_| "Invalid clock")?;
        let invitation =
            crate::reality_config::registered_invitation(document, id, credential, now)
                .map_err(|_| "Registered REALITY publication not eligible")?;
        // Check the actual full key before a grant or credential is saved.
        invitation
            .encode()
            .map_err(|_| "Ключ REALITY превышает лимит или невалиден")?;
        return Ok(IssuedInvitation::Reality {
            invitation,
            user: credential.map_or_else(String::new, |(user, _)| user.to_owned()),
        });
    }
    let invitation = match credential {
        Some((user, bearer)) => Invitation::issued_from_server(config, id, user, bearer),
        None => Invitation::public_from_server(config, id),
    }
    .map_err(|_| "Selected inbound cannot issue invitations")?;
    invitation
        .encode()
        .map_err(|_| "Ключ TLS превышает лимит или невалиден")?;
    Ok(IssuedInvitation::OwnTls(invitation))
}

impl Editor {
    /// Issue a new user with a cryptographically random 32-byte bearer.
    /// A saved digest is not a bearer and cannot be re-exported later.
    /// No invitation is revealable until the file write succeeds.
    pub fn issue_user(&mut self, user_id: &str) -> Result<(), &'static str> {
        let result = self.try_issue_user(user_id);
        if let Err(message) = result {
            self.error = Some(message.to_owned());
        }
        result
    }

    fn try_issue_user(&mut self, user_id: &str) -> Result<(), &'static str> {
        if self.role != Role::Server || self.editing || self.dirty() || self.issued.is_some() {
            return Err("Finish or discard edits and pending issuance first");
        }
        let Config::Server(doc) = &self.draft else {
            return Err("Server configuration required");
        };
        if user_id.is_empty()
            || user_id.len() > 64
            || !user_id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err("User ID must use 1..64 ASCII letters, digits, - or _");
        }
        if doc.server.users.iter().any(|u| u.id == user_id) {
            return Err("User ID already exists");
        }
        let inbound_id = self.selected_record_id().to_owned();
        // Reject unusable auto invitations before consuming random input or
        // changing the draft (e.g., different H2/H3 public port numbers).
        server_invitation(&self.draft, &inbound_id, None)
            .map_err(|_| "Selected inbound cannot issue auto invitations")?;

        let mut token = Zeroizing::new([0u8; 32]);
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut token[..])
            .map_err(|_| "Secure random generator unavailable")?;
        let digest = format!("{:x}", Sha256::digest(&token[..]));
        let mut candidate = self.draft.clone();
        let Config::Server(candidate_doc) = &mut candidate else {
            return Err("Server configuration required");
        };
        let Some(inbound) = candidate_doc.server.inbounds.get_mut(self.selected_record) else {
            return Err("Inbound missing");
        };
        inbound.allowed_user_ids.push(user_id.to_owned());
        candidate_doc.server.users.push(User {
            id: user_id.to_owned(),
            token_sha256: digest,
            disabled: false,
        });
        candidate
            .validate()
            .map_err(|_| "New user or grants did not pass validation")?;
        let invitation = server_invitation(&candidate, &inbound_id, Some((user_id, &token)))
            .map_err(|_| "Cannot issue invitation for selected inbound")?;
        // Commit draft only when all validations and permission checks succeed.
        self.draft = candidate;
        self.issued = Some(invitation);
        self.issued_ready = false;
        self.error = None;
        self.notice = "Новый пользователь: сохранить TOML перед выдачей ссылки.";
        Ok(())
    }

    /// M4.4b2b1: replace an existing enabled user's bearer without changing
    /// its identity, global enabled state or inbound grants. The replacement
    /// is revealed once only after a guarded durable save; it is not live
    /// until a separate explicit revisioned auth-only CAS Apply.
    pub fn rotate_user(&mut self, user_id: &str) -> Result<(), &'static str> {
        let result = self.try_rotate_user(user_id, false);
        if let Err(message) = result {
            self.error = Some(message.to_owned());
        }
        result
    }

    /// Explicit recovery of a disabled account always issues a fresh bearer.
    /// Preserve every existing grant; never revive the previous digest.
    pub fn reenable_user(&mut self, user_id: &str) -> Result<(), &'static str> {
        let result = self.try_rotate_user(user_id, true);
        if let Err(message) = result {
            self.error = Some(message.to_owned());
        }
        result
    }

    fn try_rotate_user(&mut self, user_id: &str, reenable: bool) -> Result<(), &'static str> {
        if self.role != Role::Server || self.editing || self.dirty() || self.issued.is_some() {
            return Err("Finish or discard edits and pending issuance first");
        }
        let Config::Server(doc) = &self.draft else {
            return Err("Server configuration required");
        };
        let Some(inbound) = doc.server.inbounds.get(self.selected_record) else {
            return Err("Inbound missing");
        };
        if !inbound.allowed_user_ids.iter().any(|id| id == user_id) {
            return Err("User is not granted on the selected inbound");
        }
        let Some(user) = doc.server.users.iter().find(|user| user.id == user_id) else {
            return Err("User does not exist");
        };
        if user.disabled != reenable {
            return Err(if reenable {
                "Only a disabled user can be re-enabled"
            } else {
                "Disabled users require a separate explicit re-enable flow"
            });
        }
        let previous_digest = user.token_sha256.clone();
        let inbound_id = inbound.id.clone();
        server_invitation(&self.draft, &inbound_id, None)
            .map_err(|_| "Selected inbound cannot issue auto invitations")?;

        let mut token = Zeroizing::new([0u8; 32]);
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut token[..])
            .map_err(|_| "Secure random generator unavailable")?;
        let digest = format!("{:x}", Sha256::digest(&token[..]));
        if digest == previous_digest {
            return Err("Replacement token must differ from current token");
        }
        let mut candidate = self.draft.clone();
        let Config::Server(candidate_doc) = &mut candidate else {
            return Err("Server configuration required");
        };
        let Some(user) = candidate_doc
            .server
            .users
            .iter_mut()
            .find(|user| user.id == user_id)
        else {
            return Err("User does not exist");
        };
        user.token_sha256 = digest;
        user.disabled = false;
        candidate
            .validate()
            .map_err(|_| "Rotated user did not pass configuration validation")?;
        let invitation = server_invitation(&candidate, &inbound_id, Some((user_id, &token)))
            .map_err(|_| "Cannot issue replacement invitation for selected inbound")?;
        self.draft = candidate;
        self.issued = Some(invitation);
        self.issued_ready = false;
        self.error = None;
        self.notice = if reenable {
            "Пользователь восстановлен с новым токеном в черновике. Runtime не обновлён."
        } else {
            "Токен заменён в черновике. Сохранение не обновляет runtime."
        };
        Ok(())
    }

    /// M4.4b2a: disable an existing bearer without attempting to recover
    /// or rotate its secret. The selected inbound must explicitly grant this
    /// user; the confirmation UI warns that disable is global to all inbounds.
    /// This changes only the local draft, never the running server.
    pub fn disable_user(&mut self, user_id: &str) -> Result<(), &'static str> {
        let result = self.try_disable_user(user_id);
        if let Err(message) = result {
            self.error = Some(message.to_owned());
        }
        result
    }

    fn try_disable_user(&mut self, user_id: &str) -> Result<(), &'static str> {
        if self.role != Role::Server || self.editing || self.dirty() || self.issued.is_some() {
            return Err("Finish or discard edits and pending issuance first");
        }
        let Config::Server(doc) = &self.draft else {
            return Err("Server configuration required");
        };
        let Some(inbound) = doc.server.inbounds.get(self.selected_record) else {
            return Err("Inbound missing");
        };
        if !inbound.allowed_user_ids.iter().any(|id| id == user_id) {
            return Err("User is not granted on the selected inbound");
        }
        let Some(user) = doc.server.users.iter().find(|user| user.id == user_id) else {
            return Err("User does not exist");
        };
        if user.disabled {
            return Err("User is already disabled");
        }
        let mut candidate = self.draft.clone();
        let Config::Server(candidate_doc) = &mut candidate else {
            return Err("Server configuration required");
        };
        let Some(user) = candidate_doc
            .server
            .users
            .iter_mut()
            .find(|user| user.id == user_id)
        else {
            return Err("User does not exist");
        };
        user.disabled = true;
        candidate
            .validate()
            .map_err(|_| "Disabled user did not pass configuration validation")?;
        self.draft = candidate;
        self.error = None;
        self.notice = "Пользователь отключён в черновике. Сохранение не обновляет runtime.";
        Ok(())
    }

    pub fn issued_ready(&self) -> bool {
        self.issued.is_some() && self.issued_ready && !self.dirty()
    }

    /// Exactly one successful retrieval, only after a durable store.
    pub fn take_issued(&mut self) -> Option<IssuedInvitation> {
        if !self.issued_ready() {
            return None;
        }
        self.issued_ready = false;
        let invite = self.issued.take()?;
        if !config::editor_bytes(&self.path).is_ok_and(|bytes| bytes == self.source) {
            self.error = Some("Saved configuration changed; issuance refused".into());
            return None;
        }
        if let IssuedInvitation::OwnTls(invitation) = &invite {
            let token = Zeroizing::new(invitation.token_bytes()?);
            let Config::Server(document) = &self.original else {
                return None;
            };
            let digest = format!("{:x}", Sha256::digest(&token[..]));
            let current = document
                .server
                .users
                .iter()
                .find(|user| !user.disabled && user.token_sha256 == digest)
                .and_then(|user| {
                    Invitation::issued_from_server(&self.original, &invitation.id, &user.id, &token)
                        .ok()
                });
            let unchanged = current.as_ref().is_some_and(|value| {
                let left = invitation.encode().ok().map(Zeroizing::new);
                let right = value.encode().ok().map(Zeroizing::new);
                matches!((left, right), (Some(a), Some(b)) if a.as_str() == b.as_str())
            });
            if !unchanged {
                self.error = Some("Own-TLS trust changed; issue a new credential.".into());
                return None;
            }
        }
        if let IssuedInvitation::Reality { invitation, user } = &invite {
            // Publication/health may have advanced during TOML save. Never
            // reveal an outdated or no-longer-authorized confidential offer.
            let token = Zeroizing::new(invitation.token_bytes()?);
            let current = server_invitation(
                &self.original,
                self.selected_record_id(),
                Some((user, &token)),
            )
            .ok();
            let unchanged = current.as_ref().is_some_and(|value| {
                let left = invite.encode().ok().map(Zeroizing::new);
                let right = value.encode().ok().map(Zeroizing::new);
                matches!((left, right), (Some(a), Some(b)) if a.as_str() == b.as_str())
            });
            if !unchanged {
                self.error = Some("REALITY publication changed; issue a new credential.".into());
                return None;
            }
        }
        Some(invite)
    }

    /// Consume the confirmed one-time offer, without rendering the URI.
    /// A stale saved document or failed export does not make the token
    /// available for another attempt.
    pub fn export_issued_file(&mut self) -> Result<PathBuf, &'static str> {
        if self.role != Role::Server {
            return Err("Server issuance required");
        }
        let invite = self.take_issued().ok_or("No saved invitation available")?;
        let result = match &invite {
            IssuedInvitation::OwnTls(value) => {
                client_import::export_invitation_file(&self.path, value)
            }
            IssuedInvitation::Reality { .. } => {
                let encoded = Zeroizing::new(invite.encode()?);
                client_import::export_encoded_invitation(&self.path, &encoded)
            }
        };
        result.map_err(|_| "Protected export failed; issue or rotate again")
    }
}
