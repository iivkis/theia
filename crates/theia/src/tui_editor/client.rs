//! Client-only invitation import and credential replacement.
use super::*;
use crate::client_import::PrivateBearer;

fn invitation_trust(invite: &Invitation, ca: Option<&str>) -> Result<Option<String>, &'static str> {
    if let Some(anchor) = invite.trust_reference() {
        if ca.is_some_and(|value| !invite.matches_trust(Some(value))) {
            return Err("Доверие в ключе не совпадает с указанным сертификатом.");
        }
        Ok(Some(anchor))
    } else {
        client_import::checked_ca_ref(ca)
            .map_err(|_| "Explicit TLS CA reference is invalid or unreadable")
    }
}

impl Editor {
    /// F-14: commit a completely new client profile from a reviewed invitation.
    /// The source's bearer is never written to TOML; the file is protected by
    /// a fresh owner-only directory and private ACL/mode on both platforms.
    /// Caller must explicitly review ID/endpoint/SNI/transport and pinned trust.
    /// First Own-TLS import: create only a real, fully reviewed profile.
    /// A conflicting destination is never replaced; credentials survive an
    /// indeterminate publication but are removed after a pre-commit refusal.
    pub(crate) fn create_first_invitation(
        path: &Path,
        invite: &Invitation,
        ca_ref: &str,
        public_ref: Option<&str>,
    ) -> Result<Self, &'static str> {
        let path = std::path::absolute(path).map_err(|_| "Недопустимый путь настроек.")?;
        if !crate::bounded_input::explicit_file_path(&path)
            || !matches!(std::fs::symlink_metadata(&path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            || !path.parent().is_some_and(Path::is_dir)
        {
            return Err("Выберите новый файл настроек в существующем каталоге.");
        }
        let ca = invitation_trust(invite, (!ca_ref.is_empty()).then_some(ca_ref))?
            .ok_or("Не удалось проверить доверенный сертификат.")?;
        let ca = Some(ca);
        let mut secret = if let Some(bytes) = invite.token_bytes() {
            let token = Zeroizing::new(bytes);
            Some(
                PrivateBearer::create(&path, &token)
                    .map_err(|_| "Не удалось сохранить личный ключ.")?,
            )
        } else {
            None
        };
        let credential = match secret.as_ref() {
            Some(saved) => saved
                .reference()
                .map_err(|_| "Не удалось создать ссылку на личный ключ.")?,
            None => public_ref
                .filter(|r| client_import::valid_explicit_reference(r))
                .ok_or("Публичному приглашению нужен отдельный ключ (env:ИМЯ).")?
                .to_owned(),
        };
        let profile = invite
            .to_profile(&credential, ca)
            .map_err(|_| "Приглашение содержит недопустимые параметры.")?;
        let candidate = Config::Client(config::ClientDocument {
            schema_version: 1,
            management: config::Management {
                ipc: "auto".into(),
                log_level: "info".into(),
            },
            ui: config::Ui {
                language: "ru".into(),
            },
            client: config::ClientSettings {
                active_profile: profile.id.clone(),
                ingress_mode: config::IngressMode::SystemProxy,
                profiles: vec![profile],
                proxy: config::LocalProxy {
                    http_listen: "127.0.0.1:7890".into(),
                    socks5_listen: "127.0.0.1:7891".into(),
                },
            },
        });
        candidate
            .validate()
            .map_err(|_| "Профиль не прошёл проверку настроек.")?;
        match config::guarded_create(&path, &candidate) {
            Ok(()) => {
                if let Some(secret) = secret.as_mut() {
                    secret.commit();
                }
            }
            Err(config::WriteFailure::BeforeReplace(_)) => {
                return Err(
                    "Файл не создан. Проверьте путь, права и отсутствие существующего файла.",
                )
            }
            Err(config::WriteFailure::AfterReplace(_)) => {
                if let Some(secret) = secret.as_mut() {
                    secret.commit();
                }
                return Err(
                    "Создание не подтверждено. Откройте файл заново; не повторяйте импорт вслепую.",
                );
            }
        }
        Self::load(Role::Client, &path)
            .map_err(|_| "Файл записан, но открыть его не удалось. Откройте настройки заново.")
    }

    pub fn import_invitation(
        &mut self,
        invite: &Invitation,
        ca_ref: Option<&str>,
        public_ref: Option<&str>,
    ) -> Result<(), &'static str> {
        let result = self.try_import_invitation(invite, ca_ref, public_ref, config::guarded_write);
        if let Err(message) = result {
            self.error = Some(message.to_owned());
        }
        result
    }

    pub(super) fn try_import_invitation(
        &mut self,
        invite: &Invitation,
        ca_ref: Option<&str>,
        public_ref: Option<&str>,
        write: impl FnOnce(&Path, &Config, &[u8]) -> Result<Vec<u8>, config::WriteFailure>,
    ) -> Result<(), &'static str> {
        if self.role != Role::Client || self.editing || self.dirty() || self.issued.is_some() {
            return Err("Finish or discard all changes before importing");
        }
        let Config::Client(document) = &self.draft else {
            return Err("Client config required");
        };
        if document.client.profiles.iter().any(|p| p.id == invite.id) {
            return Err("An existing profile ID cannot be overwritten");
        }
        let ca = invitation_trust(invite, ca_ref)?;
        // Only a NEW secret is ever written. A secretless public invitation
        // demands a separately supplied env: reference, never a default.
        let secret = if let Some(bytes) = invite.token_bytes() {
            let token = Zeroizing::new(bytes);
            Some(
                PrivateBearer::create(&self.path, &token)
                    .map_err(|_| "Cannot create protected bearer credential")?,
            )
        } else {
            None
        };
        let credential = match secret.as_ref() {
            Some(saved) => saved
                .reference()
                .map_err(|_| "Cannot build protected bearer reference")?,
            None => {
                let supplied =
                    public_ref.ok_or("Public invite requires explicit env: credential")?;
                if !client_import::valid_explicit_reference(supplied) {
                    return Err("Public invite requires a valid explicit env: reference");
                }
                supplied.to_owned()
            }
        };
        let profile = invite
            .to_profile(&credential, ca)
            .map_err(|_| "Invalid imported client profile")?;
        let has_trust = profile.tls_ca.is_some();
        let mut candidate = self.draft.clone();
        let Config::Client(candidate_doc) = &mut candidate else {
            return Err("Client config required");
        };
        candidate_doc.client.profiles.push(profile);
        candidate
            .validate()
            .map_err(|_| "Imported profile did not pass full document validation")?;
        self.commit_credential_candidate(candidate, secret, write)?;
        let Config::Client(updated) = &self.draft else {
            return Err("Client config required");
        };
        self.selected_record = updated.client.profiles.len() - 1;
        self.error = None;
        self.notice = if has_trust {
            "Профиль импортирован. TLS trust выбран, но соединение НЕ проверено и НЕ запущено."
        } else {
            "Профиль импортирован БЕЗ CA; запуск заблокирован до отдельного TLS trust."
        };
        Ok(())
    }

    fn commit_credential_candidate(
        &mut self,
        candidate: Config,
        mut secret: Option<PrivateBearer>,
        write: impl FnOnce(&Path, &Config, &[u8]) -> Result<Vec<u8>, config::WriteFailure>,
    ) -> Result<(), &'static str> {
        self.draft = candidate;
        if !self.save_with(write) {
            let uncertain = self.write_uncertain;
            if uncertain {
                // Do not delete a credential if replacement may have occurred,
                // even when the file cannot be read back or was edited again.
                if let Some(saved) = secret.as_mut() {
                    saved.commit();
                }
            }
            self.discard();
            return if uncertain {
                self.notice = "Состояние записи неизвестно: откройте редактор заново.";
                Err("TOML replacement may have completed; reload before using")
            } else {
                Err("Profile was not saved; guarded rollback completed")
            };
        }
        if let Some(saved) = secret.as_mut() {
            saved.commit();
        }
        Ok(())
    }

    /// A credential-only replacement is separate from ordinary import.
    /// It must not change the saved endpoint, TLS identity, trust or transport.
    fn refresh_target(&self, invite: &Invitation) -> Result<usize, &'static str> {
        if self.role != Role::Client || self.editing || self.dirty() || self.issued.is_some() {
            return Err("Finish or discard all changes before credential replacement");
        }
        if !invite.has_token() {
            return Err("Credential replacement requires a confidential invitation");
        }
        let Config::Client(document) = &self.draft else {
            return Err("Client config required");
        };
        let index = document
            .client
            .profiles
            .iter()
            .position(|profile| profile.id == invite.id)
            .ok_or("Existing profile required")?;
        let profile = &document.client.profiles[index];
        if profile.server != invite.endpoint
            || profile.server_name != invite.server_name
            || profile.path_prefix.as_deref() != Some(invite.path_prefix.as_str())
            || profile.security_mode != invite.security_mode()
            || !invite.matches_trust(profile.tls_ca.as_deref())
            || (invite.xhttp_mode() != XhttpMode::Auto
                && profile.effective_xhttp_mode() != invite.xhttp_mode())
            || (invite.transport != Transport::Auto && profile.transport != invite.transport)
        {
            return Err("Invitation does not match saved profile identity and transport");
        }
        Ok(index)
    }

    pub(crate) fn can_refresh_credential(&self, invite: &Invitation) -> bool {
        self.refresh_target(invite).is_ok()
    }

    pub fn refresh_credential(&mut self, invite: &Invitation) -> Result<(), &'static str> {
        let result = self.refresh_credential_with(invite, config::guarded_write);
        if let Err(message) = result {
            self.error = Some(message.to_owned());
        }
        result
    }

    pub(super) fn refresh_credential_with(
        &mut self,
        invite: &Invitation,
        write: impl FnOnce(&Path, &Config, &[u8]) -> Result<Vec<u8>, config::WriteFailure>,
    ) -> Result<(), &'static str> {
        let index = self.refresh_target(invite)?;
        let bytes = invite
            .token_bytes()
            .ok_or("Confidential invitation required")?;
        let token = Zeroizing::new(bytes);
        let secret = PrivateBearer::create(&self.path, &token)
            .map_err(|_| "Cannot create protected bearer credential")?;
        let reference = secret
            .reference()
            .map_err(|_| "Cannot build protected bearer reference")?;
        let mut candidate = self.draft.clone();
        let Config::Client(document) = &mut candidate else {
            return Err("Client config required");
        };
        document.client.profiles[index].auth_token = reference;
        candidate
            .validate()
            .map_err(|_| "Updated profile did not pass full document validation")?;
        self.commit_credential_candidate(candidate, Some(secret), write)?;
        self.selected_record = index;
        self.error = None;
        self.notice = "Credential сохранён. Старый файл не удалён; runtime не обновлён.";
        Ok(())
    }

    /// Issue a new user with a cryptographically random 32-byte bearer.
    /// A saved digest is not a bearer and cannot be re-exported later.
    /// No invitation is revealable until the file write succeeds.
}
