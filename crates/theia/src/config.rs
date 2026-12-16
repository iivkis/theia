//! Product configuration storage: protected reads, editor locks and durable CAS.
//! The schema and structural validation are independently compiled.
pub use theia_config::{
    parse, ClientDocument, ClientSettings, Config, ConfigError, Inbound, IngressMode, LocalProxy,
    Management, Profile, RealityBinding, RealityClientBinding, ServerDocument, ServerPolicy,
    ServerSettings, Transport, Ui, User, XhttpMode,
};
pub(crate) use theia_config::{
    valid_dns, valid_id, valid_remote, valid_secret_ref, validate_proxy, validate_shared,
};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use theia_config::{ensure, Check, MAX_BYTES};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub fn read_file(path: &Path) -> Result<Config, ConfigError> {
    let buf = crate::bounded_input::read(path, MAX_BYTES as u64, false, false)
        .map_err(|_| ConfigError::new("config", "cannot read bounded configuration file"))?;
    let text = std::str::from_utf8(&buf)
        .map_err(|_| ConfigError::new("document", "configuration is not UTF-8"))?;
    parse(text)
}

/// Distinguish refusal before replacement from uncertain durability after
/// replacement. A credential referenced by a possibly published document must
/// not be deleted by rollback.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WriteFailure {
    BeforeReplace(ConfigError),
    AfterReplace(ConfigError),
}

impl From<ConfigError> for WriteFailure {
    fn from(error: ConfigError) -> Self {
        Self::BeforeReplace(error)
    }
}

impl WriteFailure {
    fn into_error(self) -> ConfigError {
        match self {
            Self::BeforeReplace(error) | Self::AfterReplace(error) => error,
        }
    }
}

pub(crate) fn editor_bytes(path: &Path) -> Result<Vec<u8>, ConfigError> {
    #[cfg(all(
        windows,
        target_arch = "x86_64",
        not(any(feature = "client-runtime", test))
    ))]
    crate::windows_paths::reject_machine_path(path)
        .map_err(|_| ConfigError::new("config", "protected machine state is client-only"))?;
    #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
    if let Some(mut bytes) =
        crate::routing::windows_guard::service::read_machine_state(path, MAX_BYTES as u64)
            .map_err(|_| ConfigError::new("config", "unsafe protected machine state"))?
    {
        return Ok(std::mem::take(&mut *bytes));
    }
    let mut bytes = crate::bounded_input::read(path, MAX_BYTES as u64, false, false)
        .map_err(|_| ConfigError::new("config", "missing or unsafe configuration file"))?;
    Ok(std::mem::take(&mut *bytes))
}

fn require_unchanged(path: &Path, expected: &[u8]) -> Check {
    ensure(
        editor_bytes(path).is_ok_and(|bytes| bytes == expected),
        "config",
        "file changed externally; reload before saving",
    )
}

// Stable sidecar inode: never unlink it on unlock. OS handle closure releases
// the advisory lock even if a cooperating editor exits without unwinding.
// All callers must use a trusted directory; this is not a lock against
// arbitrary external writers or hostile path replacement.
pub(crate) fn lock_path(path: &Path) -> Result<PathBuf, ConfigError> {
    let name = path
        .file_name()
        .ok_or_else(|| ConfigError::new("config", "destination file name is missing"))?;
    let mut lock = std::ffi::OsString::from(".");
    lock.push(name);
    lock.push(".theia.lock");
    Ok(path.with_file_name(lock))
}

pub(crate) fn editor_lock(path: &Path) -> Result<fs::File, ConfigError> {
    let path = lock_path(path)?;
    let error = || ConfigError::new("config", "editor lock busy or unsafe; retry");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    crate::bounded_input::no_follow(&mut options);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(all(
        windows,
        target_arch = "x86_64",
        not(any(feature = "client-runtime", test))
    ))]
    crate::windows_paths::reject_machine_path(&path).map_err(|_| error())?;
    #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
    let _machine_parent =
        crate::routing::windows_guard::service::machine_state_parent(&path).map_err(|_| error())?;
    #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
    let file = if _machine_parent.is_some() {
        crate::routing::windows_guard::service::machine_file(&path, true)
    } else {
        options.open(&path)
    }
    .map_err(|_| error())?;
    #[cfg(not(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test))))]
    let file = options.open(path).map_err(|_| error())?;
    let meta = file.metadata().map_err(|_| error())?;
    if !crate::bounded_input::regular_file(&meta) || meta.len() != 0 {
        return Err(error());
    }
    file.try_lock().map_err(|_| error())?;
    Ok(file)
}

/// Validate and atomically replace a TOML file, without an editor revision.
/// Callers must supply a trusted destination directory.
pub fn atomic_write(path: &Path, config: &Config) -> Result<(), ConfigError> {
    let data = config.to_toml()?;
    atomic_write_bytes(path, &data, None, false, sync_directory).map_err(WriteFailure::into_error)
}

/// Cooperating editor writes are serialized across threads and processes.
/// Check the original bytes under the lock and again just before rename.
pub(crate) fn guarded_write(
    path: &Path,
    config: &Config,
    expected: &[u8],
) -> Result<Vec<u8>, WriteFailure> {
    guarded_write_with_sync(path, config, expected, sync_directory)
}

fn guarded_write_with_sync(
    path: &Path,
    config: &Config,
    expected: &[u8],
    sync_parent: impl FnOnce(&Path) -> Check,
) -> Result<Vec<u8>, WriteFailure> {
    let data = config.to_toml()?;
    let _lock = editor_lock(path)?;
    require_unchanged(path, expected)?;
    atomic_write_bytes(path, &data, Some(expected), false, sync_parent)?;
    Ok(data.into_bytes())
}

/// Signed trust snapshots share the same cooperating CAS lock and atomic
/// publication as config. None is an explicit create-only operation, never
/// an overwrite. The caller must validate the whole document before use.
/// Linearize a no-op trust update against cooperating writers without
/// replacing the file. The caller must have already checked its contents.
pub(crate) fn guarded_trust_assert(path: &Path, expected: &[u8]) -> Result<(), ConfigError> {
    let _lock = editor_lock(path)?;
    require_unchanged(path, expected)
}

/// Validate and publish a first configuration without replacing any existing file.
pub(crate) fn guarded_create(path: &Path, config: &Config) -> Result<(), WriteFailure> {
    let data = config.to_toml()?;
    let _lock = editor_lock(path)?;
    atomic_write_bytes(path, &data, None, true, sync_directory)
}

pub(crate) fn guarded_trust_write(
    path: &Path,
    data: &str,
    expected: Option<&[u8]>,
) -> Result<(), WriteFailure> {
    let _lock = editor_lock(path)?;
    if let Some(expected) = expected {
        require_unchanged(path, expected)?;
    }
    atomic_write_bytes(path, data, expected, expected.is_none(), sync_directory)
}

fn sync_directory(parent: &Path) -> Check {
    #[cfg(unix)]
    {
        fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| ConfigError::new("config", "cannot sync directory"))?;
    }
    #[cfg(not(unix))]
    let _ = parent;
    Ok(())
}

fn atomic_write_bytes(
    path: &Path,
    data: &str,
    expected: Option<&[u8]>,
    create_only: bool,
    sync_parent: impl FnOnce(&Path) -> Check,
) -> Result<(), WriteFailure> {
    ensure(
        data.len() <= MAX_BYTES,
        "document",
        "configuration exceeds 1 MiB",
    )?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| ConfigError::new("config", "destination file name is missing"))?;
    #[cfg(all(
        windows,
        target_arch = "x86_64",
        not(any(feature = "client-runtime", test))
    ))]
    crate::windows_paths::reject_machine_path(path)
        .map_err(|_| ConfigError::new("config", "protected machine state is client-only"))?;
    #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
    let _machine_policy = crate::routing::windows_guard::service::machine_policy_lease(path)
        .map_err(|_| ConfigError::new("config", "protected TUN policy busy or unsafe"))?;
    #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
    let machine_parent = crate::routing::windows_guard::service::machine_state_parent(path)
        .map_err(|_| ConfigError::new("config", "protected machine directory unsafe"))?;
    let mut pending = None;
    for _ in 0..16 {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let mut temp_name = std::ffi::OsString::from(".");
        temp_name.push(name);
        temp_name.push(format!(".{}.{}.tmp", std::process::id(), sequence));
        let temp = parent.join(temp_name);
        #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
        let opened = if machine_parent.is_some() {
            crate::routing::windows_guard::service::machine_file(&temp, false)
        } else {
            crate::client_import::new_private_file(&temp)
        };
        #[cfg(all(
            windows,
            not(all(target_arch = "x86_64", any(feature = "client-runtime", test)))
        ))]
        let opened = crate::client_import::new_private_file(&temp);
        #[cfg(not(windows))]
        let opened = {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(&temp)
        };
        match opened {
            Ok(file) => {
                pending = Some((temp, file));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                return Err(
                    ConfigError::new("config", "cannot create temporary config file").into(),
                );
            }
        }
    }
    let (temp, mut file) =
        pending.ok_or_else(|| ConfigError::new("config", "cannot allocate temporary file"))?;
    let result = (|| -> Result<(), WriteFailure> {
        file.write_all(data.as_bytes())
            .map_err(|_| ConfigError::new("config", "cannot write temporary file"))?;
        file.sync_all()
            .map_err(|_| ConfigError::new("config", "cannot sync temporary file"))?;
        drop(file);
        if let Some(expected) = expected {
            require_unchanged(path, expected)?;
        }
        if create_only {
            // Link a complete synced inode without replacing an existing
            // pathname (including a symlink). Unsupported filesystems refuse.
            fs::hard_link(&temp, path)
                .map_err(|_| ConfigError::new("config", "cannot publish new trust snapshot"))?;
            fs::remove_file(&temp).map_err(|_| {
                WriteFailure::AfterReplace(ConfigError::new(
                    "config",
                    "cannot remove published temporary link",
                ))
            })?;
        } else {
            fs::rename(&temp, path).map_err(|_| {
                ConfigError::new("config", "cannot atomically replace configuration")
            })?;
        }
        sync_parent(parent).map_err(WriteFailure::AfterReplace)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// The caller supplies a path; never copy it into diagnostics (it may be secret).
pub fn config_path(path: &str) -> PathBuf {
    PathBuf::from(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> String {
        include_str!("../../../examples/client.toml").to_owned()
    }
    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "theia-config-guard-{}-{}",
                std::process::id(),
                TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn changed_client(port: u16) -> Config {
        let mut config = parse(&client()).unwrap();
        let Config::Client(doc) = &mut config else {
            panic!("client");
        };
        doc.client.proxy.http_listen = format!("127.0.0.1:{port}");
        config
    }

    #[test]
    fn guarded_writes_reject_stale_or_busy_without_touching_bytes() {
        let scratch = Scratch::new();
        let path = scratch.0.join("client.toml");
        let other = scratch.0.join("other.toml");
        let initial = client().into_bytes();
        fs::write(&path, &initial).unwrap();
        fs::write(&other, &initial).unwrap();
        let held = editor_lock(&path).unwrap();
        let candidate = changed_client(7900);

        assert!(matches!(
            guarded_write(&path, &candidate, &initial),
            Err(WriteFailure::BeforeReplace(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), initial);
        assert!(guarded_write(&other, &candidate, &initial).is_ok());
        drop(held);
        let saved = guarded_write(&path, &candidate, &initial).unwrap();
        assert_eq!(fs::read(&path).unwrap(), saved);
        assert_eq!(read_file(&path).unwrap(), candidate);
        assert!(matches!(
            guarded_write(&path, &changed_client(7901), &initial),
            Err(WriteFailure::BeforeReplace(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), saved);
        assert_eq!(fs::metadata(lock_path(&path).unwrap()).unwrap().len(), 0);
    }

    #[test]
    fn concurrent_guarded_writers_have_a_single_winner() {
        use std::{sync::Barrier, thread};

        let scratch = Scratch::new();
        let path = scratch.0.join("client.toml");
        let initial = client().into_bytes();
        fs::write(&path, &initial).unwrap();
        let barrier = Barrier::new(2);
        let results = thread::scope(|scope| {
            let handles = [7900, 7901].map(|port| {
                let barrier = &barrier;
                let path = &path;
                let initial = &initial;
                scope.spawn(move || {
                    let candidate = changed_client(port);
                    barrier.wait();
                    guarded_write(path, &candidate, initial)
                })
            });
            handles.map(|handle| handle.join().unwrap())
        });
        let winner = if results[0].is_ok() { 0 } else { 1 };
        assert!(matches!(
            &results[1 - winner],
            Err(WriteFailure::BeforeReplace(_))
        ));
        let saved = results[winner].as_ref().unwrap();
        assert_eq!(fs::read(&path).unwrap().as_slice(), saved.as_slice());
        let expected = changed_client([7900, 7901][winner]);
        assert_eq!(read_file(&path).unwrap(), expected);
    }

    #[test]
    fn injected_post_replace_sync_failure_is_not_rollback() {
        let scratch = Scratch::new();
        let path = scratch.0.join("client.toml");
        let initial = client().into_bytes();
        fs::write(&path, &initial).unwrap();
        let candidate = changed_client(7900);
        let result = guarded_write_with_sync(&path, &candidate, &initial, |_| {
            Err(ConfigError::new(
                "config",
                "injected directory sync failure",
            ))
        });
        assert!(matches!(result, Err(WriteFailure::AfterReplace(_))));
        assert_eq!(read_file(&path).unwrap(), candidate);
        assert!(matches!(
            guarded_write(&path, &changed_client(7901), &initial),
            Err(WriteFailure::BeforeReplace(_))
        ));
        let current = editor_bytes(&path).unwrap();
        assert!(guarded_write(&path, &changed_client(7901), &current).is_ok());
    }

    const LOCK_CHILD: &str = "THEIA_TEST_EDITOR_LOCK_CHILD_PATH";
    const LOCK_BUSY: i32 = 75;
    const LOCK_ACQUIRED: i32 = 76;

    #[test]
    fn child_attempts_editor_lock() {
        let Some(path) = std::env::var_os(LOCK_CHILD) else {
            return;
        };
        match editor_lock(Path::new(&path)) {
            Ok(_held) => std::process::exit(LOCK_ACQUIRED),
            Err(_) => std::process::exit(LOCK_BUSY),
        }
    }

    #[test]
    fn editor_lock_is_shared_across_processes_and_released_on_exit() {
        use std::process::Command;

        let scratch = Scratch::new();
        let path = scratch.0.join("client.toml");
        let attempt = || {
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "config::tests::child_attempts_editor_lock"])
                .env(LOCK_CHILD, &path)
                .status()
                .unwrap()
                .code()
        };
        let held = editor_lock(&path).unwrap();
        assert_eq!(attempt(), Some(LOCK_BUSY));
        drop(held);
        assert_eq!(attempt(), Some(LOCK_ACQUIRED));
        assert!(editor_lock(&path).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn editor_rejects_symlinked_document_and_lock() {
        use std::os::unix::fs::symlink;

        let scratch = Scratch::new();
        let original = scratch.0.join("original.toml");
        let path = scratch.0.join("client.toml");
        let initial = client().into_bytes();
        fs::write(&original, &initial).unwrap();
        symlink(&original, &path).unwrap();
        assert!(editor_bytes(&path).is_err());
        fs::remove_file(&path).unwrap();
        fs::write(&path, &initial).unwrap();

        let foreign = scratch.0.join("foreign");
        fs::write(&foreign, b"do not touch").unwrap();
        symlink(&foreign, lock_path(&path).unwrap()).unwrap();
        assert!(matches!(
            guarded_write(&path, &changed_client(7900), &initial),
            Err(WriteFailure::BeforeReplace(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), initial);
        assert_eq!(fs::read(&foreign).unwrap().as_slice(), b"do not touch");
    }

    #[test]
    fn typed_file_reader_rejects_oversized_and_nonregular_documents() {
        let scratch = Scratch::new();
        let path = scratch.0.join("client.toml");
        fs::write(&path, client()).unwrap();
        assert_eq!(read_file(&path).unwrap(), parse(&client()).unwrap());
        assert!(read_file(&scratch.0).is_err());
        fs::write(&path, vec![b'x'; MAX_BYTES + 1]).unwrap();
        assert!(read_file(&path).is_err());
    }

    #[test]
    fn atomic_store_roundtrip_and_invalid_update_preserves_old_file() {
        let path = std::env::temp_dir().join(format!(
            "theia-m12-{}-{}.toml",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let conf = parse(&client()).unwrap();
        atomic_write(&path, &conf).unwrap();
        let previous = fs::read(&path).unwrap();
        assert_eq!(read_file(&path).unwrap(), conf);
        let mut bad = conf.clone();
        if let Config::Client(doc) = &mut bad {
            doc.client.proxy.http_listen = "0.0.0.0:1234".into();
        }
        assert!(atomic_write(&path, &bad).is_err());
        assert_eq!(fs::read(&path).unwrap(), previous);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::remove_file(path).unwrap();
    }
}
