//! Test-only sanitized measurements; never write capture bytes or credentials.
use std::{fs::OpenOptions, io::Write, path::PathBuf};

pub fn emit(name: &str, json: &str) {
    if let Some(directory) = std::env::var_os("THEIA_BROWSER_PROFILE_EVIDENCE_DIR") {
        let path = PathBuf::from(directory).join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .expect("create fresh bounded browser-profile observation");
        file.write_all(json.as_bytes())
            .expect("write sanitized browser-profile observation");
        file.sync_all()
            .expect("flush sanitized browser-profile observation");
    }
}
