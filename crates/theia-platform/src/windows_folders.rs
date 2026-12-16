//! Read-only Windows known-folder lookup and reparse-point refusal.
use std::{io, os::windows::ffi::OsStringExt, path::PathBuf, ptr};
use windows_sys::{
    core::GUID,
    Win32::{
        Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT, System::Com::CoTaskMemFree,
        UI::Shell::SHGetKnownFolderPath,
    },
};

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

pub fn known_folder(id: &GUID) -> io::Result<PathBuf> {
    let mut raw = ptr::null_mut();
    let result = unsafe { SHGetKnownFolderPath(id, 0, ptr::null_mut(), &mut raw) };
    if result != 0 || raw.is_null() {
        if !raw.is_null() {
            unsafe {
                CoTaskMemFree(raw.cast());
            }
        }
        return Err(denied());
    }
    let path = (|| {
        let mut length = 0;
        while length < 32768 && unsafe { *raw.add(length) } != 0 {
            length += 1;
        }
        if length == 0 || length == 32768 {
            return Err(denied());
        }
        let path = PathBuf::from(std::ffi::OsString::from_wide(unsafe {
            std::slice::from_raw_parts(raw, length)
        }));
        if !path.is_absolute() {
            return Err(denied());
        }
        use std::os::windows::fs::MetadataExt;
        for entry in path.ancestors() {
            if entry.as_os_str().is_empty() {
                break;
            }
            if std::fs::symlink_metadata(entry)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT
                != 0
            {
                return Err(denied());
            }
        }
        Ok(path)
    })();
    unsafe {
        CoTaskMemFree(raw.cast());
    }
    path
}
