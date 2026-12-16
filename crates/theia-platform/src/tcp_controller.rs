//! Per-socket native TCP congestion selection and readback.
//! No global OS changes or ownership of carrier admission.
use std::io;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Network,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Unavailable,
}

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Self::Network
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Controller {
    #[cfg(target_os = "linux")]
    Bbr,
    #[cfg(target_os = "linux")]
    Cubic,
    #[cfg(not(target_os = "linux"))]
    OsManaged,
}

impl Controller {
    pub fn label(self) -> &'static str {
        match self {
            #[cfg(target_os = "linux")]
            Self::Bbr => "bbr",
            #[cfg(target_os = "linux")]
            Self::Cubic => "cubic",
            #[cfg(not(target_os = "linux"))]
            Self::OsManaged => "os_managed_unverified",
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{Controller, Error};
    use std::os::fd::AsRawFd;

    fn set(socket: &impl AsRawFd, name: &[u8]) -> Result<(), Error> {
        // SAFETY: caller holds a live fd; name is a valid buffer.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                name.as_ptr().cast(),
                name.len() as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    pub fn select(socket: &impl AsRawFd) -> Result<Controller, Error> {
        if set(socket, b"bbr\0").is_ok() && verify(socket) == Ok(Controller::Bbr) {
            return Ok(Controller::Bbr);
        }
        set(socket, b"cubic\0")?;
        if verify(socket) == Ok(Controller::Cubic) {
            Ok(Controller::Cubic)
        } else {
            Err(Error::Unavailable)
        }
    }

    pub fn verify(socket: &impl AsRawFd) -> Result<Controller, Error> {
        let mut name = [0u8; 16]; // Linux TCP_CA_NAME_MAX
        let mut len = name.len() as libc::socklen_t;
        // SAFETY: writable buffer and length are valid; fd remains live.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                name.as_mut_ptr().cast(),
                &mut len,
            )
        };
        let len = len as usize;
        if result != 0 || len > name.len() {
            return Err(Error::Unavailable);
        }
        let observed = &name[..len];
        let end = observed.iter().position(|&byte| byte == 0).unwrap_or(len);
        match &observed[..end] {
            b"bbr" => Ok(Controller::Bbr),
            b"cubic" => Ok(Controller::Cubic),
            _ => Err(Error::Unavailable),
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::{Controller, Error};

    // Winsock has no confirmed supported per-socket BBR/CUBIC selector.
    // Keep native TCP operational; CUBIC is the deployment preference,
    // but a custom OS TCP template may choose differently. No global edits.
    pub fn select<T>(_socket: &T) -> Result<Controller, Error> {
        Ok(Controller::OsManaged)
    }

    pub fn verify<T>(_socket: &T) -> Result<Controller, Error> {
        Ok(Controller::OsManaged)
    }
}

pub use platform::{select, verify};
