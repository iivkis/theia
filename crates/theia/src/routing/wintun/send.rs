//! Shared native send operation. Kept independent of adapter construction
//! so the disposable native fixture can exercise it on an actually full ABI
//! session without exposing privileged testing hooks in the production API.
use std::{io, ptr};
use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;

/// # Safety
/// A non-null allocation must point to a writable native packet of the
/// requested length, and submit must consume that exact allocation on the
/// same live session. A null result must leave the native last error intact.
pub(super) unsafe fn try_send_packet(
    frame: &[u8],
    mtu: usize,
    allocate: impl FnOnce(u32) -> *mut u8,
    submit: impl FnOnce(*const u8),
) -> io::Result<bool> {
    if frame.is_empty() || frame.len() > mtu {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let length = u32::try_from(frame.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let packet = allocate(length);
    if packet.is_null() {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) {
            Ok(false)
        } else {
            Err(error)
        };
    }
    unsafe { ptr::copy_nonoverlapping(frame.as_ptr(), packet, frame.len()) };
    submit(packet);
    Ok(true)
}
