//! Process-lifetime continuity fence for the one-shot SCM owner.
//! Suspend/resume or a BFE state transition revokes the scope permanently.
//! Keep callback context valid even during shutdown or registration failure.
use super::denied;
use std::{
    ffi::c_void,
    io, ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        OnceLock,
    },
};

use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
    SubscribeServiceChangeNotifications, PSC_NOTIFICATION_REGISTRATION, SC_EVENT_STATUS_CHANGE,
    SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_STATUS_PROCESS,
};

// powerbase.h / powrprof.h: Windows 8+, DEVICE_NOTIFY_CALLBACK.
// The explicit ABI avoids pulling in unrelated desktop UI APIs.
const DEVICE_NOTIFY_CALLBACK: u32 = 2;

#[repr(C)]
struct SubscribeParameters {
    callback: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) -> u32,
    context: *mut c_void,
}

#[link(name = "PowrProf")]
unsafe extern "system" {
    fn PowerRegisterSuspendResumeNotification(
        flags: u32,
        recipient: *mut c_void,
        registration: *mut *mut c_void,
    ) -> u32;
}

#[derive(Default)]
struct Fence {
    invalid: AtomicBool,
}
impl Fence {
    fn invalidate(&self) {
        self.invalid.store(true, Ordering::Release);
    }

    fn live(&self) -> bool {
        !self.invalid.load(Ordering::Acquire)
    }
}

static FENCE: Fence = Fence {
    invalid: AtomicBool::new(false),
};
static SUBSCRIBED: OnceLock<bool> = OnceLock::new();
// The SCM handle is retained for process lifetime. Store its opaque value
// rather than a borrowed pointer; QueryServiceStatusEx is thread-safe.
static BFE: OnceLock<(usize, u32)> = OnceLock::new();

unsafe extern "system" fn transition(_: *mut c_void, _: u32, _: *mut c_void) -> u32 {
    // All events from this registration invalidate the scope. Do not
    // block the OS callback on a WFP transaction or owner mutex.
    FENCE.invalidate();
    0
}

fn subscribe_power() -> bool {
    let params = Box::leak(Box::new(SubscribeParameters {
        callback: transition,
        context: ptr::null_mut(),
    }));
    let mut registration = ptr::null_mut();
    // A single subscription is held until process exit, just like the
    // existing network observers. The callback never borrows owner state.
    let status = unsafe {
        PowerRegisterSuspendResumeNotification(
            DEVICE_NOTIFY_CALLBACK,
            (params as *mut SubscribeParameters).cast(),
            &mut registration,
        )
    };
    status == 0 && !registration.is_null()
}

struct Service(SC_HANDLE);
impl Drop for Service {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn running_pid(handle: SC_HANDLE) -> Option<u32> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    let ok = unsafe {
        QueryServiceStatusEx(
            handle,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            std::mem::size_of_val(&status) as u32,
            &mut needed,
        )
    };
    (ok != 0 && status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId != 0)
        .then_some(status.dwProcessId)
}

unsafe extern "system" fn bfe_changed(_: u32, _: *const c_void) {
    // Any change (including an unknown notification mask) is uncertainty.
    // Never attempt SCM or WFP RPC from an OS notification callback.
    FENCE.invalidate();
}

fn subscribe_bfe() -> bool {
    let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return false;
    }
    let manager = Service(manager);
    let name = [b'B' as u16, b'F' as u16, b'E' as u16, 0];
    let handle = unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS) };
    if handle.is_null() {
        return false;
    }
    let service = Service(handle);
    let Some(before) = running_pid(service.0) else {
        return false;
    };
    let mut subscription: PSC_NOTIFICATION_REGISTRATION = 0;
    let status = unsafe {
        SubscribeServiceChangeNotifications(
            service.0,
            SC_EVENT_STATUS_CHANGE,
            Some(bfe_changed),
            ptr::null(),
            &mut subscription,
        )
    };
    if status != 0 || subscription == 0 {
        return false;
    }
    let stable = running_pid(service.0) == Some(before) && FENCE.live();
    let published = stable && BFE.set((service.0 as usize, before)).is_ok();
    // The one-shot service keeps this subscription and handle until exit.
    // Even an event during arming makes the owner ineligible for admission.
    std::mem::forget(service);
    published
}

fn subscribe() -> bool {
    subscribe_power() && subscribe_bfe()
}

pub(super) fn arm() -> io::Result<()> {
    if *SUBSCRIBED.get_or_init(subscribe) && FENCE.live() {
        Ok(())
    } else {
        Err(denied())
    }
}

pub(super) fn live() -> bool {
    if SUBSCRIBED.get() != Some(&true) || !FENCE.live() {
        return false;
    }
    // Close the notification-delivery window: an unavailable SCM read or
    // a different BFE process invalidates this one-shot owner permanently.
    if !BFE
        .get()
        .is_some_and(|&(handle, pid)| running_pid(handle as SC_HANDLE) == Some(pid))
    {
        FENCE.invalidate();
    }
    FENCE.live()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn suspend_resume_is_a_permanent_revocation_not_a_toggle() {
        let fence = Fence::default();
        assert!(fence.live());
        fence.invalidate(); // suspend
        assert!(!fence.live());
        fence.invalidate(); // automatic resume
        fence.invalidate(); // interactive resume
        fence.invalidate(); // BFE stop/restart or unknown notification
        assert!(!fence.live());
    }
    #[test]
    fn native_observers_can_register_without_changing_machine_state() {
        arm().unwrap();
        assert!(live());
    }
    #[test]
    fn concurrent_observation_cannot_restore_revoked_scope() {
        let fence = Fence::default();
        std::thread::scope(|scope| {
            scope.spawn(|| fence.invalidate()).join().unwrap();
            scope.spawn(|| assert!(!fence.live())).join().unwrap();
        });
        assert!(!fence.live());
    }
}
