//! Process-lifetime suspend/resume fence for the one-shot SCM owner.
//! A power transition revokes the scope; resuming never restores it.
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

unsafe extern "system" fn transition(_: *mut c_void, _: u32, _: *mut c_void) -> u32 {
    // All events from this registration invalidate the scope. Do not
    // block the OS callback on a WFP transaction or owner mutex.
    FENCE.invalidate();
    0
}

fn subscribe() -> bool {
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

pub(super) fn arm() -> io::Result<()> {
    if *SUBSCRIBED.get_or_init(subscribe) && FENCE.live() {
        Ok(())
    } else {
        Err(denied())
    }
}

pub(super) fn live() -> bool {
    SUBSCRIBED.get() == Some(&true) && FENCE.live()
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
        assert!(!fence.live());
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
