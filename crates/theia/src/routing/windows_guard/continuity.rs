//! Process-lifetime continuity fence for the one-shot SCM owner.
//! Suspend/resume or a BFE state transition revokes the scope permanently.
//! Keep callback context valid even during shutdown or registration failure.
use super::denied;
use std::{
    ffi::c_void,
    io, ptr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, OnceLock,
    },
    thread,
    time::Duration,
};

use windows_sys::Win32::System::{
    Services::{
        CloseServiceHandle, NotifyServiceStatusChangeW, OpenSCManagerW, OpenServiceW,
        QueryServiceStatusEx, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
        SERVICE_NOTIFY_2W, SERVICE_NOTIFY_CONTINUE_PENDING, SERVICE_NOTIFY_DELETE_PENDING,
        SERVICE_NOTIFY_PAUSED, SERVICE_NOTIFY_PAUSE_PENDING, SERVICE_NOTIFY_START_PENDING,
        SERVICE_NOTIFY_STATUS_CHANGE, SERVICE_NOTIFY_STOPPED, SERVICE_NOTIFY_STOP_PENDING,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
    },
    Threading::SleepEx,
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

// A single first-cause record, atomically published with revocation. Never
// perform logging or SCM RPC in the native notification callbacks.
#[derive(Clone, Copy)]
#[repr(u32)]
enum Cause {
    PowerEvent = 1,
    BfeNotification = 2,
    BfeReadback = 3,
    ObserverFailure = 4,
}

#[derive(Default)]
struct Fence {
    invalid: AtomicU64,
}
impl Fence {
    fn invalidate(&self, cause: Cause, code: u32) {
        let reason = ((cause as u64) << 32) | u64::from(code);
        let _ = self
            .invalid
            .compare_exchange(0, reason, Ordering::AcqRel, Ordering::Acquire);
    }

    fn live(&self) -> bool {
        self.invalid.load(Ordering::Acquire) == 0
    }

    fn reason(&self) -> u64 {
        self.invalid.load(Ordering::Acquire)
    }
}

static FENCE: Fence = Fence {
    invalid: AtomicU64::new(0),
};
static REPORTED: AtomicBool = AtomicBool::new(false);

fn report_revocation() {
    let reason = FENCE.reason();
    if reason == 0 || REPORTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let stage = match reason >> 32 {
        1 => "power_event",
        2 => "bfe_notification",
        3 => "bfe_readback",
        _ => "observer_failure",
    };
    crate::diag!(
        Warn,
        "tun_owner",
        "continuity_revoked",
        "stage" = crate::diagnostics::Value::Label(stage),
        "os_code" = crate::diagnostics::Value::Count(reason & 0xffff_ffff)
    );
}
static SUBSCRIBED: OnceLock<bool> = OnceLock::new();
// The SCM handle is retained for process lifetime. Store its opaque value
// rather than a borrowed pointer; QueryServiceStatusEx is thread-safe.
static BFE: OnceLock<(usize, u32)> = OnceLock::new();

unsafe extern "system" fn transition(_: *mut c_void, event: u32, _: *mut c_void) -> u32 {
    // All events from this registration invalidate the scope. Do not
    // block the OS callback on a WFP transaction or owner mutex.
    FENCE.invalidate(Cause::PowerEvent, event);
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
    let ready = status == 0 && !registration.is_null();
    if !ready {
        FENCE.invalidate(Cause::ObserverFailure, status);
    }
    ready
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

// NotifyServiceStatusChangeW queues an immediate notification if the current
// state already matches the requested mask. Subscribe only to loss of the
// known RUNNING state, never to a baseline RUNNING notification. A genuine
// restart necessarily enters a non-running state; any delivered notification
// (including a failed/ambiguous delivery) revokes this one-shot owner.
const BFE_LOSS_MASK: u32 = SERVICE_NOTIFY_STOPPED
    | SERVICE_NOTIFY_START_PENDING
    | SERVICE_NOTIFY_STOP_PENDING
    | SERVICE_NOTIFY_PAUSED
    | SERVICE_NOTIFY_PAUSE_PENDING
    | SERVICE_NOTIFY_CONTINUE_PENDING
    | SERVICE_NOTIFY_DELETE_PENDING;

unsafe extern "system" fn bfe_changed(parameter: *const c_void) {
    // The APC receives the SERVICE_NOTIFY buffer allocated for this request.
    // It is retained for process lifetime and never reused.
    let code = unsafe { parameter.cast::<SERVICE_NOTIFY_2W>().as_ref() }.map_or(0, |notice| {
        if notice.dwNotificationStatus == 0 {
            notice.dwNotificationTriggered
        } else {
            notice.dwNotificationStatus
        }
    });
    FENCE.invalidate(Cause::BfeNotification, code);
}

fn bfe_observer(ready: mpsc::SyncSender<bool>) {
    let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        FENCE.invalidate(
            Cause::ObserverFailure,
            io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32,
        );
        return;
    }
    let manager = Service(manager);
    let name = [b'B' as u16, b'F' as u16, b'E' as u16, 0];
    let handle = unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS) };
    if handle.is_null() {
        FENCE.invalidate(
            Cause::ObserverFailure,
            io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32,
        );
        return;
    }
    let service = Service(handle);
    let Some(before) = running_pid(service.0) else {
        FENCE.invalidate(Cause::BfeReadback, 0);
        return;
    };
    let notice = Box::leak(Box::new(SERVICE_NOTIFY_2W {
        dwVersion: SERVICE_NOTIFY_STATUS_CHANGE,
        pfnNotifyCallback: Some(bfe_changed),
        ..Default::default()
    }));
    let status = unsafe { NotifyServiceStatusChangeW(service.0, BFE_LOSS_MASK, notice) };
    if status != 0 {
        FENCE.invalidate(Cause::ObserverFailure, status);
        return;
    }
    // Deliver any notification already queued during registration before
    // publishing the observer. The registering thread must remain alertable.
    unsafe { SleepEx(0, 1) };
    if running_pid(service.0) != Some(before) {
        FENCE.invalidate(Cause::BfeReadback, 0);
    }
    unsafe { SleepEx(0, 1) };
    if !FENCE.live() || BFE.set((service.0 as usize, before)).is_err() {
        FENCE.invalidate(Cause::ObserverFailure, 0);
        return;
    }
    // The readback handle must never close concurrently with live(). Keep
    // the one-shot observer and its APC storage valid until process exit.
    std::mem::forget(service);
    if ready.send(true).is_err() {
        FENCE.invalidate(Cause::ObserverFailure, 0);
        return;
    }
    while FENCE.live() {
        unsafe { SleepEx(1000, 1) };
    }
}

fn subscribe_bfe() -> bool {
    let (ready, result) = mpsc::sync_channel(1);
    let started = thread::Builder::new()
        .name("theia-bfe-observer".into())
        .spawn(move || bfe_observer(ready));
    if started.is_err() || result.recv_timeout(Duration::from_secs(5)) != Ok(true) {
        FENCE.invalidate(Cause::ObserverFailure, 0);
        return false;
    }
    FENCE.live()
}

fn subscribe() -> bool {
    subscribe_power() && subscribe_bfe()
}

pub(super) fn arm() -> io::Result<()> {
    if *SUBSCRIBED.get_or_init(subscribe) && FENCE.live() {
        Ok(())
    } else {
        report_revocation();
        Err(denied())
    }
}

pub(super) fn live() -> bool {
    if SUBSCRIBED.get() != Some(&true) || !FENCE.live() {
        report_revocation();
        return false;
    }
    // Close the notification-delivery window: an unavailable SCM read or
    // a different BFE process invalidates this one-shot owner permanently.
    if !BFE
        .get()
        .is_some_and(|&(handle, pid)| running_pid(handle as SC_HANDLE) == Some(pid))
    {
        FENCE.invalidate(Cause::BfeReadback, 0);
    }
    let live = FENCE.live();
    if !live {
        report_revocation();
    }
    live
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn suspend_resume_is_a_permanent_revocation_not_a_toggle() {
        let fence = Fence::default();
        assert!(fence.live());
        fence.invalidate(Cause::PowerEvent, 4); // suspend
        assert!(!fence.live());
        fence.invalidate(Cause::PowerEvent, 18); // automatic resume
        fence.invalidate(Cause::PowerEvent, 7); // interactive resume
        fence.invalidate(Cause::BfeNotification, SERVICE_NOTIFY_STOPPED); // BFE stop/restart
        assert!(!fence.live());
    }
    #[test]
    fn native_observers_can_register_without_changing_machine_state() {
        arm().unwrap();
        // Catch deferred initial notifications, not just synchronous arm().
        for _ in 0..10 {
            thread::sleep(Duration::from_millis(25));
            assert!(live());
        }
    }

    #[test]
    fn loss_subscription_never_requests_baseline_running() {
        use windows_sys::Win32::System::Services::SERVICE_NOTIFY_RUNNING;
        assert_eq!(BFE_LOSS_MASK & SERVICE_NOTIFY_RUNNING, 0);
        assert_eq!(
            BFE_LOSS_MASK & SERVICE_NOTIFY_STOPPED,
            SERVICE_NOTIFY_STOPPED
        );
        assert_eq!(
            BFE_LOSS_MASK & SERVICE_NOTIFY_STOP_PENDING,
            SERVICE_NOTIFY_STOP_PENDING
        );
        assert_eq!(
            BFE_LOSS_MASK & SERVICE_NOTIFY_START_PENDING,
            SERVICE_NOTIFY_START_PENDING
        );
    }

    #[test]
    fn first_revocation_cause_is_retained() {
        let fence = Fence::default();
        fence.invalidate(Cause::BfeNotification, SERVICE_NOTIFY_STOPPED);
        fence.invalidate(Cause::PowerEvent, 18);
        assert_eq!(
            fence.reason(),
            ((Cause::BfeNotification as u64) << 32) | u64::from(SERVICE_NOTIFY_STOPPED)
        );
        assert!(!fence.live());
    }
    #[test]
    fn concurrent_observation_cannot_restore_revoked_scope() {
        let fence = Fence::default();
        std::thread::scope(|scope| {
            scope
                .spawn(|| fence.invalidate(Cause::BfeReadback, 0))
                .join()
                .unwrap();
            scope.spawn(|| assert!(!fence.live())).join().unwrap();
        });
        assert!(!fence.live());
    }
}
