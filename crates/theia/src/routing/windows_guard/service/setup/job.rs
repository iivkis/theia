//! Containment for the fixed, private-stdin installer only. No service is
//! started in this job. On interruption the existing pending transaction
//! remains recoverable; never release a machine lease with live job members.
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    process::{Child, ExitStatus},
    ptr, thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

pub(super) struct InstallerJob(OwnedHandle);

impl InstallerJob {
    pub(super) fn new() -> io::Result<Self> {
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self(unsafe { OwnedHandle::from_raw_handle(handle) });
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe {
            SetInformationJobObject(
                job.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&limits) as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    pub(super) fn attach(&self, child: &Child) -> io::Result<()> {
        if unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), child.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn active(&self) -> io::Result<u32> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        if unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                std::mem::size_of_val(&info) as u32,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(info.ActiveProcesses)
    }

    pub(super) fn wait(
        &self,
        child: &mut Child,
        deadline: Instant,
        cancelled: impl Fn() -> bool,
    ) -> io::Result<ExitStatus> {
        let failure = loop {
            if cancelled() {
                break io::ErrorKind::Interrupted.into();
            }
            if Instant::now() >= deadline {
                break io::ErrorKind::TimedOut.into();
            }
            match (self.active(), child.try_wait()) {
                (Ok(0), Ok(Some(status))) => return Ok(status),
                (Err(error), _) | (_, Err(error)) => break error,
                _ => thread::sleep(Duration::from_millis(25)),
            }
        };
        // Terminate only our private job. Keep ownership until Windows
        // confirms zero members, even if kernel cleanup exceeds the deadline.
        // Never reinterpret an uncertain shutdown as a successful install.
        while !matches!(self.active(), Ok(0)) {
            unsafe {
                TerminateJobObject(self.0.as_raw_handle(), 43);
            }
            thread::sleep(Duration::from_millis(25));
        }
        let _ = child.wait();
        Err(failure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        os::windows::process::CommandExt,
        process::{Command, Stdio},
    };
    use windows_sys::Win32::{System::Threading::CREATE_NO_WINDOW, UI::Shell::FOLDERID_System};

    #[test]
    fn deadline_drains_spawned_descendants() {
        let system = crate::windows_mode::known_folder(&FOLDERID_System).unwrap();
        let powershell = system
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        let job = InstallerJob::new().unwrap();
        let mut child = Command::new(powershell)
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                "$ErrorActionPreference='Stop'; $null=[Console]::In.ReadLine(); $s=[Diagnostics.ProcessStartInfo]::new(); $s.FileName=Join-Path $PSHOME 'powershell.exe'; $s.Arguments='-NoLogo -NoProfile -NonInteractive -Command Start-Sleep -Seconds 30'; $s.UseShellExecute=$false; $s.CreateNoWindow=$true; $p=[Diagnostics.Process]::Start($s); $p.WaitForExit()"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn().unwrap();
        job.attach(&child).unwrap();
        child.stdin.take().unwrap().write_all(b"begin\r\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        while job.active().unwrap() < 2 {
            assert!(Instant::now() < deadline, "descendant was not contained");
            assert!(child.try_wait().unwrap().is_none(), "fixture exited early");
            thread::sleep(Duration::from_millis(25));
        }
        let result = job.wait(
            &mut child,
            Instant::now() + Duration::from_millis(200),
            || false,
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(job.active().unwrap(), 0);
    }

    #[test]
    fn cancelled_installer_drains_before_return() {
        let system = crate::windows_mode::known_folder(&FOLDERID_System).unwrap();
        let job = InstallerJob::new().unwrap();
        let mut child = Command::new(system.join("cmd.exe"))
            .args(["/d", "/q", "/c", "set /p X= & exit /b 0"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        job.attach(&child).unwrap();
        let result = job.wait(&mut child, Instant::now() + Duration::from_secs(5), || true);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(job.active().unwrap(), 0);
    }

    #[test]
    fn contained_installer_deadline_and_normal_exit() {
        let system = crate::windows_mode::known_folder(&FOLDERID_System).unwrap();
        for timeout in [false, true] {
            let job = InstallerJob::new().unwrap();
            let mut child = Command::new(system.join("cmd.exe"))
                .args(["/d", "/q", "/c", "set /p X= & exit /b 0"])
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            job.attach(&child).unwrap();
            let mut input = child.stdin.take().unwrap();
            if !timeout {
                input.write_all(b"done\r\n").unwrap();
            }
            let result = job.wait(
                &mut child,
                Instant::now()
                    + if timeout {
                        Duration::from_millis(200)
                    } else {
                        Duration::from_secs(5)
                    },
                || false,
            );
            assert_eq!(job.active().unwrap(), 0);
            if timeout {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            } else {
                assert!(result.unwrap().success());
            }
        }
    }
}
