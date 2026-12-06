//! Native Job retirement shared by sandboxed Windows launchers.

use crate::JobObject;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use std::io::Write;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::FromRawHandle;
use std::os::windows::io::OwnedHandle;
use std::time::Duration;
use std::time::Instant;
use winapi::um::handleapi::INVALID_HANDLE_VALUE;
use winapi::um::ioapiset::CreateIoCompletionPort;
use winapi::um::ioapiset::GetQueuedCompletionStatus;
use winapi::um::jobapi2::QueryInformationJobObject;
use winapi::um::jobapi2::SetInformationJobObject;
use winapi::um::winnt::JOBOBJECT_ASSOCIATE_COMPLETION_PORT;
use winapi::um::winnt::JOBOBJECT_BASIC_ACCOUNTING_INFORMATION;
use winapi::um::winnt::JobObjectAssociateCompletionPortInformation;
use winapi::um::winnt::JobObjectBasicAccountingInformation;

#[derive(Debug)]
pub(super) struct GuardedRetirement {
    port: OwnedHandle,
    _pins: Vec<OwnedHandle>,
}

impl JobObject {
    /// Retain filesystem pins outside the workload until every Job member retires.
    /// Arm the completion port before spawning so admission can fail safely.
    pub fn retain_filesystem_pins(&mut self, pins: Vec<OwnedHandle>) -> Result<()> {
        if !pins.is_empty() {
            ensure!(
                self.guarded_retirement.is_none(),
                "Windows Job filesystem pins already registered"
            );
            self.guarded_retirement = Some(GuardedRetirement {
                port: completion_port(self)?,
                _pins: pins,
            });
        }
        Ok(())
    }
}

fn completion_port(job: &JobObject) -> Result<OwnedHandle> {
    let job_handle = job.as_raw_handle();
    let port = unsafe {
        CreateIoCompletionPort(
            INVALID_HANDLE_VALUE,
            std::ptr::null_mut(),
            /*CompletionKey*/ 0,
            /*NumberOfConcurrentThreads*/ 1,
        )
    };
    ensure!(
        !port.is_null(),
        "create Job completion port: {}",
        std::io::Error::last_os_error()
    );
    let port = unsafe { OwnedHandle::from_raw_handle(port as _) };
    let association = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
        CompletionKey: job_handle,
        CompletionPort: port.as_raw_handle() as _,
    };
    ensure!(
        unsafe {
            SetInformationJobObject(
                job_handle as _,
                JobObjectAssociateCompletionPortInformation,
                (&association as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT)
                    .cast_mut()
                    .cast(),
                std::mem::size_of_val(&association) as u32,
            )
        } != 0,
        "associate Job completion port: {}",
        std::io::Error::last_os_error()
    );
    Ok(port)
}

fn active_processes(job: &JobObject) -> Result<u32> {
    let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
    ensure!(
        unsafe {
            QueryInformationJobObject(
                job.as_raw_handle().cast(),
                JobObjectBasicAccountingInformation,
                (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                std::mem::size_of_val(&accounting) as u32,
                std::ptr::null_mut(),
            )
        } != 0,
        "query retired Job: {}",
        std::io::Error::last_os_error()
    );
    Ok(accounting.ActiveProcesses)
}

/// Receipt that Job accounting reached zero even if retirement had already failed.
#[derive(Debug)]
pub struct ConfirmedJobRetirement {
    failure: Option<anyhow::Error>,
}

impl ConfirmedJobRetirement {
    /// A failed retirement or missing command status produces launcher failure.
    pub fn exit_code(self, command_status: Option<i32>) -> i32 {
        if let Some(error) = self.failure {
            log::error!("Windows Job became empty after retirement failed: {error}");
            return 125;
        }
        command_status.unwrap_or(125)
    }
}

/// Terminates the workload. Only an observed empty Job returns a receipt.
pub fn retire_job(job: &JobObject) -> Result<ConfirmedJobRetirement> {
    let guarded = job.guarded_retirement.as_ref();
    let ordinary_port;
    let (port, mut failure) = match guarded {
        Some(guard) => (&guard.port, job.terminate().context("terminate Job").err()),
        None => {
            // Terminate even if arming an ordinary retirement observer failed.
            let port = completion_port(job);
            job.terminate().context("terminate Job")?;
            ordinary_port = port?;
            (&ordinary_port, None)
        }
    };
    let interval = Duration::from_secs(5);
    let deadline = Instant::now() + interval;
    let mut timed_out = false;
    loop {
        match active_processes(job) {
            Ok(0) => return Ok(ConfirmedJobRetirement { failure }),
            Ok(_) => {}
            Err(error) if guarded.is_some() => {
                failure.get_or_insert(error);
            }
            Err(error) => return Err(error),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let wait = if remaining.is_zero() {
            ensure!(
                guarded.is_some(),
                "Job still has active processes after termination"
            );
            if !timed_out {
                timed_out = true;
                let error = failure.get_or_insert_with(|| {
                    anyhow::anyhow!("Windows Job retirement was not confirmed within five seconds")
                });
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "{error}; retaining filesystem permission ceiling pins until the Job is empty"
                );
            }
            interval
        } else {
            remaining
        };
        let (mut message, mut key, mut overlapped) = (0, 0, std::ptr::null_mut());
        // Notifications wake the wait. Only the accounting query releases the pins.
        let received = unsafe {
            GetQueuedCompletionStatus(
                port.as_raw_handle() as _,
                &mut message,
                &mut key,
                &mut overlapped,
                wait.as_millis().max(1) as u32,
            )
        };
        if received == 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(winapi::shared::winerror::WAIT_TIMEOUT as i32) {
                if guarded.is_none() {
                    return Err(error).context("wait for Windows Job retirement");
                }
                failure.get_or_insert_with(|| {
                    anyhow::Error::new(error).context("wait for Windows Job retirement")
                });
                // An unusable port must not spin while these pins are retained.
                std::thread::sleep(wait);
            }
        }
    }
}
