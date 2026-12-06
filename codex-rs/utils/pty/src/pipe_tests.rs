use super::*;
use pretty_assertions::assert_eq;
use std::process::Stdio;
use std::time::Duration;

#[tokio::test]
async fn supervised_job_rejects_unsafe_flags_before_spawn() -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    use winapi::um::jobapi2::SetInformationJobObject;
    use winapi::um::winnt::*;
    let root = tempfile::tempdir()?;
    for flags in [
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
        0,
    ] {
        let job = Arc::new(crate::JobObject::create()?);
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = flags;
        assert_ne!(
            unsafe {
                SetInformationJobObject(
                    job.as_raw_handle().cast(),
                    JobObjectExtendedLimitInformation,
                    (&mut limits as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of_val(&limits) as u32,
                )
            },
            0
        );
        let result = spawn_process_in_job(
            "cmd.exe",
            &["/d".into(), "/c".into(), "echo escaped>marker".into()],
            root.path(),
            &std::env::vars().collect(),
            job,
        )
        .await;
        assert_eq!(
            result.unwrap_err().to_string(),
            "supervised Windows Job must disable breakaway and kill all members on close"
        );
        assert!(!root.path().join("marker").exists());
    }
    Ok(())
}

#[tokio::test]
async fn supervised_job_retires_members_and_preserves_receipt_presence() -> Result<()> {
    let root = tempfile::tempdir()?;
    let env = std::env::vars().collect();
    for observation_failure in [false, true] {
        let mut job = crate::JobObject::create_without_breakaway()?;
        let pin = root.path().join("held-by-supervisor");
        if observation_failure {
            // A prior completion-port association makes retirement observation fail.
            crate::retire_job(&job)?;
        } else {
            use std::os::windows::fs::OpenOptionsExt;
            let handle = std::fs::File::options()
                .create(true)
                .write(true)
                .truncate(true)
                .share_mode(0)
                .open(&pin)?;
            job.retain_filesystem_pins(vec![handle.into()])?;
        }
        let job = Arc::new(job);
        let mut command = tokio::process::Command::new("cmd.exe");
        command
            .args(["/d", "/c", "set /p held="])
            .stdin(Stdio::piped());
        let mut held = job.spawn_contained(&mut command)?;
        let _stdin = held.stdin.take();
        if !observation_failure {
            assert_eq!(
                std::fs::File::open(&pin).unwrap_err().raw_os_error(),
                Some(32)
            );
        }
        let spawned = spawn_process_in_job(
            "cmd.exe",
            &["/d".into(), "/c".into(), "exit 125".into()],
            root.path(),
            &env,
            Arc::clone(&job),
        )
        .await?;
        let receipt = tokio::time::timeout(Duration::from_secs(/*secs*/ 5), spawned.exit_rx)
            .await?
            .ok();
        let expected = (!observation_failure).then_some(/*t*/ 125);
        assert_eq!((receipt, spawned.session.exit_code()), (expected, expected));
        // Retained Job/session handles prevent kill-on-last-close from hiding leaks.
        assert!(
            !tokio::time::timeout(Duration::from_secs(/*secs*/ 2), held.wait())
                .await??
                .success()
        );
        let repeated = spawn_process_in_job(
            "cmd.exe",
            &["/d".into(), "/c".into(), "echo escaped>marker".into()],
            root.path(),
            &env,
            job,
        )
        .await;
        assert_eq!(
            repeated.unwrap_err().to_string(),
            "a supervised Windows Job can only launch one workload"
        );
        assert!(!root.path().join("marker").exists());
        drop(spawned.session);
        if !observation_failure {
            std::fs::File::open(&pin)?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn late_job_retirement_preserves_its_empty_receipt() -> Result<()> {
    use std::io::BufRead;
    use std::io::Write;
    const CHILD: &str = "PTY_TEST_PASSIVE_JOB_OBSERVER";
    if std::env::var_os(CHILD).is_some() {
        // An ordinary Job preserving its children lets this fixture observe a
        // voluntary exit without racing Windows' forced process termination.
        let mut job = crate::JobObject::create()?;
        job.preserve_descendants()?;
        job.retain_filesystem_pins(vec![tempfile::tempfile()?.into()])?;
        let mut command = tokio::process::Command::new("cmd.exe");
        command
            .args(["/d", "/q", "/c", "set /p finish="])
            .stdin(Stdio::inherit())
            .stdout(Stdio::null());
        let mut child = job.spawn_contained(&mut command)?;
        let receipt = crate::retire_job(&job);
        let status = child.wait().await?.code();
        assert_eq!(status, Some(0));
        std::process::exit(receipt?.exit_code(status));
    }

    let mut observer = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "pipe::tests::late_job_retirement_preserves_its_empty_receipt",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stderr = std::io::BufReader::new(observer.stderr.take().unwrap());
    let mut deadline = String::new();
    stderr.read_line(&mut deadline)?;
    let mut input = observer.stdin.take().unwrap();
    writeln!(input, "done")?;
    drop(input);
    let output = observer.wait_with_output()?;
    assert_eq!(
        deadline.trim_end(),
        "Windows Job retirement was not confirmed within five seconds; retaining filesystem permission ceiling pins until the Job is empty"
    );
    assert_eq!(
        output.status.code(),
        Some(125),
        "{:?}",
        stderr.lines().collect::<std::io::Result<Vec<_>>>()?
    );
    Ok(())
}

#[test]
fn process_fallback_interrupt_terminates_root() -> anyhow::Result<()> {
    let mut child = std::process::Command::new("ping.exe")
        .args(["-n", "60", "127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut terminator = PipeChildTerminator {
        windows: WindowsChildTerminator::Process(child.id()),
    };

    terminator.signal(ProcessSignal::Interrupt)?;

    assert!(!child.wait()?.success());
    Ok(())
}
