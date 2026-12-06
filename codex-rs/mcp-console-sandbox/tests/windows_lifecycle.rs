#![cfg(windows)]

#[path = "windows_mxc_support/mod.rs"]
mod mxc_support;

use anyhow::Context;
use anyhow::Result;
use codex_utils_cargo_bin::cargo_bin;
use pretty_assertions::assert_eq;
use serde_json::Value;
use serde_json::json;
use std::io::BufRead;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::FromRawHandle;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::process::Child;
use std::process::Command;
use std::process::Stdio;
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
use windows_sys::Win32::System::Threading::OpenProcess;
use windows_sys::Win32::System::Threading::PROCESS_SYNCHRONIZE;
use windows_sys::Win32::System::Threading::PROCESS_TERMINATE;
use windows_sys::Win32::System::Threading::TerminateProcess;
use windows_sys::Win32::System::Threading::WaitForSingleObject;

fn configuration(root: &Path) -> Value {
    json!({
        "extends": ":read-only", "network": "enabled",
        "lifecycle": {"private_tmp": {"parent": root, "environment": ["TMPDIR"]}},
    })
}

fn runner(root: &Path, operation: &str) -> Result<Command> {
    let mut command = Command::new(cargo_bin("mcp-console-sandbox")?);
    command
        .current_dir(root)
        .env("CONSOLE_POLICY", configuration(root).to_string())
        .args(["--config-env", "CONSOLE_POLICY", "--"])
        .arg(cargo_bin("mcp-console-sandbox-fixture")?)
        .arg(operation)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(command)
}

struct Process(OwnedHandle);

impl Process {
    fn open(pid: u32) -> Result<Self> {
        let handle = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_TERMINATE,
                /*binherithandle*/ 0,
                pid,
            )
        };
        anyhow::ensure!(
            !handle.is_null(),
            "open fixture {pid}: {}",
            std::io::Error::last_os_error()
        );
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    fn wait(&self) {
        assert_eq!(
            unsafe {
                WaitForSingleObject(self.0.as_raw_handle(), /*dwmilliseconds*/ 10_000)
            },
            WAIT_OBJECT_0,
            "fixture process survived retirement"
        );
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        unsafe {
            TerminateProcess(self.0.as_raw_handle(), /*uexitcode*/ 1);
            WaitForSingleObject(self.0.as_raw_handle(), /*dwmilliseconds*/ 5_000);
        }
    }
}

fn ready(child: &mut Child) -> Result<Value> {
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.as_mut().context("fixture stdout")?)
        .read_line(&mut line)?;
    serde_json::from_str(&line).context("fixture readiness")
}

struct ImageMapping(windows_sys::Win32::Foundation::HMODULE);

impl ImageMapping {
    fn load(temporary: &Path) -> Result<Self> {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn LoadLibraryExW(
                filename: *const u16,
                file: windows_sys::Win32::Foundation::HANDLE,
                flags: u32,
            ) -> windows_sys::Win32::Foundation::HMODULE;
        }
        let source = Path::new(&std::env::var_os("SystemRoot").context("SystemRoot")?)
            .join("System32")
            .join("version.dll");
        let target = temporary.join("held-image.dll");
        std::fs::copy(source, &target)?;
        let name: Vec<_> = target.as_os_str().encode_wide().chain(Some(0)).collect();
        // Map an image without running its initialization code. The observer
        // is outside the retired Job, like a host scanner retaining an image.
        let module = unsafe {
            LoadLibraryExW(
                name.as_ptr(),
                /*file*/ std::ptr::null_mut(),
                /*flags*/ 1,
            )
        };
        anyhow::ensure!(
            !module.is_null(),
            "map private image: {}",
            std::io::Error::last_os_error()
        );
        Ok(Self(module))
    }
}

impl Drop for ImageMapping {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn FreeLibrary(module: windows_sys::Win32::Foundation::HMODULE) -> i32;
        }
        unsafe {
            FreeLibrary(self.0);
        }
    }
}

struct DeniedListing<'a>(&'a Path);

impl<'a> DeniedListing<'a> {
    fn install(path: &'a Path) -> Result<Self> {
        let output = Command::new("icacls.exe")
            .arg(path)
            .args(["/deny", "*S-1-1-0:(RD)"])
            .output()?;
        anyhow::ensure!(
            output.status.success(),
            "deny directory listing: {output:?}"
        );
        Ok(Self(path))
    }
}

impl Drop for DeniedListing<'_> {
    fn drop(&mut self) {
        let _ = Command::new("icacls.exe")
            .arg(self.0)
            .args(["/remove:d", "*S-1-1-0"])
            .output();
    }
}

#[test]
fn binary_stdin_is_preserved_through_eof() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut child = runner(root.path(), "copy-stdin")?.spawn()?;
    let process = Process::open(child.id())?;
    let input: Vec<u8> = (0..256)
        .cycle()
        .take(512 * 1024)
        .map(|byte| byte as u8)
        .collect();
    let expected = input.clone();
    let mut stdin = child.stdin.take().context("runner stdin")?;
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output()?;
    writer.join().expect("input writer")?;
    process.wait();
    assert_eq!(
        (output.status.code(), output.stdout, output.stderr),
        (Some(0), expected, vec![])
    );
    assert_eq!(std::fs::read_dir(root.path())?.count(), 0);
    Ok(())
}

#[test]
fn read_only_policy_denies_target_writes() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let config = configuration(root.path());
    let forbidden = root.path().join("forbidden");
    let output = runner(root.path(), "probe-write")?
        .env("CONSOLE_POLICY", config.to_string())
        .arg(&forbidden)
        .output()?;
    assert_eq!(
        (output.status.code(), output.stdout, output.stderr),
        (Some(0), b"write denied\n".to_vec(), vec![])
    );
    assert!(!forbidden.exists());
    Ok(())
}

#[tokio::test]
async fn confirmed_helper_spawn_failure_removes_private_storage() -> Result<()> {
    use windows_sys::Win32::System::JobObjects::*;
    if !mxc_support::available()? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut config = configuration(root.path());
    config["permission_ceiling"] = json!({"filesystem": {"deny": [root.path().join("unused")]}});
    let mut command = runner(root.path(), "tree")?;
    command.env("CONSOLE_POLICY", config.to_string());

    // The runner can start, but a one-process Job cannot admit its helper.
    let job = codex_utils_pty::JobObject::create_without_breakaway()?;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    anyhow::ensure!(
        unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                std::mem::size_of_val(&limits) as u32,
            )
        } != 0,
        "set fixture process limit: {}",
        std::io::Error::last_os_error()
    );
    let output = job
        .spawn_contained(&mut command.into())?
        .wait_with_output()
        .await?;
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(std::fs::read_dir(root.path())?.count(), 0, "{output:?}");
    assert!(String::from_utf8(output.stderr)?.contains("spawn Windows MXC helper"));
    Ok(())
}

#[test]
fn root_exit_retires_descendants_before_removing_storage() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let config = configuration(root.path());
    let mut child = runner(root.path(), "tree")?
        .env("CONSOLE_POLICY", config.to_string())
        .spawn()?;
    let process = Process::open(child.id())?;
    let receipt = ready(&mut child)?;
    let descendant =
        Process::open(receipt["descendant"].as_u64().context("descendant pid")? as u32)?;
    let temporary = Path::new(receipt["temporary"].as_str().context("private storage")?);
    assert!(temporary.join("held-by-descendant").exists());
    child
        .stdin
        .as_mut()
        .context("runner stdin")?
        .write_all(b"x")?;
    process.wait();
    descendant.wait();
    let output = child.wait_with_output()?;
    assert_eq!(
        (output.status.code(), output.stdout, output.stderr),
        (Some(42), vec![], vec![])
    );
    assert!(!temporary.exists());
    assert_eq!(std::fs::read_dir(root.path())?.count(), 0);
    Ok(())
}

#[test]
fn private_storage_waits_for_a_transient_sharing_violation() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut child = runner(root.path(), "tree")?.spawn()?;
    let process = Process::open(child.id())?;
    let receipt = ready(&mut child)?;
    let descendant =
        Process::open(receipt["descendant"].as_u64().context("descendant pid")? as u32)?;
    let temporary = Path::new(receipt["temporary"].as_str().context("private storage")?);
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(temporary.join("held-by-descendant"))?;
    child
        .stdin
        .as_mut()
        .context("runner stdin")?
        .write_all(b"x")?;
    descendant.wait();
    assert_eq!(
        unsafe {
            WaitForSingleObject(process.0.as_raw_handle(), /*dwmilliseconds*/ 1_000)
        },
        WAIT_TIMEOUT,
        "cleanup completed before the sharing violation was released"
    );
    drop(held);
    process.wait();
    let output = child.wait_with_output()?;
    assert_eq!(
        (output.status.code(), output.stdout, output.stderr),
        (Some(42), vec![], vec![])
    );
    assert!(!temporary.exists());
    Ok(())
}

#[test]
fn persistent_storage_sharing_violation_withholds_success() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut child = runner(root.path(), "tree")?.spawn()?;
    let process = Process::open(child.id())?;
    let receipt = ready(&mut child)?;
    let descendant =
        Process::open(receipt["descendant"].as_u64().context("descendant pid")? as u32)?;
    let temporary = Path::new(receipt["temporary"].as_str().context("private storage")?);
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(temporary.join("held-by-descendant"))?;
    child
        .stdin
        .as_mut()
        .context("runner stdin")?
        .write_all(b"x")?;
    process.wait();
    descendant.wait();
    let output = child.wait_with_output()?;
    assert_eq!((output.status.code(), output.stdout), (Some(1), vec![]));
    let error = String::from_utf8(output.stderr)?;
    assert!(
        error.contains("remove retired Windows private storage"),
        "{error}"
    );
    assert!(error.contains("os error 32"), "{error}");
    assert!(temporary.join("held-by-descendant").is_file());
    drop(held);
    Ok(())
}

#[test]
fn private_storage_waits_for_a_transient_image_mapping() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut child = runner(root.path(), "tree")?.spawn()?;
    let process = Process::open(child.id())?;
    let receipt = ready(&mut child)?;
    let descendant =
        Process::open(receipt["descendant"].as_u64().context("descendant pid")? as u32)?;
    let temporary = Path::new(receipt["temporary"].as_str().context("private storage")?);
    let mapping = ImageMapping::load(temporary)?;
    child
        .stdin
        .as_mut()
        .context("runner stdin")?
        .write_all(b"x")?;
    descendant.wait();
    assert_eq!(
        unsafe {
            WaitForSingleObject(process.0.as_raw_handle(), /*dwmilliseconds*/ 1_000)
        },
        WAIT_TIMEOUT,
        "cleanup completed before the image mapping was released"
    );
    drop(mapping);
    process.wait();
    let output = child.wait_with_output()?;
    assert_eq!(
        (output.status.code(), output.stdout, output.stderr),
        (Some(42), vec![], vec![])
    );
    assert!(!temporary.exists());
    Ok(())
}

#[test]
fn persistent_storage_image_mapping_withholds_success() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut child = runner(root.path(), "tree")?.spawn()?;
    let process = Process::open(child.id())?;
    let receipt = ready(&mut child)?;
    let descendant =
        Process::open(receipt["descendant"].as_u64().context("descendant pid")? as u32)?;
    let temporary = Path::new(receipt["temporary"].as_str().context("private storage")?);
    let mapping = ImageMapping::load(temporary)?;
    child
        .stdin
        .as_mut()
        .context("runner stdin")?
        .write_all(b"x")?;
    descendant.wait();
    assert_eq!(
        unsafe {
            WaitForSingleObject(process.0.as_raw_handle(), /*dwmilliseconds*/ 1_000)
        },
        WAIT_TIMEOUT,
        "image mapping was treated as a permanent permission failure"
    );
    process.wait();
    let output = child.wait_with_output()?;
    assert_eq!((output.status.code(), output.stdout), (Some(1), vec![]));
    let error = String::from_utf8(output.stderr)?;
    assert!(
        error.contains("remove retired Windows private storage"),
        "{error}"
    );
    assert!(error.contains("os error 5"), "{error}");
    assert!(temporary.join("held-image.dll").is_file());
    drop(mapping);
    Ok(())
}

#[test]
fn private_storage_permission_failure_is_not_retried() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut child = runner(root.path(), "tree")?.spawn()?;
    let process = Process::open(child.id())?;
    let receipt = ready(&mut child)?;
    let descendant =
        Process::open(receipt["descendant"].as_u64().context("descendant pid")? as u32)?;
    let temporary = Path::new(receipt["temporary"].as_str().context("private storage")?);
    let denial = DeniedListing::install(temporary)?;
    child
        .stdin
        .as_mut()
        .context("runner stdin")?
        .write_all(b"x")?;
    descendant.wait();
    assert_eq!(
        unsafe {
            WaitForSingleObject(process.0.as_raw_handle(), /*dwmilliseconds*/ 1_000)
        },
        WAIT_OBJECT_0,
        "a real permission failure entered the transient-mapping retry loop"
    );
    let output = child.wait_with_output()?;
    drop(denial);
    assert_eq!((output.status.code(), output.stdout), (Some(1), vec![]));
    let error = String::from_utf8(output.stderr)?;
    assert!(
        error.contains("remove retired Windows private storage"),
        "{error}"
    );
    assert!(error.contains("os error 5"), "{error}");
    assert!(temporary.is_dir());
    Ok(())
}

#[test]
fn private_storage_unlinks_readonly_hardlinks_and_junctions() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let outside = tempfile::tempdir()?;
    let protected = outside.path().join("protected");
    std::fs::write(&protected, b"outside storage")?;
    let mut child = runner(root.path(), "tree")?.spawn()?;
    let process = Process::open(child.id())?;
    let receipt = ready(&mut child)?;
    let temporary = Path::new(receipt["temporary"].as_str().context("private storage")?);
    std::fs::hard_link(&protected, temporary.join("readonly-link"))?;
    let junction = Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(temporary.join("junction"))
        .arg(outside.path())
        .output()?;
    anyhow::ensure!(junction.status.success(), "create junction: {junction:?}");
    let original = std::fs::metadata(&protected)?.permissions();
    let mut readonly = original.clone();
    readonly.set_readonly(true);
    std::fs::set_permissions(&protected, readonly)?;
    child
        .stdin
        .as_mut()
        .context("runner stdin")?
        .write_all(b"x")?;
    process.wait();
    let output = child.wait_with_output()?;
    let unchanged = (
        std::fs::read(&protected)?,
        std::fs::metadata(&protected)?.permissions().readonly(),
    );
    std::fs::set_permissions(&protected, original)?;
    assert_eq!(
        (output.status.code(), output.stdout, output.stderr),
        (Some(42), vec![], vec![])
    );
    assert_eq!(unchanged, (b"outside storage".to_vec(), true));
    assert!(!temporary.exists());
    Ok(())
}

#[test]
fn direct_caller_death_retires_workload_and_storage() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let config = configuration(root.path());
    let mut owner = Command::new(cargo_bin("mcp-console-sandbox-fixture")?)
        .arg("owner")
        .arg(cargo_bin("mcp-console-sandbox")?)
        .current_dir(root.path())
        .env("CONSOLE_POLICY", config.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let owner_process = Process::open(owner.id())?;
    let receipt = ready(&mut owner)?;
    let temporary = Path::new(receipt["temporary"].as_str().context("private storage")?);
    let processes = ["runner", "root", "descendant"]
        .map(|name| Process::open(receipt[name].as_u64().context("fixture pid")? as u32));
    let [runner, target, descendant] = processes;
    let (runner, target, descendant) = (runner?, target?, descendant?);
    owner.kill()?;
    owner_process.wait();
    runner.wait();
    target.wait();
    descendant.wait();
    let output = owner.wait_with_output()?;
    assert_eq!(output.stderr, Vec::<u8>::new());
    assert!(!temporary.exists());
    assert_eq!(std::fs::read_dir(root.path())?.count(), 0);
    Ok(())
}

#[test]
fn runner_loss_retires_descendants_and_retains_storage() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut child = runner(root.path(), "tree-hold")?.spawn()?;
    let process = Process::open(child.id())?;
    let receipt = ready(&mut child)?;
    let target = Process::open(receipt["root"].as_u64().context("root pid")? as u32)?;
    let descendant =
        Process::open(receipt["descendant"].as_u64().context("descendant pid")? as u32)?;
    child.kill()?;
    process.wait();
    target.wait();
    descendant.wait();
    child.wait()?;
    assert!(Path::new(receipt["temporary"].as_str().context("private storage")?).is_dir());
    Ok(())
}
