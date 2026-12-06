//! Console's environment transport, backed by Codex's shared Windows launch APIs.

use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use codex_protocol::config_types::WindowsSandboxLevel;
use codex_protocol::models::PermissionProfile;
use codex_protocol::permissions::FileSystemAccessMode;
use codex_protocol::permissions::FileSystemPath;
use codex_protocol::permissions::FileSystemSandboxEntry;
use codex_sandboxing::SandboxCommand;
use codex_sandboxing::SandboxManager;
use codex_sandboxing::SandboxTransformRequest;
use codex_sandboxing::SandboxType;
use codex_utils_absolute_path::AbsolutePathBuf;
use codex_windows_sandbox::environment_transport::environment_key_eq;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::FromRawHandle;
use std::os::windows::io::OwnedHandle;
use std::sync::Arc;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Console::GetStdHandle;
use windows_sys::Win32::System::Console::STD_ERROR_HANDLE;
use windows_sys::Win32::System::Console::STD_INPUT_HANDLE;
use windows_sys::Win32::System::Console::STD_OUTPUT_HANDLE;
use windows_sys::Win32::System::Threading::*;

pub(crate) fn run() -> Result<i32> {
    // This standalone process owns its stdio. Rust spawns inherit every
    // inheritable handle, even when the child's own stdio points at NUL.
    // Background preparation must not retain Console's protocol pipes after
    // the root exits. Explicit target stdio hand-offs create their own copies.
    for selector in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        let handle = unsafe { GetStdHandle(selector) };
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            ensure!(
                unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } != 0,
                "clear standard handle inheritance: {}",
                std::io::Error::last_os_error(),
            );
        }
    }
    let crate::bootstrap::Input::Environment(mut request) = crate::bootstrap::take_input()?;
    request.proxy = request.proxy.filter(|proxy| proxy.enabled);
    ensure!(
        request.proxy.is_none()
            || request.excluded_environment.iter().all(|name| {
                !codex_network_proxy::PROXY_ENV_KEYS
                    .iter()
                    .any(|key| environment_key_eq(name.as_ref(), key))
            }),
        "configuration transport conflicts with managed proxy environment; use a dedicated --config-env name"
    );
    ensure!(
        request.macos_seatbelt_profile_extension.is_none(),
        "macos_seatbelt_profile_extension is supported only on macOS"
    );
    ensure!(
        request.lifecycle.cleanup_timeout_ms.is_none(),
        "cleanup_timeout_ms is not configurable on Windows"
    );
    let (filesystem, network) = crate::profiles::resolve(&request)?;
    request
        .permission_ceiling
        .validate_unused_proxy(network, &mut request.proxy)?;
    request.permission_ceiling.validate_resolved_policy(
        &filesystem,
        network,
        request.proxy.as_ref(),
    )?;
    let workspace = request.workspace.as_ref().unwrap_or(&request.cwd).clone();
    let permissions = PermissionProfile::from_runtime_permissions(&filesystem, network)
        .materialize_project_roots_with_workspace_roots(std::slice::from_ref(&workspace));
    ensure!(
        !matches!(permissions, PermissionProfile::External { .. }),
        "Windows sandbox execution requires MXC; external-sandbox policies are unsupported"
    );
    if let Some(proxy) = &request.proxy {
        crate::windows_proxy::validate(proxy)?;
    }
    ensure!(
        codex_sandboxing::windows_mxc_available(),
        "MXC is unavailable on this executor; update Windows to a build supporting native MXC; see https://t-kalinowski.github.io/mcp-console/WINDOWS.html#native-sandbox"
    );
    let parent = Parent::new(request.lifecycle.parent_pid)?;
    for name in &request.excluded_environment {
        request
            .environment
            .retain(|key, _| !environment_key_eq(key.as_ref(), name));
        // This standalone executable is still single-threaded.
        unsafe {
            std::env::remove_var(name);
        }
    }
    let mut filesystem = permissions.file_system_sandbox_policy();
    let mut storage = request
        .lifecycle
        .private_tmp
        .as_ref()
        .map(|config| -> Result<_> {
            let directory = tempfile::Builder::new()
                .prefix("sandbox-")
                .tempdir_in(config.parent.clone().unwrap_or_else(std::env::temp_dir))?;
            let path = AbsolutePathBuf::try_from(directory.path().join("data"))?;
            std::fs::create_dir(path.as_path())?;
            filesystem.entries.push(FileSystemSandboxEntry {
                path: FileSystemPath::Path {
                    path: path.clone().into(),
                },
                access: FileSystemAccessMode::Write,
                missing_path_behavior: None,
            });
            for name in &config.environment {
                request
                    .environment
                    .retain(|key, _| !environment_key_eq(key.as_ref(), name));
                request
                    .environment
                    .insert(name.clone(), path.to_string_lossy().into_owned());
            }
            Ok(directory)
        })
        .transpose()?;
    crate::windows_target::materialize_tmpdir(&mut filesystem, &request.environment)?;
    let ceiling = request.permission_ceiling.apply_filesystem(
        &mut filesystem,
        &request.cwd,
        &workspace,
        storage.as_ref().map(tempfile::TempDir::path),
    )?;
    let profile = PermissionProfile::from_runtime_permissions(&filesystem, network);
    let mut job = codex_utils_pty::JobObject::create_without_breakaway()?;
    let mut retained_storage = None;
    let mut retirement_confirmed = false;
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let proxy = match request.proxy {
                Some(config) => {
                    Some(crate::windows_proxy::start(config, &job, &mut request.environment).await?)
                }
                None => None,
            };
            let executable = std::env::current_exe()?;
            request.environment.retain(|name, _| {
                !request
                    .excluded_environment
                    .iter()
                    .any(|excluded| environment_key_eq(name.as_ref(), excluded))
            });
            let target_environment =
                crate::windows_target::encode(request.command, request.environment)?;
            let filesystem_ceiling = !ceiling.deny.is_empty() || !ceiling.deny_write.is_empty();
            let manager = SandboxManager::default()
                .with_windows_filesystem_ceiling(ceiling.deny, ceiling.deny_write);
            let mut prepared = manager.transform(SandboxTransformRequest {
                command: SandboxCommand {
                    program: executable.clone().into_os_string(),
                    args: vec![crate::windows_target::ARG1.to_owned()],
                    cwd: request.cwd.clone().into(),
                    env: target_environment,
                    managed_network: proxy.as_ref().map(|proxy| proxy.context.clone()),
                    additional_permissions: None,
                },
                permissions: &profile,
                sandbox: SandboxType::WindowsMxc,
                enforce_managed_network: proxy.is_some(),
                environment_id: None,
                network: proxy.as_ref().map(|proxy| &proxy.proxy),
                sandbox_policy_cwd: &request.cwd.clone().into(),
                sandbox_exe: Some(&executable),
                use_legacy_landlock: false,
                windows_sandbox_level: WindowsSandboxLevel::Disabled,
            })?;
            if filesystem_ceiling {
                let pins = codex_sandboxing::prepare_windows_mxc_filesystem(
                    &mut prepared.env,
                    request.cwd.as_path(),
                )?;
                job.retain_filesystem_pins(pins)?;
            }
            let mut helper_environment = crate::windows_target::helper_environment();
            helper_environment.extend(prepared.env);
            prepared.env = helper_environment;
            // Before a launch attempt TempDir removes failed preflight storage.
            // Afterwards cleanup requires a confirmed native retirement receipt.
            retained_storage = storage.take().map(tempfile::TempDir::keep);
            let (program, args) = prepared
                .command
                .split_first()
                .context("missing MXC command")?;
            let job = Arc::new(job);
            let spawned = codex_utils_pty::pipe::spawn_process_in_job(
                program,
                args,
                request.cwd.as_path(),
                &prepared.env,
                Arc::clone(&job),
            )
            .await
            .map_err(|error| {
                let error = error.context("spawn Windows MXC helper");
                if filesystem_ceiling || retained_storage.is_some() {
                    if let Err(retirement) = codex_utils_pty::retire_job(&job) {
                        return error.context(format!(
                            "could not confirm Windows Job retirement: {retirement}"
                        ));
                    }
                    retirement_confirmed = true;
                }
                error
            })?;
            // The bridge owns I/O and waits for the backend's confirmed Job retirement.
            let cancellation = async move {
                parent.exited().await;
            };
            let result = codex_windows_sandbox::forward_sandbox_session_stdio_with_cancellation(
                spawned,
                cancellation,
            )
            .await;
            retirement_confirmed = result.is_some();
            if let Some(proxy) = proxy {
                proxy.handle.shutdown().await?;
            }
            Ok::<_, anyhow::Error>(result)
        });
    if let Some(storage) = retained_storage {
        if !retirement_confirmed {
            eprintln!(
                "private storage retained after unconfirmed retirement: {}",
                storage.display()
            );
        } else {
            crate::windows_storage::remove(&storage)
                .context("remove retired Windows private storage")?;
        }
    }
    result.map(|receipt| receipt.unwrap_or(/*default*/ 125))
}

struct Parent {
    handles: Vec<OwnedHandle>,
    cancel: std::sync::Arc<OwnedHandle>,
}

impl Parent {
    fn new(owner: Option<i32>) -> Result<Self> {
        use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        ensure!(
            snapshot != INVALID_HANDLE_VALUE,
            "cannot inspect sandbox parent"
        );
        let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of_val(&entry) as u32;
        let mut found = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) } != 0;
        while found && entry.th32ProcessID != std::process::id() {
            found = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) } != 0;
        }
        ensure!(found, "cannot find the runner's direct parent");
        let mut pids = vec![entry.th32ParentProcessID];
        if let Some(owner) = owner
            && owner as u32 != pids[0]
        {
            pids.push(owner as u32);
        }
        let handles = pids
            .into_iter()
            .map(|pid| -> Result<_> {
                let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
                ensure!(
                    !handle.is_null(),
                    "cannot monitor sandbox owner: {}",
                    std::io::Error::last_os_error()
                );
                Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
            })
            .collect::<Result<Vec<_>>>()?;
        let cancel = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        ensure!(!cancel.is_null(), "cannot create parent cancellation event");
        Ok(Self {
            handles,
            cancel: std::sync::Arc::new(unsafe { OwnedHandle::from_raw_handle(cancel) }),
        })
    }

    async fn exited(self) {
        struct Cancel(std::sync::Arc<OwnedHandle>);
        impl Drop for Cancel {
            fn drop(&mut self) {
                unsafe {
                    SetEvent(self.0.as_raw_handle());
                }
            }
        }
        let _cancel = Cancel(std::sync::Arc::clone(&self.cancel));
        let (send, receive) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let mut handles: Vec<_> = self
                .handles
                .iter()
                .map(AsRawHandle::as_raw_handle)
                .collect();
            handles.push(self.cancel.as_raw_handle());
            let status = unsafe {
                WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, INFINITE)
            };
            if status != WAIT_OBJECT_0 + handles.len() as u32 - 1 {
                let _ = send.send(());
            }
        });
        let _ = receive.await;
    }
}
