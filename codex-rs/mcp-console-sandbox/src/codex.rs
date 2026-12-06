// Pinned upstream integration. Lifecycle modules use only these owned results.
use crate::bootstrap::Bootstrap;
use crate::native::TargetSetup;
use crate::signals::SignalState;
use crate::storage::Storage;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use codex_network_proxy::NetworkProxy;
use codex_network_proxy::NetworkProxyHandle;
use codex_network_proxy::NetworkProxyState;
pub use codex_network_proxy::RemoteNetworkProxyConfig;
use codex_network_proxy::RemoteNetworkProxyLaunchConfig;
#[cfg(target_os = "linux")]
use codex_protocol::config_types::WindowsSandboxLevel;
use codex_protocol::models::PermissionProfile;
use codex_protocol::models::SandboxEnforcement;
use codex_protocol::permissions::FileSystemAccessMode;
use codex_protocol::permissions::FileSystemPath;
use codex_protocol::permissions::FileSystemSandboxEntry;
use codex_sandboxing::SandboxManager;
use codex_sandboxing::SandboxType;
use codex_sandboxing::SandboxablePreference;
pub use codex_utils_absolute_path::AbsolutePathBuf;
use std::os::fd::RawFd;
use std::process::Command;
use std::sync::Arc;

pub struct Prepared {
    pub command: Option<Command>,
    pub setup: TargetSetup,
    pub uses_native_setup: bool,
    proxy: Option<NetworkProxyHandle>,
}

impl Prepared {
    pub async fn shutdown(self) -> Result<()> {
        if let Some(handle) = self.proxy {
            handle.shutdown().await?;
        }
        Ok(())
    }
}

pub async fn prepare(
    request: Bootstrap,
    signals: SignalState,
    storage: Option<&Storage>,
    setup_fd: RawFd,
) -> Result<Prepared> {
    ensure!(
        cfg!(target_os = "macos") || request.macos_seatbelt_profile_extension.is_none(),
        "macos_seatbelt_profile_extension is supported only on macOS"
    );
    let (mut filesystem, network) = crate::profiles::resolve(&request)?;
    request.permission_ceiling.validate_resolved_policy(
        &filesystem,
        network,
        request.proxy.as_ref(),
    )?;
    let mut environment = request.environment;
    if let Some(storage) = storage {
        #[cfg(target_os = "macos")]
        let access = FileSystemAccessMode::Read;
        #[cfg(target_os = "linux")]
        let access = FileSystemAccessMode::Write;
        // On Linux bind the containing directory, so disposable `data`
        // is not itself a mountpoint and can be replaced by the workload.
        filesystem.entries.push(FileSystemSandboxEntry::new(
            FileSystemPath::from(AbsolutePathBuf::try_from(storage.root.clone())?),
            access,
        ));
        for name in &request
            .lifecycle
            .private_tmp
            .as_ref()
            .context("private storage configuration")?
            .environment
        {
            environment.insert(
                name.clone(),
                storage
                    .data
                    .to_str()
                    .context("private storage path must be UTF-8")?
                    .to_owned(),
            );
        }
    }
    let filesystem_ceiling = request.permission_ceiling.apply_filesystem(
        &mut filesystem,
        &request.cwd,
        request.workspace.as_ref().unwrap_or(&request.cwd),
        storage.map(|storage| storage.root.as_path()),
    )?;
    let permissions = PermissionProfile::from_runtime_permissions(&filesystem, network);
    let manager = SandboxManager::default();
    // Managed launches require native init for target setup and retirement,
    // even when no filesystem or network restrictions were requested.
    // External enforcement delegates both policies, unless a managed proxy
    // requires the upstream native network path.
    let sandbox = manager.select_initial(
        &permissions,
        match permissions.enforcement() {
            SandboxEnforcement::External => SandboxablePreference::Auto,
            SandboxEnforcement::Managed | SandboxEnforcement::Disabled => {
                SandboxablePreference::Require
            }
        },
        SandboxType::None,
        request.proxy.is_some(),
    );
    ensure!(
        sandbox != SandboxType::None || request.macos_seatbelt_profile_extension.is_none(),
        "a Seatbelt extension requires native enforcement"
    );
    #[cfg(target_os = "macos")]
    let socks_enabled = request
        .proxy
        .as_ref()
        .is_some_and(|config| config.enable_socks5);
    let proxy = if let Some(config) = request.proxy {
        Some(
            NetworkProxy::builder()
                .state(Arc::new(
                    NetworkProxyState::from_remote_launch_config_with_domain_filter(
                        RemoteNetworkProxyLaunchConfig::new(config),
                        codex_network_proxy::Platform::native(),
                        request.permission_ceiling.domain_filter()?,
                    )?,
                ))
                .build()
                .await?,
        )
    } else {
        None
    };
    let (managed_network, mut proxy_environment) = if let Some(proxy) = &proxy {
        // Upstream projection removes stale values and preserves caller inputs
        // such as SSH wrappers. Build the helper map without target inputs.
        proxy.apply_to_env_for_optional_environment(
            &mut environment,
            /*environment_id*/ None,
        )?;
        let prepared = proxy
            .prepare_for_optional_environment(Default::default(), /*environment_id*/ None)?;
        (Some(prepared.sandbox_context), prepared.env)
    } else {
        (None, Default::default())
    };
    for name in &request.excluded_environment {
        environment.remove(name);
        proxy_environment.remove(name);
    }
    let setup = TargetSetup {
        signals,
        environment,
        proxy_environment: proxy_environment.keys().cloned().collect(),
        excluded_environment: request.excluded_environment,
        #[cfg(target_os = "linux")]
        deny_local_binding: request.permission_ceiling.denies_local_binding(),
        command: request.command,
        seatbelt: None,
    };

    if sandbox == SandboxType::None {
        let mut command = Command::new(&setup.command[0]);
        command
            .args(&setup.command[1..])
            .current_dir(request.cwd.as_path())
            .env_clear()
            .envs(&setup.environment);
        return Ok(Prepared {
            command: Some(command),
            setup,
            uses_native_setup: false,
            proxy: None,
        });
    }
    #[cfg(target_os = "macos")]
    let (mut command, setup) = {
        let filesystem = permissions.file_system_sandbox_policy();
        let mut setup = setup;
        use codex_sandboxing::seatbelt::CreateSeatbeltCommandArgsParams;
        use codex_sandboxing::seatbelt::create_seatbelt_profile;
        let mut profile = create_seatbelt_profile(CreateSeatbeltCommandArgsParams {
            command: Vec::new(),
            file_system_sandbox_policy: &filesystem,
            network_sandbox_policy: network,
            sandbox_policy_cwd: request.cwd.as_path(),
            enforce_managed_network: proxy.is_some(),
            managed_network: managed_network.as_ref(),
            environment_id: None,
            network: proxy.as_ref(),
            extra_allow_unix_sockets: &[],
        })
        .map_err(anyhow::Error::msg)?;
        if let Some(extension) = request.macos_seatbelt_profile_extension {
            profile.policy.push('\n');
            profile.policy.push_str(&extension);
        }
        let endpoints = proxy
            .as_ref()
            .map(|proxy| (proxy.http_addr(), socks_enabled.then(|| proxy.socks_addr())));
        request
            .permission_ceiling
            .append_seatbelt_network_rules(&mut profile.policy, endpoints)?;
        // KERN_PROCARGS2 can expose the host's launch environment despite
        // deny-default and the ordinary same-sandbox process-info allowance.
        // Explicitly deny outside-sandbox reads while retaining peer queries.
        profile
            .policy
            .push_str("\n(deny process-info-pidinfo (require-not (target same-sandbox)))\n");
        if let Some(storage) = storage
            && !filesystem.has_full_disk_write_access()
        {
            // Disposable data may replace its own root; unlike an upstream
            // writable authority, this path is never reused for another job.
            profile
                .parameters
                .push(("RUNNER_PRIVATE_DATA".to_owned(), storage.data.clone()));
            profile
                .parameters
                .push(("RUNNER_PRIVATE_ROOT".to_owned(), storage.root.clone()));
            profile.policy.push_str("\n(allow file-write* (subpath (param \"RUNNER_PRIVATE_DATA\")))\n(deny file-write* (literal (param \"RUNNER_PRIVATE_ROOT\")))\n");
        }
        // Final denies come after all trusted application/native additions.
        // Use parameters so literal path bytes never become Scheme source.
        let restrictions = filesystem_ceiling
            .deny
            .iter()
            .map(|path| ("file-read* file-write*", path))
            .chain(
                filesystem_ceiling
                    .deny_write
                    .iter()
                    .map(|path| ("file-write*", path)),
            );
        let mut pinned = std::collections::HashSet::new();
        for (index, (operations, path)) in restrictions.enumerate() {
            let key = format!("RUNNER_CEILING_DENY_{index}");
            profile.parameters.push((key.clone(), path.to_path_buf()));
            profile.policy.push_str(&format!(
                "\n(deny {operations} (subpath (param \"{key}\")))\n"
            ));
            for (depth, ancestor) in path.as_path().ancestors().enumerate() {
                if !pinned.insert(ancestor) {
                    // A previous path has already protected the rest of this chain.
                    break;
                }
                let key = format!("RUNNER_CEILING_ANCESTOR_{index}_{depth}");
                profile
                    .parameters
                    .push((key.clone(), ancestor.to_path_buf()));
                profile.policy.push_str(&format!(
                    "(deny file-write-unlink (literal (param \"{key}\")))\n"
                ));
                profile.policy.push_str(&format!(
                    "(deny file-write-create (require-all (vnode-type SYMLINK) (literal (param \"{key}\"))))\n"
                ));
            }
        }
        if !filesystem_ceiling.deny.is_empty() || !filesystem_ceiling.deny_write.is_empty() {
            profile.restrict_descriptor_writes();
        }
        setup.seatbelt = Some(crate::native::Seatbelt {
            policy: profile.policy,
            parameters: profile
                .parameters
                .into_iter()
                .map(|(key, path)| {
                    Ok((
                        key,
                        path.into_os_string()
                            .into_string()
                            .map_err(|_| anyhow::anyhow!("Seatbelt parameter must be UTF-8"))?,
                    ))
                })
                .collect::<Result<_>>()?,
        });
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args(["--native-macos", &setup_fd.to_string()])
            .env_clear();
        (command, setup)
    };
    #[cfg(target_os = "linux")]
    let mut command = {
        use codex_sandboxing::SandboxCommand;
        use codex_sandboxing::SandboxTransformRequest;
        use codex_utils_path_uri::PathUri;
        let cwd = PathUri::from(request.cwd.clone());
        let executable = std::env::current_exe()?;
        // Target PATH, TMPDIR, loader, proxy and control-looking variables
        // must not select or configure host helpers. Only the trusted launch
        // environment and the prepared proxy context reach native setup.
        let mut helper_env = std::collections::HashMap::new();
        for (key, value) in std::env::vars_os() {
            let key = key
                .into_string()
                .map_err(|_| anyhow::anyhow!("host environment key must be UTF-8"))?;
            if key.starts_with("LD_")
                || key.starts_with("DYLD_")
                || setup.excluded_environment.contains(&key)
            {
                continue;
            }
            helper_env.insert(
                key,
                value
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("host environment value must be UTF-8"))?,
            );
        }
        helper_env.extend(proxy_environment);
        let native = manager.transform(SandboxTransformRequest {
            command: SandboxCommand {
                program: setup.command[0].clone().into(),
                args: setup.command[1..].to_vec(),
                cwd: cwd.clone(),
                env: helper_env,
                managed_network,
                additional_permissions: None,
            },
            permissions: &permissions,
            sandbox,
            enforce_managed_network: proxy.is_some(),
            environment_id: None,
            network: proxy.as_ref(),
            sandbox_policy_cwd: &cwd,
            sandbox_exe: Some(&executable),
            use_legacy_landlock: false,
            windows_sandbox_level: WindowsSandboxLevel::Disabled,
        })?;
        let mut command = Command::new(&native.command[0]);
        command.args(["--target-setup-fd", &setup_fd.to_string()]);
        for path in &filesystem_ceiling.deny {
            command.arg("--ceiling-deny").arg(path.as_path());
        }
        for path in &filesystem_ceiling.deny_write {
            command.arg("--deny-write").arg(path.as_path());
        }
        command
            .args(&native.command[1..])
            .env_clear()
            .envs(native.env);
        command
    };
    command.current_dir(request.cwd.as_path());
    for name in &setup.excluded_environment {
        command.env_remove(name);
    }
    let handle = if let Some(proxy) = proxy {
        Some(proxy.run().await?)
    } else {
        None
    };
    Ok(Prepared {
        command: Some(command),
        setup,
        uses_native_setup: true,
        proxy: handle,
    })
}

#[cfg(target_os = "linux")]
pub fn linux_sandbox_main() -> ! {
    codex_linux_sandbox::run_main_with_target_setup(crate::linux_namespace::run)
}
