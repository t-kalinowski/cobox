//! Native Windows MXC helper. Policy conversion is portable; execution requires
//! a usable process security environment and never enters MXC's ACL fallbacks.

#[cfg(windows)]
mod native;
#[cfg(any(windows, test))]
mod policy;
mod transport;
#[cfg(windows)]
mod windows;

use std::collections::HashMap;
use std::path::Path;
use std::path::PathBuf;

use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use codex_network_proxy::ManagedNetworkSandboxContext;
use codex_protocol::models::PermissionProfile;
use codex_utils_absolute_path::AbsolutePathBuf;
use codex_windows_sandbox::environment_transport;
use serde::Deserialize;
use serde::Serialize;

pub const CODEX_WINDOWS_MXC_ARG1: &str = "--__codex-windows-mxc";
const CLIENT_ONLY_LOOPBACK_UNSUPPORTED: &str = "MXC cannot enforce managed networking with allow_local_binding=false: native host-loopback access is bidirectional";

fn validate_managed_network(network: &ManagedNetworkSandboxContext) -> Result<()> {
    ensure!(
        !network.loopback_ports.is_empty(),
        "MXC managed networking requires dedicated proxy ports"
    );
    ensure!(
        !network.loopback_ports.contains(&0),
        "MXC proxy ports must be nonzero"
    );
    ensure!(
        network.allow_local_binding,
        CLIENT_ONLY_LOOPBACK_UNSUPPORTED
    );
    Ok(())
}

/// Filesystem lists resolved by the supervising runner before spawning its helper.
/// The public launcher always constructs an unprepared command. Only the runner
/// that owns the identity pins may supply these lists to its private relay.
#[derive(Clone, Serialize, Deserialize)]
struct SupervisedFilesystem {
    readwrite_paths: Vec<String>,
    readonly_paths: Vec<String>,
    denied_paths: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct MxcCommand {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    supervised_filesystem: Option<SupervisedFilesystem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    deny: Vec<AbsolutePathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    deny_write: Vec<AbsolutePathBuf>,
    permissions: PermissionProfile,
    sandbox_policy_cwd: PathBuf,
    managed_network: Option<ManagedNetworkSandboxContext>,
    command: Vec<String>,
    #[serde(default)]
    default_child_env: bool,
}

#[cfg(any(windows, test))]
impl MxcCommand {
    fn ceiling_field(&self) -> Option<&'static str> {
        match (self.deny.is_empty(), self.deny_write.is_empty()) {
            (true, true) => None,
            (false, true) => Some("filesystem.deny"),
            (true, false) => Some("filesystem.deny_write"),
            (false, false) => Some("the filesystem permission ceiling"),
        }
    }
}

#[cfg(windows)]
pub use windows::prepare_supervised_filesystem;

/// Inputs used to build an MXC helper invocation.
#[derive(Debug)]
pub struct CreateMxcCommandArgsParams<'a> {
    pub command: Vec<String>,
    pub permission_profile: &'a PermissionProfile,
    pub deny: &'a [AbsolutePathBuf],
    pub deny_write: &'a [AbsolutePathBuf],
    pub sandbox_policy_cwd: &'a Path,
    pub managed_network: Option<&'a ManagedNetworkSandboxContext>,
    pub env: &'a mut HashMap<String, String>,
}

/// Wrap exact argv and add bounded launcher-only environment variables. The
/// helper removes these variables before starting the sandboxed command.
pub fn create_command_args(args: CreateMxcCommandArgsParams<'_>) -> Result<Vec<String>> {
    let CreateMxcCommandArgsParams {
        command,
        permission_profile,
        deny,
        deny_write,
        sandbox_policy_cwd,
        managed_network,
        env,
    } = args;
    sandbox_policy_cwd
        .to_str()
        .context("MXC requires a Unicode policy working directory")?;
    if let Some(network) = managed_network {
        validate_managed_network(network)?;
    }
    transport::encode(
        &MxcCommand {
            supervised_filesystem: None,
            permissions: permission_profile.clone(),
            deny: deny.to_vec(),
            deny_write: deny_write.to_vec(),
            sandbox_policy_cwd: sandbox_policy_cwd.to_owned(),
            managed_network: managed_network.cloned(),
            command,
            default_child_env: env
                .keys()
                .all(|key| environment_transport::is_key(key.as_ref())),
        },
        env,
    )?;
    Ok(vec![CODEX_WINDOWS_MXC_ARG1.to_owned()])
}

/// Whether the executor can create a native MXC process security environment.
/// This deliberately excludes MXC's older AppContainer fallback backends.
pub fn is_available() -> bool {
    #[cfg(windows)]
    {
        appcontainer_common::base_container_runner::BaseContainerRunner::is_process_security_environment_usable()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
pub use codex_windows_sandbox::GLOB_SCAN_PROGRAM;

/// Resolve configured symbols and snapshot deny globs for policy inspection.
/// Reuses MXC's resolution without adding native grants or protections.
#[cfg(windows)]
pub fn prepare_file_system_policy(
    policy: codex_protocol::permissions::FileSystemSandboxPolicy,
    env: &HashMap<String, String>,
    policy_cwd: &codex_utils_absolute_path::AbsolutePathBuf,
    command_cwd: &Path,
) -> Result<codex_protocol::permissions::FileSystemSandboxPolicy> {
    use codex_utils_path_uri::PathUri;

    let env_entries = env
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>();
    let mut policy = policy::materialize_temporary_paths(policy, &env_entries)?;
    let denied = codex_windows_sandbox::resolve_windows_deny_read_paths_in_environment(
        &policy,
        policy_cwd,
        env,
        command_cwd,
    )
    .map_err(anyhow::Error::msg)?;
    policy = policy.with_expanded_deny_globs(denied);
    if policy.has_full_disk_write_access() {
        return Ok(policy);
    }
    let volumes = windows::volume_roots(policy_cwd.as_path(), command_cwd)?
        .into_iter()
        .map(PathUri::from_host_native_path)
        .collect::<std::io::Result<Vec<_>>>()?;
    Ok(policy::materialize_volume_roots(policy, &volumes)?)
}

/// Entry point dispatched before ordinary Codex CLI parsing.
pub fn run_main() -> ! {
    run_main_inner(/*environment*/ None)
}

/// Keep native setup in the executor environment while supplying explicit child variables.
/// Temporary-directory policy paths resolve from the supplied variables.
pub fn run_main_with_environment(environment: HashMap<String, String>) -> ! {
    run_main_inner(Some(environment))
}

fn run_main_inner(environment: Option<HashMap<String, String>>) -> ! {
    #[cfg(windows)]
    {
        match windows::run(environment) {
            Ok(exit_code) => std::process::exit(exit_code),
            Err(error) => {
                eprintln!("MXC launcher: {error:#}");
                std::process::exit(1);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = environment;
        eprintln!("MXC sandbox execution requires Windows");
        std::process::exit(1);
    }
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
