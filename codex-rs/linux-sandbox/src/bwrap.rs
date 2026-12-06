//! Bubblewrap-based filesystem sandboxing for Linux.
//!
//! This module mirrors the semantics used by the macOS Seatbelt sandbox:
//! - the filesystem is read-only by default,
//! - explicit writable roots are layered on top, and
//! - sensitive subpaths such as `.git`, `.agents`, and `.codex` remain
//!   read-only even when their parent root is writable.
//!
//! Restricted execution also hides WSLg's duplicate distro root so it cannot
//! expose filesystem contents outside the policy's path masks. Explicit grants and
//! command paths using that alias are rejected before constructing mounts.
//!
//! The overall Linux sandbox is composed of:
//! - seccomp + `PR_SET_NO_NEW_PRIVS` applied in-process, and
//! - bubblewrap used to construct the filesystem view before exec.
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::fs::File;
use std::fs::Metadata;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use crate::linux_run_main::MountRegistry;
use crate::linux_run_main::create_synthetic_mount_registry;
use codex_protocol::error::CodexErr;
use codex_protocol::error::Result;
use codex_protocol::permissions::is_protected_metadata_name;
use codex_protocol::protocol::FileSystemAccessMode;
use codex_protocol::protocol::FileSystemPath;
use codex_protocol::protocol::FileSystemSandboxPolicy;
use codex_protocol::protocol::FileSystemSpecialPath;
use codex_protocol::protocol::WritableRoot;
use codex_sandboxing::find_executable_in_search_paths;
use codex_sandboxing::find_pre_sandbox_executable_in_path;
use codex_utils_absolute_path::AbsolutePathBuf;
use globset::GlobBuilder;
use globset::GlobSet;
use globset::GlobSetBuilder;

/// Linux "platform defaults" that keep common system binaries and dynamic
/// libraries readable when a split filesystem policy requests `:minimal`.
///
/// These are intentionally system-level paths only (plus Nix store roots) so
/// `include_platform_defaults` does not silently widen access to user data.
const LINUX_PLATFORM_DEFAULT_READ_ROOTS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr",
    "/etc",
    "/lib",
    "/lib64",
    "/nix/store",
    "/run/current-system/sw",
];

/// External scanner used by deny-glob expansion and its dependency inventory.
pub const GLOB_SCAN_PROGRAM: &str = "rg";

const MAX_UNREADABLE_GLOB_MATCHES: usize = 8192;
pub(crate) const WSL_INTEROP_DIR: &str = "/run/WSL";
pub(crate) const WSLG_DISTRO_ROOT: &str = "/mnt/wslg/distro";

/// Options that control how bubblewrap is invoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BwrapOptions<'a> {
    /// Full ceiling denials are also ordinary deny entries in the filesystem policy.
    pub ceiling_deny: &'a [PathBuf],
    /// Subtract writes from ordinary mounts without adding any readable root.
    pub deny_write: &'a [PathBuf],
    /// Whether to mount a fresh `/proc`; disabled by `--no-proc` or mount fallback.
    pub mount_proc: bool,
    /// Explicitly reuse the caller's PID namespace instead of creating one.
    pub inherit_pid_namespace: bool,
    /// How networking should be configured inside the bubblewrap sandbox.
    pub network_mode: BwrapNetworkMode,
    /// Hide the WSL Windows interop socket from commands with restricted filesystem access.
    pub mask_wsl_interop: bool,
    /// Whether the host exposes WSLg's duplicate distro root, which must be hidden
    /// when constructing a restricted filesystem view.
    pub mask_wslg_distro: bool,
    /// Retain namespace init even when filesystem and network access are full.
    /// Target setup and supervised lifetime callers need its control channel.
    pub require_process_isolation: bool,
    /// Optional maximum depth for expanding unreadable glob patterns with ripgrep.
    ///
    /// Keep this uncapped by default so existing nested deny-read matches are
    /// masked before the sandboxed command starts.
    pub glob_scan_max_depth: Option<usize>,
}

impl Default for BwrapOptions<'_> {
    fn default() -> Self {
        Self {
            ceiling_deny: &[],
            deny_write: &[],
            mount_proc: true,
            inherit_pid_namespace: false,
            network_mode: BwrapNetworkMode::FullAccess,
            mask_wsl_interop: false,
            mask_wslg_distro: false,
            require_process_isolation: false,
            glob_scan_max_depth: None,
        }
    }
}

/// Network policy modes for bubblewrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum BwrapNetworkMode {
    /// Keep access to the host network namespace.
    #[default]
    FullAccess,
    /// Remove access to the host network namespace.
    Isolated,
    /// Intended proxy-only mode.
    ///
    /// Bubblewrap enforces this by unsharing the network namespace. The
    /// proxy-routing bridge is established by the helper process after startup.
    ProxyOnly,
}

impl BwrapNetworkMode {
    fn should_unshare_network(self) -> bool {
        !matches!(self, Self::FullAccess)
    }
}

#[derive(Debug)]
pub(crate) struct BwrapArgs {
    pub args: Vec<String>,
    pub preserved_files: Vec<File>,
    pub synthetic_mount_targets: Vec<SyntheticMountTarget>,
    pub protected_create_targets: Vec<ProtectedCreateTarget>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    dev: u64,
    ino: u64,
}

impl FileIdentity {
    pub(crate) fn from_metadata(metadata: &Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SyntheticMountTargetKind {
    /// Reserved under the per-user registry lock. Only its owner may unlink it.
    CeilingFile,
    EmptyFile,
    EmptyDirectory,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SyntheticMountTarget {
    path: PathBuf,
    kind: SyntheticMountTargetKind,
    // If an empty metadata path was already present, remember its inode so
    // cleanup does not delete a real pre-existing file or directory.
    pre_existing_path: Option<FileIdentity>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProtectedCreateTarget {
    path: PathBuf,
}

impl ProtectedCreateTarget {
    pub(crate) fn missing(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl SyntheticMountTarget {
    pub(crate) fn ceiling_file(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
            kind: SyntheticMountTargetKind::CeilingFile,
            pre_existing_path: None,
        }
    }

    pub(crate) fn missing(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            kind: SyntheticMountTargetKind::EmptyFile,
            pre_existing_path: None,
        }
    }

    pub(crate) fn missing_empty_directory(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            kind: SyntheticMountTargetKind::EmptyDirectory,
            pre_existing_path: None,
        }
    }

    pub(crate) fn existing_empty_file(path: &Path, metadata: &Metadata) -> Self {
        Self {
            path: path.to_path_buf(),
            kind: SyntheticMountTargetKind::EmptyFile,
            pre_existing_path: Some(FileIdentity::from_metadata(metadata)),
        }
    }

    fn existing_empty_directory(path: &Path, metadata: &Metadata) -> Self {
        Self {
            path: path.to_path_buf(),
            kind: SyntheticMountTargetKind::EmptyDirectory,
            pre_existing_path: Some(FileIdentity::from_metadata(metadata)),
        }
    }

    pub(crate) fn mark_synthetic(&mut self) {
        self.pre_existing_path = None;
    }

    pub(crate) fn preserves_pre_existing_path(&self) -> bool {
        self.pre_existing_path.is_some()
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn kind(&self) -> SyntheticMountTargetKind {
        self.kind
    }

    pub(crate) fn should_remove_after_bwrap(&self, metadata: &Metadata) -> bool {
        match self.kind {
            SyntheticMountTargetKind::CeilingFile => return false, // The registry owns its lease.
            SyntheticMountTargetKind::EmptyFile => {
                if !metadata.file_type().is_file() || metadata.len() != 0 {
                    return false;
                }
            }
            SyntheticMountTargetKind::EmptyDirectory => {
                if !metadata.file_type().is_dir() {
                    return false;
                }
            }
        }

        match self.pre_existing_path {
            Some(pre_existing_path) => pre_existing_path != FileIdentity::from_metadata(metadata),
            None => true,
        }
    }
}

/// Wrap a command with bubblewrap so the filesystem is read-only by default,
/// with explicit writable roots and read-only subpaths layered afterward.
///
/// When the policy grants full disk write access and full network access, this
/// returns `command` unchanged unless process isolation is required.
/// If network isolation is requested, we still wrap with bubblewrap so network
/// namespace restrictions apply while preserving full filesystem access.
pub(crate) fn create_bwrap_command_args(
    command: Vec<String>,
    file_system_sandbox_policy: &FileSystemSandboxPolicy,
    sandbox_policy_cwd: &Path,
    command_cwd: &Path,
    options: BwrapOptions<'_>,
) -> Result<BwrapArgs> {
    let unreadable_globs =
        file_system_sandbox_policy.get_unreadable_globs_with_cwd(sandbox_policy_cwd);
    // Full disk write normally skips bwrap, but unreadable glob patterns still
    // need concrete bwrap masks for the matches expanded below.
    if file_system_sandbox_policy.has_full_disk_write_access()
        && unreadable_globs.is_empty()
        && options.ceiling_deny.is_empty()
        && options.deny_write.is_empty()
    {
        return if options.network_mode == BwrapNetworkMode::FullAccess
            && !options.require_process_isolation
        {
            Ok(BwrapArgs {
                args: command,
                preserved_files: Vec::new(),
                synthetic_mount_targets: Vec::new(),
                protected_create_targets: Vec::new(),
            })
        } else {
            Ok(create_bwrap_flags_full_filesystem(command, options))
        };
    }

    create_bwrap_flags(
        command,
        file_system_sandbox_policy,
        sandbox_policy_cwd,
        command_cwd,
        options,
    )
}

fn create_bwrap_flags_full_filesystem(
    command: Vec<String>,
    options: BwrapOptions<'_>,
) -> BwrapArgs {
    let mut args = vec![
        "--new-session".to_string(),
        "--die-with-parent".to_string(),
        "--bind".to_string(),
        "/".to_string(),
        "/".to_string(),
        // Preserve nodev on the root bind while exposing only standard devices.
        "--dev".to_string(),
        "/dev".to_string(),
        // Restore shared memory without exposing other host devices.
        "--bind-try".to_string(),
        "/dev/shm".to_string(),
        "/dev/shm".to_string(),
        // Always enter a fresh user namespace so root inside a container does
        // not need ambient CAP_SYS_ADMIN to create the remaining namespaces.
        "--unshare-user".to_string(),
        "--unshare-ipc".to_string(),
    ];
    if !options.inherit_pid_namespace {
        args.push("--unshare-pid".to_string());
    }
    if options.network_mode.should_unshare_network() {
        args.push("--unshare-net".to_string());
    }
    if options.mount_proc {
        args.push("--proc".to_string());
        args.push("/proc".to_string());
    }
    args.push("--cap-drop".to_string());
    args.push("ALL".to_string());
    args.push("--".to_string());
    args.extend(command);
    BwrapArgs {
        args,
        preserved_files: Vec::new(),
        synthetic_mount_targets: Vec::new(),
        protected_create_targets: Vec::new(),
    }
}

/// Build the bubblewrap flags (everything after `argv[0]`).
fn create_bwrap_flags(
    command: Vec<String>,
    file_system_sandbox_policy: &FileSystemSandboxPolicy,
    sandbox_policy_cwd: &Path,
    command_cwd: &Path,
    options: BwrapOptions<'_>,
) -> Result<BwrapArgs> {
    // A fresh procfs is mounted after the filesystem masks and is also used
    // by namespace setup. A host path mask cannot constrain that mount.
    let procfs = Path::new("/proc");
    if options
        .ceiling_deny
        .iter()
        .any(|path| path.starts_with(procfs) || procfs.starts_with(path))
    {
        return Err(CodexErr::Fatal(
            "filesystem.deny cannot cover the Linux /proc mount or its contents".to_owned(),
        ));
    }
    if options.mask_wslg_distro {
        for path in options.deny_write {
            crate::wslg::ensure_supported_path(path).map_err(|_| {
                CodexErr::Fatal(
                    "filesystem.deny_write cannot select the WSLg distro alias".to_owned(),
                )
            })?;
        }
        let granted_paths = file_system_sandbox_policy.entries.iter().flat_map(|entry| {
            FileSystemSandboxPolicy::restricted(vec![entry.clone()])
                .get_readable_roots_with_cwd(sandbox_policy_cwd)
        });
        let executable = command
            .first()
            .filter(|executable| executable.contains('/'))
            .map(|executable| AbsolutePathBuf::resolve_path_against_base(executable, command_cwd));
        for path in granted_paths
            .map(AbsolutePathBuf::into_path_buf)
            .chain([sandbox_policy_cwd.to_path_buf(), command_cwd.to_path_buf()])
            .chain(executable.map(AbsolutePathBuf::into_path_buf))
        {
            crate::wslg::ensure_supported_path(&path)?;
        }
    }
    let BwrapArgs {
        args: filesystem_args,
        preserved_files,
        synthetic_mount_targets,
        protected_create_targets,
    } = create_filesystem_args(file_system_sandbox_policy, sandbox_policy_cwd, options)?;
    let freeze_private_root = filesystem_args.first().is_some_and(|arg| arg == "--tmpfs")
        && (!options.ceiling_deny.is_empty() || !options.deny_write.is_empty());
    let normalized_command_cwd = normalize_command_cwd_for_bwrap(command_cwd);
    let mut args = Vec::new();
    args.push("--new-session".to_string());
    args.push("--die-with-parent".to_string());
    args.extend(filesystem_args);
    if (options.mask_wsl_interop || options.mask_wslg_distro) && !options.mount_proc {
        // Without a fresh procfs, the root bind retains the host procfs.
        // Hide it so host process roots cannot restore the masked WSL views.
        args.push("--tmpfs".to_string());
        args.push("/proc".to_string());
    }
    // Request a user namespace explicitly rather than relying on bubblewrap's
    // auto-enable behavior, which is skipped when the caller runs as uid 0.
    // This also blocks host procfs root/cwd/fd links through ptrace permission
    // checks, including when a container requires retaining the host procfs.
    args.push("--unshare-user".to_string());
    if !options.inherit_pid_namespace {
        args.push("--unshare-pid".to_string());
    }
    args.push("--unshare-ipc".to_string());
    if options.network_mode.should_unshare_network() {
        args.push("--unshare-net".to_string());
    }
    // Mount a fresh /proc unless the caller explicitly disables it.
    if options.mount_proc {
        args.push("--proc".to_string());
        args.push("/proc".to_string());
    }
    if freeze_private_root {
        // Finish creating mount destinations first. This nonrecursive remount
        // leaves the explicitly granted writable mounts intact.
        args.extend(["--remount-ro".to_owned(), "/".to_owned()]);
    }
    if normalized_command_cwd.as_path() != command_cwd {
        // Bubblewrap otherwise inherits the helper's logical cwd, which can be
        // a symlink alias that disappears once the sandbox only mounts
        // canonical roots. Enter the canonical command cwd explicitly so
        // relative paths stay aligned with the mounted filesystem view.
        args.push("--chdir".to_string());
        args.push(path_to_string(normalized_command_cwd.as_path()));
    }
    args.push("--cap-drop".to_string());
    args.push("ALL".to_string());
    args.push("--".to_string());
    args.extend(command);
    Ok(BwrapArgs {
        args,
        preserved_files,
        synthetic_mount_targets,
        protected_create_targets,
    })
}

/// Build the bubblewrap filesystem mounts for a given filesystem policy.
///
/// The mount order is important:
/// 1. Full-read policies, and restricted policies that explicitly read `/`,
///    use `--ro-bind / /`; other restricted-read policies start from
///    `--tmpfs /` and layer scoped `--ro-bind` mounts.
/// 2. `--dev /dev` mounts a minimal writable `/dev` with standard device nodes
///    (including `/dev/urandom`) even under a read-only root.
/// 3. Unreadable ancestors of writable roots are masked before their child
///    mounts are rebound so nested writable carveouts can be reopened safely.
/// 4. `--bind <root> <root>` re-enables writes for allowed roots, including
///    writable subpaths under `/dev` (for example, `/dev/shm`). Binding `/`
///    recreates the minimal `/dev` before applying any carveouts below it.
/// 5. `--ro-bind <subpath> <subpath>` re-applies read-only protections under
///    those writable roots so protected subpaths win.
/// 6. Nested unreadable carveouts under a writable root are masked after that
///    root is bound, and unrelated unreadable roots are masked afterward.
fn create_filesystem_args(
    file_system_sandbox_policy: &FileSystemSandboxPolicy,
    cwd: &Path,
    options: BwrapOptions<'_>,
) -> Result<BwrapArgs> {
    let daemon_directory = codex_uds::prepare_shared_daemon_socket_directory()?;
    let daemon_directories = crate::daemon_mounts::daemon_socket_mask_paths(
        &daemon_directory,
        options
            .mask_wslg_distro
            .then_some(Path::new(WSLG_DISTRO_ROOT)),
    )?;
    let unreadable_globs = file_system_sandbox_policy.get_unreadable_globs_with_cwd(cwd);
    // Bubblewrap requires bind mount targets to exist. Skip missing writable
    // roots so mixed-platform configs can keep harmless paths for other
    // environments without breaking Linux command startup.
    let mut writable_roots = file_system_sandbox_policy
        .get_writable_roots_with_cwd_inheriting_root_metadata(cwd)
        .into_iter()
        .filter(|writable_root| writable_root.root.as_path().exists())
        .collect::<Vec<_>>();
    if writable_roots.is_empty()
        && file_system_sandbox_policy.has_full_disk_write_access()
        && (!unreadable_globs.is_empty() || !options.deny_write.is_empty())
    {
        writable_roots.push(WritableRoot {
            root: AbsolutePathBuf::from_absolute_path("/")?,
            read_only_subpaths: Vec::new(),
            protected_metadata_names: Vec::new(),
        });
    }
    let mut allowed_write_paths = Vec::with_capacity(writable_roots.len());
    for writable_root in &writable_roots {
        let root = writable_root.root.as_path();
        allowed_write_paths.push(root.to_path_buf());
        if let Some(target) = canonical_target_if_symlinked_path(root) {
            allowed_write_paths.push(target);
        }
    }
    let dev = Path::new("/dev");
    let shm = Path::new("/dev/shm");
    // The synthetic device tree is distinct from the host. A full denial
    // below a device directory can pin host parents only if that directory
    // is itself a host mount. Binding "/" also restores the host /dev/shm.
    for path in options.ceiling_deny {
        if let Some(child) = path
            .ancestors()
            .skip(/*n*/ 1)
            .find(|parent| parent.parent() == Some(dev))
            && !allowed_write_paths.iter().any(|root| {
                root == dev
                    || root == child
                    || (root == Path::new("/") && child == shm && shm.is_dir())
            })
        {
            return Err(CodexErr::Fatal(
                "filesystem.deny requires a mounted directory beneath /dev for nested paths on Linux".to_owned(),
            ));
        }
    }
    // A write ceiling only subtracts from actual writable mounts. Adding ordinary
    // Read entries would expose host data under a denied or ungranted ancestor.
    for path in options.deny_write {
        if options.mask_wsl_interop && path.starts_with(WSL_INTEROP_DIR) {
            continue; // The final private interop mount is empty and read-only.
        }
        if [Path::new("/dev"), Path::new("/proc")]
            .iter()
            .any(|virtual_root| path.starts_with(virtual_root) || virtual_root.starts_with(path))
        {
            return Err(CodexErr::Fatal(
                "filesystem.deny_write cannot cover the Linux /dev or /proc mount or its contents"
                    .to_owned(),
            ));
        }
        if first_symlink_with_writable_parent(path, |parent| {
            writable_roots
                .iter()
                .any(|root| root.is_path_writable(parent))
        })
        .is_some()
        {
            return Err(CodexErr::Fatal(
                "filesystem.deny_write cannot cross a writable symbolic link on Linux".to_owned(),
            ));
        }
        let path = AbsolutePathBuf::from_absolute_path(path)?;
        for writable in &mut writable_roots {
            if path != writable.root && writable.is_path_writable(path.as_path()) {
                writable.read_only_subpaths.push(path.clone());
            }
        }
    }
    let missing_auto_metadata_read_only_project_root_subpaths: HashSet<PathBuf> =
        file_system_sandbox_policy
            .entries
            .iter()
            .filter(|entry| entry.access == FileSystemAccessMode::Read)
            .filter_map(|entry| {
                let subpath = match &entry.path {
                    FileSystemPath::Special {
                        value:
                            FileSystemSpecialPath::ProjectRoots {
                                subpath: Some(subpath),
                            },
                    } => subpath,
                    _ => return None,
                };
                // Automatic repo-metadata read masks are skipped here so the
                // metadata handling below can apply the root-scoped
                // protection consistently for `.git`, `.agents`, and `.codex`.
                // User-authored `read` rules for other subpaths and `none`
                // rules should keep their normal bwrap behavior, which can mask
                // the first missing component to prevent creation under writable
                // roots.
                let project_subpath = Path::new(subpath);
                if project_subpath != Path::new(".git")
                    && project_subpath != Path::new(".agents")
                    && project_subpath != Path::new(".codex")
                {
                    return None;
                }
                let resolved = AbsolutePathBuf::resolve_path_against_base(subpath, cwd);
                (!resolved.as_path().exists()).then(|| resolved.into_path_buf())
            })
            .collect();
    let mut unreadable_roots = file_system_sandbox_policy
        .get_unreadable_roots_with_cwd_preserving_symlinks(cwd)
        .into_iter()
        .map(AbsolutePathBuf::into_path_buf)
        .collect::<Vec<_>>();
    // Bubblewrap can only mask concrete paths. Expand unreadable glob patterns
    // to the existing matches we can see before constructing the mount overlay;
    // core tool helpers still evaluate the original patterns directly at read time.
    unreadable_roots.extend(
        expand_unreadable_globs_with_ripgrep(
            &unreadable_globs,
            cwd,
            || {
                find_pre_sandbox_executable_in_path(
                    GLOB_SCAN_PROGRAM,
                    file_system_sandbox_policy,
                    cwd,
                )
            },
            options
                .glob_scan_max_depth
                .or(file_system_sandbox_policy.glob_scan_max_depth),
            |_| {},
        )?
        .into_iter()
        .map(AbsolutePathBuf::into_path_buf),
    );
    if options.mask_wsl_interop {
        // A fresh empty mount below hides every host interop socket. Do not
        // plan child masks against host inodes that will not exist there.
        unreadable_roots.retain(|root| {
            !options.ceiling_deny.contains(root)
                || root == Path::new(WSL_INTEROP_DIR)
                || !root.starts_with(WSL_INTEROP_DIR)
        });
    }
    unreadable_roots.sort();
    unreadable_roots.dedup();

    let readable_roots = file_system_sandbox_policy.get_readable_roots_with_cwd(cwd);
    let mut read_mounts = HashSet::new();
    let mut args = if file_system_sandbox_policy.has_full_disk_read_access() {
        // Read-only root, then mount a minimal device tree.
        // In bubblewrap (`bubblewrap.c`, `SETUP_MOUNT_DEV`), `--dev /dev`
        // creates the standard minimal nodes: null, zero, full, random,
        // urandom, and tty. `/dev` must be mounted before writable roots so
        // explicit `/dev/*` writable binds remain visible.
        vec![
            "--ro-bind".to_string(),
            "/".to_string(),
            "/".to_string(),
            "--dev".to_string(),
            "/dev".to_string(),
        ]
    } else {
        // Start from an empty filesystem and add only the approved readable
        // roots plus a minimal `/dev`.
        let mut args = vec![
            "--tmpfs".to_string(),
            "/".to_string(),
            "--dev".to_string(),
            "/dev".to_string(),
        ];

        let mut readable_roots: BTreeSet<PathBuf> = readable_roots
            .iter()
            .map(AbsolutePathBuf::to_path_buf)
            .collect();
        if file_system_sandbox_policy.include_platform_defaults() {
            readable_roots.extend(
                LINUX_PLATFORM_DEFAULT_READ_ROOTS
                    .iter()
                    .map(|path| PathBuf::from(*path))
                    .filter(|path| path.exists()),
            );
            if options.inherit_pid_namespace {
                // Reuse the caller's procfs, including its submount masks. Bind it
                // with the other read roots so explicit deny rules still win.
                readable_roots.insert(PathBuf::from("/proc"));
            }
        }

        // A restricted policy can still explicitly request `/`, which is
        // the broad read baseline. Explicit unreadable carveouts are
        // re-applied later.
        if readable_roots.iter().any(|root| root == Path::new("/")) {
            args = vec![
                "--ro-bind".to_string(),
                "/".to_string(),
                "/".to_string(),
                "--dev".to_string(),
                "/dev".to_string(),
            ];
        } else {
            for root in readable_roots {
                if !root.exists() {
                    continue;
                }
                // Writable roots are rebound by real target below; mirror that
                // for their restricted-read bootstrap mount. Plain read-only
                // roots must stay logical because callers may execute those
                // paths inside bwrap, such as Bazel runfiles helper binaries.
                let mount_root = if writable_roots
                    .iter()
                    .any(|writable_root| root.starts_with(writable_root.root.as_path()))
                {
                    canonical_target_if_symlinked_path(&root).unwrap_or(root)
                } else {
                    root
                };
                read_mounts.insert(mount_root.clone());
                args.push("--ro-bind".to_string());
                args.push(path_to_string(&mount_root));
                args.push(path_to_string(&mount_root));
                append_daemon_socket_masks(&mut args, &mount_root, &daemon_directories)?;
            }
        }

        args
    };
    if args[0] == "--ro-bind" {
        read_mounts.insert(PathBuf::from("/"));
        append_daemon_socket_masks(&mut args, Path::new("/"), &daemon_directories)?;
    }
    let mut masks = DenyMounts {
        ceiling: options.ceiling_deny,
        read_mounts,
        files: HashSet::new(),
        overlays: HashMap::new(),
        missing: BTreeSet::new(),
        track_overlays: !unreadable_roots.is_empty() || !options.deny_write.is_empty(),
    };
    let mut bwrap_args = BwrapArgs {
        args,
        preserved_files: Vec::new(),
        synthetic_mount_targets: Vec::new(),
        protected_create_targets: Vec::new(),
    };
    let unreadable_paths: HashSet<PathBuf> = unreadable_roots.iter().cloned().collect();
    let mut sorted_writable_roots = writable_roots;
    sorted_writable_roots.sort_by_key(|writable_root| path_depth(writable_root.root.as_path()));
    let binds_file_system_root = sorted_writable_roots
        .iter()
        .any(|writable_root| writable_root.root.as_path() == Path::new("/"));
    // Mask only the unreadable ancestors that sit outside every writable root.
    // Unreadable paths nested under a broader writable root are applied after
    // that broader root is bound, then reopened by any deeper writable child.
    let mut masks_before_writable_binds: Vec<PathBuf> = unreadable_roots
        .iter()
        .filter(|path| {
            let unreadable_root = path.as_path();
            !allowed_write_paths
                .iter()
                .any(|root| unreadable_root.starts_with(root))
                && allowed_write_paths
                    .iter()
                    .any(|root| root.starts_with(unreadable_root))
        })
        .cloned()
        .collect();
    // A denied sibling of a reopened subtree stays under the parent's mask.
    // Process it with that parent unless a bind reaches its physical path.
    let masked_targets: Vec<_> = masks_before_writable_binds
        .iter()
        .filter_map(|path| masks.destination(path))
        .collect();
    let (covered_before_writes, masks_after_writable_binds): (Vec<_>, Vec<_>) = unreadable_roots
        .iter()
        .filter(|path| {
            !allowed_write_paths
                .iter()
                .any(|root| path.starts_with(root) || root.starts_with(path))
        })
        .cloned()
        .partition(|path| {
            path.canonicalize().is_ok_and(|target| {
                (masks_before_writable_binds
                    .iter()
                    .any(|parent| path.starts_with(parent))
                    || masks.destination(path).is_some_and(|destination| {
                        masked_targets
                            .iter()
                            .any(|parent| destination.starts_with(parent))
                    }))
                    && !allowed_write_paths
                        .iter()
                        .any(|root| target.starts_with(root) || root.starts_with(&target))
            })
        });
    masks_before_writable_binds.extend(covered_before_writes);
    let mut grant_modes: HashMap<PathBuf, FileSystemAccessMode> = readable_roots
        .into_iter()
        .map(|path| (path.into_path_buf(), FileSystemAccessMode::Read))
        .collect();
    for path in &allowed_write_paths {
        grant_modes.insert(path.clone(), FileSystemAccessMode::Write);
    }
    append_unreadable_roots_args(
        &mut bwrap_args,
        &masks_before_writable_binds,
        &allowed_write_paths,
        &grant_modes,
        &mut masks,
    )?;

    for writable_root in &sorted_writable_roots {
        let root = writable_root.root.as_path();
        let symlink_target = canonical_target_if_symlinked_path(root);
        // If a denied ancestor was already masked, recreate any missing mount
        // target parents before binding the narrower writable descendant.
        if let Some(masking_root) = unreadable_roots
            .iter()
            .map(PathBuf::as_path)
            .filter(|unreadable_root| root.starts_with(unreadable_root))
            .max_by_key(|unreadable_root| path_depth(unreadable_root))
        {
            append_mount_target_parent_dir_args(&mut bwrap_args.args, root, masking_root);
        }

        let mount_root = symlink_target.as_deref().unwrap_or(root);
        // Rebinding a root alias would also undo masks already applied to `/`.
        // The physical root is already writable; only the alias's carveouts remain.
        let redundant_root_alias =
            binds_file_system_root && root != Path::new("/") && mount_root == Path::new("/");
        if !redundant_root_alias {
            // Keep narrower grants visible, even when they reopen an ordinary
            // unreadable ancestor. The ceiling changes only their mount access.
            let write_denied = options
                .deny_write
                .iter()
                .any(|path| root.starts_with(path) || mount_root.starts_with(path));
            let access = if write_denied {
                FileSystemAccessMode::Read
            } else {
                FileSystemAccessMode::Write
            };
            masks.rebind(mount_root, access);
            bwrap_args
                .args
                .push(if write_denied { "--ro-bind" } else { "--bind" }.to_string());
            bwrap_args.args.push(path_to_string(mount_root));
            bwrap_args.args.push(path_to_string(mount_root));
            if mount_root == Path::new("/") {
                // The root bind shadows the earlier device tree and applies nodev.
                // Recreate only standard devices before applying explicit deny masks.
                bwrap_args.args.extend([
                    "--dev".to_string(),
                    "/dev".to_string(),
                    "--bind-try".to_string(),
                    "/dev/shm".to_string(),
                    "/dev/shm".to_string(),
                ]);
            }
            // Keep the ceiling's path stable while leaving siblings writable.
            // Bind existing writable parent directories before ordinary masks
            // and read-only carveouts are reapplied to this root.
            if !write_denied {
                let mut parents = BTreeSet::new();
                for path in options.ceiling_deny.iter().chain(options.deny_write) {
                    let Ok(relative) = path.strip_prefix(mount_root) else {
                        continue;
                    };
                    for suffix in relative
                        .ancestors()
                        .skip(/*n*/ 1)
                        .take_while(|p| !p.as_os_str().is_empty())
                    {
                        let parent = mount_root.join(suffix);
                        // The root bind just installed a minimal /dev and a separate
                        // /dev/shm mount. Other explicit device binds run later.
                        if mount_root == Path::new("/")
                            && parent.starts_with(dev)
                            && (parent == shm || !parent.starts_with(shm))
                        {
                            continue;
                        }
                        if parent.is_dir() && writable_root.is_path_writable(&root.join(suffix)) {
                            parents.insert(parent);
                        }
                    }
                }
                for parent in parents {
                    bwrap_args.args.extend([
                        "--bind".to_owned(),
                        path_to_string(&parent),
                        path_to_string(&parent),
                    ]);
                }
            }
            append_daemon_socket_masks(&mut bwrap_args.args, mount_root, &daemon_directories)?;
        }

        let mut read_only_subpaths: Vec<PathBuf> = writable_root
            .read_only_subpaths
            .iter()
            .map(|path| path.as_path().to_path_buf())
            .filter(|path| !unreadable_paths.contains(path))
            .filter(|path| !missing_auto_metadata_read_only_project_root_subpaths.contains(path))
            .collect();
        // Remember which mounts belong to a deeper writable root without dropping
        // their paths: every path must still be remapped and validated below.
        let mut deferred_read_only_subpaths: Vec<PathBuf> = read_only_subpaths
            .iter()
            .filter(|path| {
                sorted_writable_roots.iter().any(|nested_root| {
                    let nested_path = nested_root.root.as_path();
                    nested_path != root
                        && nested_path.starts_with(root)
                        && path.starts_with(nested_path)
                        && nested_root
                            .read_only_subpaths
                            .iter()
                            .any(|nested_subpath| nested_subpath.as_path() == path.as_path())
                })
            })
            .cloned()
            .collect();
        let protected_metadata_names = &writable_root.protected_metadata_names;
        append_metadata_path_masks_for_writable_root(
            &mut read_only_subpaths,
            root,
            protected_metadata_names,
        );
        if let Some(target) = &symlink_target {
            read_only_subpaths = remap_paths_for_symlink_target(read_only_subpaths, root, target);
            deferred_read_only_subpaths =
                remap_paths_for_symlink_target(deferred_read_only_subpaths, root, target);
        }
        append_protected_create_targets_for_writable_root(
            &mut bwrap_args,
            protected_metadata_names,
            root,
            symlink_target.as_deref(),
            &read_only_subpaths,
        );
        read_only_subpaths.sort_by_key(|path| path_depth(path));
        for subpath in read_only_subpaths {
            if let Some(symlink) =
                first_writable_symlink_component_in_path(&subpath, &allowed_write_paths)
            {
                /*
                 * A read-only carveout under a writable symlink cannot be made reliable
                 * with bwrap path arguments. Binding the symlink's current target would
                 * only protect a startup-time snapshot; the sandboxed process could
                 * replace the writable symlink before it reads through the logical path.
                 */
                return Err(CodexErr::Fatal(format!(
                    "cannot enforce sandbox read-only path {} because it crosses writable symlink {}",
                    subpath.display(),
                    symlink.display()
                )));
            }
            // Defer only the mount, after the same validation as an immediate mount.
            if deferred_read_only_subpaths.contains(&subpath) {
                continue;
            }
            if (!options.ceiling_deny.is_empty() || !options.deny_write.is_empty())
                && !subpath.exists()
                && let Some(missing) = find_first_non_existent_component(&subpath)
            {
                // A full denial owns its missing mountpoint and cleanup lease.
                // A read-only parent already prevents creating the carveout.
                if options
                    .ceiling_deny
                    .iter()
                    .any(|path| path.starts_with(&missing))
                    || (!options.deny_write.is_empty()
                        && missing.parent().is_some_and(|parent| {
                            let destination = masks.destination(parent);
                            masks.access_at(destination.as_deref().unwrap_or(parent))
                                == Some(FileSystemAccessMode::Read)
                        }))
                {
                    continue;
                }
            }
            if options.deny_write.contains(&subpath)
                && let Some(missing) = first_missing_ceiling_component(&subpath)
                && !missing.file_name().is_some_and(is_protected_metadata_name)
                && is_within_allowed_write_paths(&missing, &allowed_write_paths)
            {
                append_ceiling_file_bind_data_args(&mut bwrap_args, &missing)?;
                masks.rebind(&missing, FileSystemAccessMode::Read);
                continue;
            }
            let before = bwrap_args.args.len();
            append_read_only_subpath_args(
                &mut bwrap_args,
                &subpath,
                &allowed_write_paths,
                &daemon_directories,
            )?;
            if bwrap_args.args.len() != before {
                masks.rebind(&subpath, FileSystemAccessMode::Read);
            }
        }
        // Protect the registry only where a writable bind exposes it. Apply
        // this before deny masks so a denied parent stays hidden, rather than
        // trying to recreate the registry beneath an already read-only tmpfs.
        for registry in MountRegistry::current().reserved_paths() {
            let mount = if registry.starts_with(mount_root) {
                registry
            } else if mount_root.starts_with(registry) {
                mount_root
            } else {
                continue;
            };
            masks.rebind(mount, FileSystemAccessMode::Read);
            create_synthetic_mount_registry(registry)?;
            bwrap_args.args.extend([
                "--ro-bind".to_string(),
                path_to_string(mount),
                path_to_string(mount),
            ]);
            append_daemon_socket_masks(&mut bwrap_args.args, mount, &daemon_directories)?;
        }
        let mut nested_unreadable_roots: Vec<PathBuf> = unreadable_roots
            .iter()
            .filter(|path| path.starts_with(root))
            .cloned()
            .collect();
        if let Some(target) = &symlink_target {
            nested_unreadable_roots =
                remap_paths_for_symlink_target(nested_unreadable_roots, root, target);
        }
        append_unreadable_roots_args(
            &mut bwrap_args,
            &nested_unreadable_roots,
            &allowed_write_paths,
            &grant_modes,
            &mut masks,
        )?;
    }

    append_unreadable_roots_args(
        &mut bwrap_args,
        &masks_after_writable_binds,
        &allowed_write_paths,
        &grant_modes,
        &mut masks,
    )?;
    masks.apply_missing(&mut bwrap_args)?;

    let already_hidden = |path: &Path| {
        unreadable_roots.iter().any(|denied| {
            path.starts_with(denied)
                && !allowed_write_paths.iter().any(|root| {
                    root.starts_with(denied) && (path.starts_with(root) || root.starts_with(path))
                })
        })
    };
    let interop = Path::new(WSL_INTEROP_DIR);
    if options.mask_wsl_interop && !already_hidden(interop) {
        // Replace the host interop directory after the last filesystem grant.
        bwrap_args
            .args
            .extend(["--tmpfs".to_owned(), WSL_INTEROP_DIR.to_owned()]);
        if options
            .ceiling_deny
            .iter()
            .chain(options.deny_write)
            .any(|path| path.starts_with(interop) || interop.starts_with(path))
        {
            bwrap_args
                .args
                .extend(["--remount-ro".to_owned(), WSL_INTEROP_DIR.to_owned()]);
        }
    }

    if options.mask_wslg_distro && !already_hidden(Path::new(WSLG_DISTRO_ROOT)) {
        // Use the expanded masks, including symlink targets from deny globs.
        // An already hidden ancestor cannot accommodate a new child mount.
        // Otherwise apply this after every grant to exclude the duplicate view.
        bwrap_args.args.extend([
            "--perms".to_string(),
            "000".to_string(),
            "--tmpfs".to_string(),
            WSLG_DISTRO_ROOT.to_string(),
            "--remount-ro".to_string(),
            WSLG_DISTRO_ROOT.to_string(),
        ]);
    }

    Ok(bwrap_args)
}

fn append_protected_create_targets_for_writable_root(
    bwrap_args: &mut BwrapArgs,
    protected_metadata_names: &[String],
    root: &Path,
    symlink_target: Option<&Path>,
    read_only_subpaths: &[PathBuf],
) {
    for name in protected_metadata_names {
        let mut path = root.join(name);
        if let Some(target) = symlink_target
            && let Ok(relative_path) = path.strip_prefix(root)
        {
            path = target.join(relative_path);
        }
        if read_only_subpaths.iter().any(|subpath| subpath == &path) || path.exists() {
            continue;
        }
        bwrap_args
            .protected_create_targets
            .push(ProtectedCreateTarget::missing(&path));
    }
}

fn append_metadata_path_masks_for_writable_root(
    read_only_subpaths: &mut Vec<PathBuf>,
    root: &Path,
    protected_metadata_names: &[String],
) {
    for name in protected_metadata_names {
        let path = root.join(name);
        if !read_only_subpaths.iter().any(|subpath| subpath == &path) {
            read_only_subpaths.push(path);
        }
    }
}

// Mask immediately after every bind that exposes the directory, before policy
// deny masks can hide its parent. Use the mount destination for read-root aliases.
fn append_daemon_socket_masks(
    args: &mut Vec<String>,
    mount_root: &Path,
    daemon_directories: &BTreeSet<PathBuf>,
) -> Result<()> {
    let source = fs::canonicalize(mount_root)?;
    for daemon_directory in daemon_directories {
        if source.starts_with(daemon_directory) {
            return Err(CodexErr::Fatal(
                "app-server socket directory cannot be a sandbox mount root".to_string(),
            ));
        }
        if let Ok(relative) = daemon_directory.strip_prefix(&source) {
            let destination = mount_root.join(relative);
            // A lossy conversion could mask a different path and expose the socket.
            let destination = destination
                .to_str()
                .ok_or_else(|| {
                    CodexErr::Fatal("app-server socket mask path must be valid UTF-8".to_string())
                })?
                .to_string();
            args.extend([
                "--perms".to_string(),
                "000".to_string(),
                "--tmpfs".to_string(),
                destination.clone(),
                "--remount-ro".to_string(),
                destination,
            ]);
        }
    }
    Ok(())
}

/// Expand deny globs with the launcher's scanner in an explicit command environment.
/// The supplied environment replaces inheritance, including when it is empty.
pub fn expand_unreadable_globs_in_environment(
    patterns: &[String],
    cwd: &Path,
    file_system_policy: &FileSystemSandboxPolicy,
    max_depth: Option<usize>,
    env: &HashMap<String, String>,
    command_cwd: &Path,
) -> Result<Vec<AbsolutePathBuf>> {
    expand_unreadable_globs_with_ripgrep(
        patterns,
        cwd,
        || {
            find_executable_in_search_paths(
                GLOB_SCAN_PROGRAM,
                std::env::split_paths(env.get("PATH")?),
                command_cwd,
                file_system_policy,
                cwd,
            )
        },
        max_depth,
        |command| {
            command.env_clear().envs(env).current_dir(command_cwd);
        },
    )
}

fn expand_unreadable_globs_with_ripgrep(
    patterns: &[String],
    cwd: &Path,
    resolve_scanner: impl FnOnce() -> Option<PathBuf>,
    max_depth: Option<usize>,
    configure_command: impl Fn(&mut Command),
) -> Result<Vec<AbsolutePathBuf>> {
    if patterns.is_empty() || max_depth == Some(0) {
        return Ok(Vec::new());
    }

    let rg_path = resolve_scanner();

    // Group each pattern by the static path prefix before its first glob
    // metacharacter. That keeps scans narrow, avoids searching from `/`, and
    // lets one `rg --files` call handle all patterns under the same root.
    let mut patterns_by_search_root: BTreeMap<AbsolutePathBuf, Vec<String>> = BTreeMap::new();
    for pattern in patterns {
        let Some((search_root, glob)) = split_pattern_for_ripgrep(pattern, cwd) else {
            return Err(CodexErr::Fatal(format!(
                "unreadable glob `{pattern}` cannot be safely expanded; use a pattern with a non-root directory prefix"
            )));
        };
        if search_root.as_path().is_dir() {
            patterns_by_search_root
                .entry(search_root)
                .or_default()
                .push(glob);
        }
    }

    // Record both the logical match and any canonical symlink target. The bwrap
    // overlay needs the resolved target to prevent a readable symlink path from
    // bypassing an unreadable glob match.
    let mut expanded_paths = BTreeSet::new();
    for (search_root, globs) in patterns_by_search_root {
        let paths = match &rg_path {
            Some(rg_path) => ripgrep_files(
                rg_path,
                search_root.as_path(),
                &globs,
                max_depth,
                &configure_command,
            )?,
            None => glob_files(search_root.as_path(), &globs, max_depth)?,
        };
        for path in paths {
            if let Some(target) = canonical_target_if_symlinked_path(path.as_path()) {
                expanded_paths.insert(AbsolutePathBuf::from_absolute_path_checked(target)?);
            }
            expanded_paths.insert(path);
            if expanded_paths.len() > MAX_UNREADABLE_GLOB_MATCHES {
                return Err(CodexErr::Fatal(format!(
                    "unreadable glob expansion for {} matched more than {MAX_UNREADABLE_GLOB_MATCHES} paths",
                    search_root.display()
                )));
            }
        }
    }

    Ok(expanded_paths.into_iter().collect())
}

fn split_pattern_for_ripgrep(pattern: &str, cwd: &Path) -> Option<(AbsolutePathBuf, String)> {
    // Resolve relative patterns once, then split at the first glob
    // metacharacter. The prefix becomes the search root and the suffix stays as
    // the ripgrep glob. Root-level glob scans are intentionally skipped because
    // they are too broad for startup-time sandbox construction.
    let absolute_pattern = AbsolutePathBuf::resolve_path_against_base(pattern, cwd);
    let pattern = absolute_pattern.to_string_lossy();
    let first_glob_index = pattern
        .char_indices()
        .find_map(|(index, ch)| matches!(ch, '*' | '?' | '[' | ']').then_some(index))?;
    let static_prefix = &pattern[..first_glob_index];
    if static_prefix.is_empty() || static_prefix == "/" {
        return None;
    }
    let search_root_end = if static_prefix.ends_with('/') {
        static_prefix.len() - 1
    } else {
        static_prefix.rfind('/').unwrap_or(0)
    };
    let search_root = if search_root_end == 0 {
        PathBuf::from("/")
    } else {
        PathBuf::from(&pattern[..search_root_end])
    };
    let search_root = AbsolutePathBuf::from_absolute_path_checked(search_root).ok()?;
    let glob = escape_unclosed_glob_classes(&pattern[search_root_end + 1..]);
    (!glob.is_empty()).then_some((search_root, glob))
}

fn escape_unclosed_glob_classes(glob: &str) -> String {
    // The filesystem policy accepts an unclosed `[` as a literal. Ripgrep treats
    // that as invalid glob syntax, so escape only the unclosed class opener.
    let mut escaped = String::with_capacity(glob.len());
    let mut chars = glob.chars();

    while let Some(ch) = chars.next() {
        if ch != '[' {
            escaped.push(ch);
            continue;
        }

        let mut class = String::new();
        let mut closed = false;
        for class_ch in chars.by_ref() {
            if class_ch == ']' {
                closed = true;
                break;
            }
            class.push(class_ch);
        }

        if closed {
            escaped.push('[');
            escaped.push_str(&class);
            escaped.push(']');
        } else {
            escaped.push_str(r"\[");
            escaped.push_str(&class);
        }
    }

    escaped
}

fn ripgrep_files(
    rg_path: &Path,
    search_root: &Path,
    globs: &[String],
    max_depth: Option<usize>,
    configure_command: &impl Fn(&mut Command),
) -> Result<Vec<AbsolutePathBuf>> {
    let mut command = Command::new(rg_path);
    configure_command(&mut command);
    // Use `rg --files` rather than shell expansion so dotfiles and ignored files
    // are still considered. A status 1 with no stderr is ripgrep's "no matches"
    // case, not a sandbox construction error.
    command
        .arg("--no-config")
        .arg("--files")
        .arg("--hidden")
        .arg("--no-ignore")
        .arg("--null");
    if let Some(max_depth) = max_depth {
        command.arg("--max-depth").arg(max_depth.to_string());
    }
    for glob in globs {
        command.arg("--glob").arg(glob);
    }
    command.arg("--").arg(search_root);

    /*
     * Prefer ripgrep for unreadable glob expansion because it is fast and
     * already implements the file-walking semantics we want here: include
     * dotfiles, ignore ignore files, and do not recurse through symlinked
     * directories. If the selected `rg` is unavailable at execution time, fall
     * back to the internal globset walker so sandbox construction still masks
     * matching paths. Other ripgrep failures stay fatal so deny-read does not
     * silently weaken.
     */
    let output = match command.output() {
        Ok(output) => output,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return glob_files(search_root, globs, max_depth);
        }
        Err(err) => return Err(err.into()),
    };
    if !output.status.success() {
        if output.status.code() == Some(1) && output.stderr.is_empty() {
            return Ok(Vec::new());
        }

        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CodexErr::Fatal(format!(
            "ripgrep unreadable glob scan failed for {}: {stderr}",
            search_root.display()
        )));
    }

    let paths = output
        .stdout
        .split(|byte| *byte == b'\0')
        .filter(|path| !path.is_empty())
        .map(|path| {
            let path = PathBuf::from(OsString::from_vec(path.to_vec()));
            if path.is_absolute() {
                path
            } else {
                search_root.join(path)
            }
        })
        .map(AbsolutePathBuf::from_absolute_path_checked)
        .collect::<io::Result<Vec<_>>>()?;
    Ok(paths)
}

fn glob_files(
    search_root: &Path,
    globs: &[String],
    max_depth: Option<usize>,
) -> Result<Vec<AbsolutePathBuf>> {
    let mut builder = GlobSetBuilder::new();
    for glob in globs {
        let glob = GlobBuilder::new(glob)
            .literal_separator(true)
            .allow_unclosed_class(true)
            .build()
            .map_err(|err| {
                CodexErr::Fatal(format!(
                    "unreadable glob pattern is invalid for {}: {err}",
                    search_root.display()
                ))
            })?;
        builder.add(glob);
    }
    let glob_set = builder.build().map_err(|err| {
        CodexErr::Fatal(format!(
            "unreadable glob matcher failed for {}: {err}",
            search_root.display()
        ))
    })?;

    let mut paths = Vec::new();
    collect_glob_files(search_root, search_root, &glob_set, max_depth, &mut paths)?;
    Ok(paths)
}

fn collect_glob_files(
    search_root: &Path,
    dir: &Path,
    glob_set: &GlobSet,
    remaining_depth: Option<usize>,
    paths: &mut Vec<AbsolutePathBuf>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        let relative = path.strip_prefix(search_root).unwrap_or(path.as_path());

        if (file_type.is_file() || file_type.is_symlink()) && glob_set.is_match(relative) {
            paths.push(AbsolutePathBuf::from_absolute_path_checked(&path)?);
        }

        if !file_type.is_dir() {
            continue;
        }
        let remaining_depth = match remaining_depth {
            Some(0 | 1) => continue,
            Some(depth) => Some(depth - 1),
            None => None,
        };
        collect_glob_files(search_root, &path, glob_set, remaining_depth, paths)?;
    }
    Ok(())
}

fn path_to_string(path: &Path) -> String {
    path.to_string_lossy().to_string()
}

fn path_depth(path: &Path) -> usize {
    path.components().count()
}

fn canonical_target_if_symlinked_path(path: &Path) -> Option<PathBuf> {
    // Return the fully resolved target only when some path component is a
    // symlink. Callers use this to bind/mask the real filesystem location while
    // leaving ordinary paths in their logical form.
    let mut current = PathBuf::new();
    for component in path.components() {
        use std::path::Component;
        match component {
            Component::RootDir => {
                current.push(Path::new("/"));
                continue;
            }
            Component::CurDir => continue,
            Component::ParentDir => {
                current.pop();
                continue;
            }
            Component::Normal(part) => current.push(part),
            Component::Prefix(_) => continue,
        }

        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(_) => return None,
        };
        if metadata.file_type().is_symlink() {
            let target = fs::canonicalize(path).ok()?;
            if target.as_path() == path {
                return None;
            }
            return Some(target);
        }
    }
    None
}

fn remap_paths_for_symlink_target(paths: Vec<PathBuf>, root: &Path, target: &Path) -> Vec<PathBuf> {
    paths
        .into_iter()
        .map(|path| {
            if let Ok(relative) = path.strip_prefix(root) {
                target.join(relative)
            } else {
                path
            }
        })
        .collect()
}

fn normalize_command_cwd_for_bwrap(command_cwd: &Path) -> PathBuf {
    command_cwd
        .canonicalize()
        .unwrap_or_else(|_| command_cwd.to_path_buf())
}

fn append_mount_target_parent_dir_args(args: &mut Vec<String>, mount_target: &Path, anchor: &Path) {
    let mount_target_dir = if mount_target.is_dir() {
        mount_target
    } else if let Some(parent) = mount_target.parent() {
        parent
    } else {
        return;
    };
    let mut mount_target_dirs: Vec<PathBuf> = mount_target_dir
        .ancestors()
        .take_while(|path| *path != anchor)
        .map(Path::to_path_buf)
        .collect();
    mount_target_dirs.reverse();
    for mount_target_dir in mount_target_dirs {
        args.push("--dir".to_string());
        args.push(path_to_string(&mount_target_dir));
    }
}

/// Append mounts for a read-only path after writable-symlink validation.
fn append_read_only_subpath_args(
    bwrap_args: &mut BwrapArgs,
    subpath: &Path,
    allowed_write_paths: &[PathBuf],
    daemon_directories: &BTreeSet<PathBuf>,
) -> Result<()> {
    if let Some(metadata) = transient_empty_metadata_path(subpath)
        && is_within_allowed_write_paths(subpath, allowed_write_paths)
    {
        // Another concurrent bwrap setup can leave an empty mount target at
        // a missing metadata path. Treat it like the missing case instead of
        // binding that transient host path as the stable source.
        match metadata {
            EmptyProtectedMetadataPath::File(metadata) => {
                append_existing_empty_file_bind_data_args(bwrap_args, subpath, &metadata)?;
            }
            EmptyProtectedMetadataPath::Directory(metadata) => {
                append_existing_empty_directory_args(bwrap_args, subpath, &metadata);
            }
        }
        return Ok(());
    }

    if !subpath.exists() {
        if let Some(first_missing_component) = find_first_non_existent_component(subpath)
            && is_within_allowed_write_paths(&first_missing_component, allowed_write_paths)
        {
            append_missing_read_only_subpath_args(bwrap_args, &first_missing_component)?;
        }
        return Ok(());
    }

    if is_within_allowed_write_paths(subpath, allowed_write_paths) {
        bwrap_args.args.push("--ro-bind".to_string());
        bwrap_args.args.push(path_to_string(subpath));
        bwrap_args.args.push(path_to_string(subpath));
        append_daemon_socket_masks(&mut bwrap_args.args, subpath, daemon_directories)?;
    }
    Ok(())
}

fn append_empty_file_bind_data_args(bwrap_args: &mut BwrapArgs, path: &Path) -> Result<()> {
    // Bubblewrap consumes and closes the descriptor for each bind-data mount.
    let null_file = File::open("/dev/null")?;
    let null_fd = null_file.as_raw_fd().to_string();
    bwrap_args.preserved_files.push(null_file);
    bwrap_args.args.push("--ro-bind-data".to_string());
    bwrap_args.args.push(null_fd);
    bwrap_args.args.push(path_to_string(path));
    Ok(())
}

fn append_empty_directory_args(bwrap_args: &mut BwrapArgs, path: &Path, permissions: &str) {
    bwrap_args.args.push("--perms".to_string());
    bwrap_args.args.push(permissions.to_string());
    bwrap_args.args.push("--tmpfs".to_string());
    bwrap_args.args.push(path_to_string(path));
    bwrap_args.args.push("--remount-ro".to_string());
    bwrap_args.args.push(path_to_string(path));
}

fn append_missing_read_only_subpath_args(bwrap_args: &mut BwrapArgs, path: &Path) -> Result<()> {
    if path.file_name().is_some_and(is_protected_metadata_name) {
        let parent = path
            .parent()
            .ok_or_else(|| CodexErr::Fatal("metadata path must have a parent".to_string()))?;
        // Only the filesystem root cannot be replaced through a writable
        // ancestor. Other foreign parents still need native metadata masks.
        if parent == Path::new("/") && fs::metadata(parent)?.uid() != unsafe { libc::geteuid() } {
            match rustix::fs::accessat(
                rustix::fs::CWD,
                parent,
                rustix::fs::Access::WRITE_OK,
                rustix::fs::AtFlags::EACCESS,
            ) {
                // The sandbox drops capabilities, so host root ownership
                // prevents both metadata creation and changing its permissions.
                Err(rustix::io::Errno::ACCESS) => return Ok(()),
                Ok(()) => {}
                Err(error) => return Err(io::Error::from(error).into()),
            }
        }
        append_empty_directory_args(bwrap_args, path, "555");
        bwrap_args
            .synthetic_mount_targets
            .push(SyntheticMountTarget::missing_empty_directory(path));
        return Ok(());
    }

    append_missing_empty_file_bind_data_args(bwrap_args, path)
}

fn append_ceiling_file_bind_data_args(bwrap_args: &mut BwrapArgs, path: &Path) -> Result<()> {
    append_empty_file_bind_data_args(bwrap_args, path)?;
    bwrap_args
        .synthetic_mount_targets
        .push(SyntheticMountTarget::ceiling_file(path));
    Ok(())
}

fn append_missing_empty_file_bind_data_args(bwrap_args: &mut BwrapArgs, path: &Path) -> Result<()> {
    append_empty_file_bind_data_args(bwrap_args, path)?;
    bwrap_args
        .synthetic_mount_targets
        .push(SyntheticMountTarget::missing(path));
    Ok(())
}

fn append_existing_empty_file_bind_data_args(
    bwrap_args: &mut BwrapArgs,
    path: &Path,
    metadata: &Metadata,
) -> Result<()> {
    append_empty_file_bind_data_args(bwrap_args, path)?;
    bwrap_args
        .synthetic_mount_targets
        .push(SyntheticMountTarget::existing_empty_file(path, metadata));
    Ok(())
}

fn append_existing_empty_directory_args(
    bwrap_args: &mut BwrapArgs,
    path: &Path,
    metadata: &Metadata,
) {
    append_empty_directory_args(bwrap_args, path, "555");
    bwrap_args
        .synthetic_mount_targets
        .push(SyntheticMountTarget::existing_empty_directory(
            path, metadata,
        ));
}

/// A mask is installed at a destination in the sandbox mount namespace. Two
/// read mounts of the same source have independent destinations.
struct DenyMounts<'a> {
    ceiling: &'a [PathBuf],
    read_mounts: HashSet<PathBuf>,
    files: HashSet<PathBuf>,
    overlays: HashMap<PathBuf, FileSystemAccessMode>,
    missing: BTreeSet<PathBuf>,
    track_overlays: bool,
}

impl DenyMounts<'_> {
    /// Follow inherited links inside their own read mount. Its root is an
    /// actual bind destination, even if that spelling is a symlink on the host.
    /// An inherited link may lead into a different mounted destination.
    fn destination(&self, path: &Path) -> Option<PathBuf> {
        let mut spelling = path.to_owned();
        'resolve: for _ in 0..=40 {
            let Some(mount) = spelling.ancestors().find(|p| self.read_mounts.contains(*p)) else {
                // Outside the host binds, the private root can receive the
                // independently requested target mask. An inherited absolute
                // symlink inside a read bind cannot itself be a mountpoint.
                return (!spelling.starts_with("/dev")
                    && !spelling
                        .components()
                        .any(|p| p == std::path::Component::ParentDir)
                    && self.ceiling.iter().any(|deny| spelling.starts_with(deny)))
                .then_some(spelling);
            };
            let mut current = mount.to_owned();
            let mut parts = spelling.strip_prefix(mount).ok()?.components();
            while let Some(part) = parts.next() {
                if part == std::path::Component::ParentDir {
                    if current == mount {
                        return None;
                    }
                    current.pop();
                    continue;
                }
                current.push(part);
                if current.starts_with("/dev") || self.read_mounts.contains(&current) {
                    return None;
                }
                match current.read_link() {
                    Ok(target) => {
                        spelling = current.parent()?.join(target).join(parts.as_path());
                        continue 'resolve;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {}
                    Err(_) => return None,
                }
            }
            return (!current.starts_with("/dev")).then_some(current);
        }
        None
    }

    fn rebind(&mut self, root: &Path, access: FileSystemAccessMode) {
        if !self.track_overlays {
            return;
        }
        let destination = self.destination(root).unwrap_or_else(|| root.to_path_buf());
        self.files
            .retain(|file| !file.starts_with(root) && !file.starts_with(&destination));
        self.overlays
            .retain(|path, _| !path.starts_with(&destination));
        self.overlays.insert(destination, access);
    }

    fn overlay_at(&self, path: &Path) -> Option<(&Path, FileSystemAccessMode)> {
        path.ancestors()
            .find_map(|parent| self.overlays.get_key_value(parent))
            .map(|(mount, access)| (mount.as_path(), *access))
    }

    fn access_at(&self, path: &Path) -> Option<FileSystemAccessMode> {
        self.overlay_at(path).map(|(_, access)| access).or_else(|| {
            path.ancestors()
                .any(|p| self.read_mounts.contains(p))
                .then_some(FileSystemAccessMode::Read)
        })
    }

    // A missing name has no host inode to bind. Use the final parent mount:
    // a writable bind can host a placeholder; a live read-only bind cannot.
    fn apply_missing(&self, args: &mut BwrapArgs) -> Result<()> {
        for path in &self.missing {
            let access = path.parent().and_then(|parent| self.access_at(parent));
            match access {
                Some(FileSystemAccessMode::Write)
                    if path.file_name().is_some_and(is_protected_metadata_name) =>
                {
                    append_empty_directory_args(args, path, "000");
                    args.synthetic_mount_targets
                        .push(SyntheticMountTarget::missing_empty_directory(path));
                }
                Some(FileSystemAccessMode::Write) => {
                    args.args.extend(["--perms".to_owned(), "000".to_owned()]);
                    append_ceiling_file_bind_data_args(args, path)?;
                }
                Some(FileSystemAccessMode::Read) => {
                    return Err(CodexErr::Fatal(
                        "filesystem.deny cannot mask a missing path on a read-only mount on Linux"
                            .to_owned(),
                    ));
                }
                None if path.starts_with("/dev") => return Err(CodexErr::Fatal(
                    "filesystem.deny cannot mask a missing path in the synthetic Linux device tree"
                        .to_owned(),
                )),
                Some(FileSystemAccessMode::Deny) | None => {}
            }
        }
        Ok(())
    }
}

/// Apply a consecutive group of masks. A later writable bind starts a new
/// group so every denial below that bind is installed again.
fn append_unreadable_roots_args(
    bwrap_args: &mut BwrapArgs,
    roots: &[PathBuf],
    allowed_write_paths: &[PathBuf],
    grant_modes: &HashMap<PathBuf, FileSystemAccessMode>,
    masks: &mut DenyMounts,
) -> Result<()> {
    // A shallow alias may point below a deeper mask, or vice versa. Mount by
    // physical depth so the containing directory is handled before its child.
    let mut ordered: Vec<_> = roots
        .iter()
        .map(|root| (root, masks.destination(root)))
        .collect();
    ordered.sort_by_key(|(path, target)| path_depth(target.as_deref().unwrap_or(path)));
    for (root, target) in ordered {
        // Check the logical path even when an earlier mount covers it. Masking
        // the current target of a writable symlink cannot protect its name.
        if let Some(symlink) = first_writable_symlink_component_in_path(root, allowed_write_paths) {
            if masks.ceiling.contains(root) {
                return Err(CodexErr::Fatal(
                    "filesystem.deny cannot cross a writable symbolic link on Linux".to_owned(),
                ));
            }
            return Err(CodexErr::Fatal(format!(
                "cannot enforce sandbox deny-read path {} because it crosses writable symlink {}",
                root.display(),
                symlink.display()
            )));
        }
        // A narrower read grant requests access inside the directory mask.
        // Unlike a writable bind, this planner cannot reopen it later. Keep
        // the nested deny so the native setup rejection is preserved.
        // A directory mask also covers existing children reached through a
        // stable alias. Use both spellings for coverage, keeping the original
        // destination for any mount that still needs to be installed.
        let mut covered = false;
        for path in std::iter::once(root.as_path()).chain(target.as_deref()) {
            let Some((mask, FileSystemAccessMode::Deny)) = masks.overlay_at(path) else {
                continue;
            };
            covered = true;
            if path
                .ancestors()
                .take_while(|p| *p != mask)
                .skip(/*n*/ 1)
                .find_map(|p| grant_modes.get(p))
                == Some(&FileSystemAccessMode::Read)
            {
                covered = false;
                break;
            }
        }
        if covered {
            continue;
        }
        // An inherited link names its target in this mount. An absolute link
        // cannot serve as a mount destination while bubblewrap builds the root.
        let destination = if masks.ceiling.contains(root) {
            target.as_ref().unwrap_or(root)
        } else {
            root
        };
        if masks.ceiling.contains(root)
            && let Some(missing) = first_missing_ceiling_component(root)
        {
            if missing.is_symlink() {
                return Err(CodexErr::Fatal(
                    "filesystem.deny cannot mask a dangling symbolic link on Linux".to_owned(),
                ));
            }
            let destination = missing
                .parent()
                .and_then(|p| masks.destination(p))
                .zip(missing.file_name())
                .map(|(parent, name)| parent.join(name));
            masks.missing.insert(destination.unwrap_or(missing));
            continue;
        }
        if root.exists() {
            if masks.ceiling.contains(root)
                && let Some(target) = &target
                && target.is_file()
                && !masks.files.insert(target.clone())
            {
                continue;
            }
            append_existing_unreadable_path_args(bwrap_args, destination, allowed_write_paths)?;
            if root.is_dir() {
                masks.rebind(destination, FileSystemAccessMode::Deny);
            }
        } else if let Some(missing) = find_first_non_existent_component(root)
            && is_within_allowed_write_paths(&missing, allowed_write_paths)
        {
            append_missing_empty_file_bind_data_args(bwrap_args, &missing)?;
        }
    }
    Ok(())
}

fn append_existing_unreadable_path_args(
    bwrap_args: &mut BwrapArgs,
    unreadable_root: &Path,
    allowed_write_paths: &[PathBuf],
) -> Result<()> {
    if unreadable_root.is_dir() {
        let mut writable_descendants: Vec<&Path> = allowed_write_paths
            .iter()
            .map(PathBuf::as_path)
            .filter(|path| *path != unreadable_root && path.starts_with(unreadable_root))
            .collect();
        bwrap_args.args.push("--perms".to_string());
        // Execute-only perms let the process traverse into explicitly
        // re-opened writable descendants while still hiding the denied
        // directory contents. Plain denied directories with no writable child
        // mounts stay at `000`.
        bwrap_args.args.push(if writable_descendants.is_empty() {
            "000".to_string()
        } else {
            "111".to_string()
        });
        bwrap_args.args.push("--tmpfs".to_string());
        bwrap_args.args.push(path_to_string(unreadable_root));
        // Recreate any writable descendants inside the tmpfs before remounting
        // the denied parent read-only. Otherwise bubblewrap cannot mkdir the
        // nested mount targets after the parent has been frozen.
        writable_descendants.sort_by_key(|path| path_depth(path));
        for writable_descendant in writable_descendants {
            append_mount_target_parent_dir_args(
                &mut bwrap_args.args,
                writable_descendant,
                unreadable_root,
            );
        }
        bwrap_args.args.push("--remount-ro".to_string());
        bwrap_args.args.push(path_to_string(unreadable_root));
        return Ok(());
    }

    bwrap_args.args.push("--perms".to_string());
    bwrap_args.args.push("000".to_string());
    append_empty_file_bind_data_args(bwrap_args, unreadable_root)
}

fn first_missing_ceiling_component(path: &Path) -> Option<PathBuf> {
    let missing = find_first_non_existent_component(path);
    let existing = match &missing {
        Some(name) => name.parent()?,
        None => path,
    };
    if crate::is_active_file_mount_placeholder(existing) {
        Some(existing.to_owned())
    } else {
        missing
    }
}

/// Returns true when `path` is under any allowed writable root.
fn is_within_allowed_write_paths(path: &Path, allowed_write_paths: &[PathBuf]) -> bool {
    allowed_write_paths
        .iter()
        .any(|root| path.starts_with(root))
}

enum EmptyProtectedMetadataPath {
    File(Metadata),
    Directory(Metadata),
}

fn transient_empty_metadata_path(path: &Path) -> Option<EmptyProtectedMetadataPath> {
    if !path.file_name().is_some_and(is_protected_metadata_name) {
        return None;
    }

    let metadata = fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_file() && metadata.len() == 0 {
        return Some(EmptyProtectedMetadataPath::File(metadata));
    }

    if metadata.file_type().is_dir() && directory_is_empty(path) {
        return Some(EmptyProtectedMetadataPath::Directory(metadata));
    }

    None
}

fn directory_is_empty(path: &Path) -> bool {
    let Ok(mut entries) = fs::read_dir(path) else {
        return false;
    };
    entries.next().is_none()
}

fn first_writable_symlink_component_in_path(
    target_path: &Path,
    allowed_write_paths: &[PathBuf],
) -> Option<PathBuf> {
    first_symlink_with_writable_parent(target_path, |parent| {
        is_within_allowed_write_paths(parent, allowed_write_paths)
    })
}

fn first_symlink_with_writable_parent(
    target_path: &Path,
    parent_is_writable: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    /*
     * Walk the logical path and report the first symlink component that lives
     * under a writable root. These symlinks are mutable from inside the sandbox,
     * so any mount or mask based on their resolved target would be racing a path
     * the sandboxed process can change.
     */
    let mut current = PathBuf::new();

    for component in target_path.components() {
        use std::path::Component;
        match component {
            Component::RootDir => {
                current.push(Path::new("/"));
                continue;
            }
            Component::CurDir => continue,
            Component::ParentDir => {
                current.pop();
                continue;
            }
            Component::Normal(part) => current.push(part),
            Component::Prefix(_) => continue,
        }

        let metadata = match std::fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(_) => break,
        };

        // Replacing the link requires write access to its parent. A symlink
        // which is itself the writable root can have an immutable directory entry.
        if metadata.file_type().is_symlink() && current.parent().is_some_and(&parent_is_writable) {
            return Some(current);
        }
    }

    None
}

/// Find the first missing path component while walking `target_path`.
///
/// Mounting `/dev/null` on the first missing component prevents the sandboxed
/// process from creating the protected path hierarchy.
fn find_first_non_existent_component(target_path: &Path) -> Option<PathBuf> {
    let mut current = PathBuf::new();

    for component in target_path.components() {
        use std::path::Component;
        match component {
            Component::RootDir => {
                current.push(Path::new("/"));
                continue;
            }
            Component::CurDir => continue,
            Component::ParentDir => {
                current.pop();
                continue;
            }
            Component::Normal(part) => current.push(part),
            Component::Prefix(_) => continue,
        }

        if !current.exists() {
            return Some(current);
        }
    }

    None
}

#[cfg(test)]
#[path = "bwrap_wslg_tests.rs"]
mod wslg_tests;

#[cfg(test)]
mod tests {
    use super::*;

    use codex_protocol::models::PermissionProfile;
    use codex_protocol::protocol::FileSystemAccessMode;
    use codex_protocol::protocol::FileSystemPath;
    use codex_protocol::protocol::FileSystemSandboxEntry;
    use codex_protocol::protocol::FileSystemSandboxPolicy;
    use codex_protocol::protocol::FileSystemSpecialPath;
    use codex_utils_absolute_path::AbsolutePathBuf;
    use pretty_assertions::assert_eq;
    use tempfile::TempDir;

    fn ceiling_mount_plan(
        grants: &[(&Path, FileSystemAccessMode)],
        deny: &[PathBuf],
        deny_write: &[PathBuf],
    ) -> Result<Vec<String>> {
        let entries = grants
            .iter()
            .copied()
            .chain(
                deny.iter()
                    .map(|p| (p.as_path(), FileSystemAccessMode::Deny)),
            )
            .map(|(path, access)| {
                FileSystemSandboxEntry::new(
                    AbsolutePathBuf::try_from(path)
                        .expect("absolute path")
                        .into(),
                    access,
                )
            })
            .collect();
        create_bwrap_command_args(
            vec!["/bin/true".to_owned()],
            &FileSystemSandboxPolicy::restricted(entries),
            Path::new("/"),
            Path::new("/"),
            BwrapOptions {
                ceiling_deny: deny,
                deny_write,
                ..Default::default()
            },
        )
        .map(|plan| plan.args)
    }

    #[test]
    fn ceiling_mount_plan_finishes_the_private_root_read_only() {
        let temp = TempDir::new().unwrap();
        let grant = temp.path().join("out");
        std::fs::create_dir(&grant).unwrap();
        let absent = temp.path().join("private-name");
        let path = std::slice::from_ref(&absent);
        for (deny, deny_write) in [(path, &[][..]), (&[][..], path)] {
            let args =
                ceiling_mount_plan(&[(&grant, FileSystemAccessMode::Write)], deny, deny_write)
                    .expect("scoped filesystem");
            let root = args
                .windows(2)
                .position(|a| a == ["--remount-ro", "/"])
                .unwrap();
            let grant = path_to_string(&grant);
            assert!(
                args[..root]
                    .windows(3)
                    .any(|a| a == ["--bind", &grant, &grant])
            );
            assert!(args[..root].windows(2).any(|a| a == ["--proc", "/proc"]));
        }
    }

    #[test]
    fn ceiling_mount_plan_follows_a_link_between_scoped_read_mounts() {
        let temp = TempDir::new().unwrap();
        let left = temp.path().join("left");
        let right = temp.path().join("right");
        std::fs::create_dir(&left).unwrap();
        std::fs::create_dir(&right).unwrap();
        let file = right.join("record");
        std::fs::write(&file, []).unwrap();
        let link = left.join("record");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let left_mount = (left.as_path(), FileSystemAccessMode::Read);
        for grants in [
            vec![left_mount],
            vec![left_mount, (right.as_path(), FileSystemAccessMode::Read)],
        ] {
            let args = ceiling_mount_plan(&grants, &[link.clone(), file.clone()], &[]).unwrap();
            if grants.len() == 2 {
                assert_file_masked(&args, &file);
            }
            assert!(
                !args
                    .windows(3)
                    .any(|a| a[0] == "--ro-bind-data" && a[2] == path_to_string(&link)),
                "a read mount inherits the link; its mountpoint is the target"
            );
        }
    }

    #[test]
    fn write_ceiling_mount_plan_accepts_a_link_in_a_read_only_carveout() {
        let temp = TempDir::new().unwrap();
        let readonly = temp.path().join("published");
        std::fs::create_dir(&readonly).unwrap();
        let file = temp.path().join("document");
        std::fs::write(&file, []).unwrap();
        let link = readonly.join("reference");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let args = ceiling_mount_plan(
            &[
                (temp.path(), FileSystemAccessMode::Write),
                (&readonly, FileSystemAccessMode::Read),
            ],
            &[],
            &[link, file.clone()],
        )
        .expect("stable directory entry");
        let file = path_to_string(&file);
        assert!(args.windows(3).any(|a| a == ["--ro-bind", &file, &file]));
    }

    #[test]
    fn ceiling_mount_plan_respects_wsl_interop_mask_boundaries() {
        let interop = PathBuf::from(WSL_INTEROP_DIR);
        let run = PathBuf::from("/run");
        for deny in [&interop, &run].into_iter().filter(|path| path.is_dir()) {
            let entries = vec![
                FileSystemSandboxEntry::new(
                    AbsolutePathBuf::try_from("/").unwrap().into(),
                    FileSystemAccessMode::Read,
                ),
                FileSystemSandboxEntry::new(
                    AbsolutePathBuf::try_from(deny.as_path()).unwrap().into(),
                    FileSystemAccessMode::Deny,
                ),
            ];
            let args = create_bwrap_command_args(
                vec!["/bin/true".to_owned()],
                &FileSystemSandboxPolicy::restricted(entries),
                Path::new("/"),
                Path::new("/"),
                BwrapOptions {
                    ceiling_deny: std::slice::from_ref(deny),
                    mask_wsl_interop: true,
                    ..Default::default()
                },
            )
            .unwrap()
            .args;
            let mask = args
                .windows(2)
                .position(|a| a == ["--remount-ro", &path_to_string(deny)])
                .unwrap();
            assert!(
                !args[mask + 2..]
                    .windows(2)
                    .any(|a| a == ["--tmpfs", WSL_INTEROP_DIR])
            );
        }
        let args = create_bwrap_command_args(
            vec!["/bin/true".to_owned()],
            &PermissionProfile::read_only().file_system_sandbox_policy(),
            Path::new("/"),
            Path::new("/"),
            BwrapOptions {
                deny_write: std::slice::from_ref(&run),
                mask_wsl_interop: true,
                ..Default::default()
            },
        )
        .unwrap()
        .args;
        assert!(
            args.windows(4)
                .any(|a| a == ["--tmpfs", WSL_INTEROP_DIR, "--remount-ro", WSL_INTEROP_DIR])
        );
    }

    #[test]
    fn ceiling_mount_plan_masks_each_separate_read_mount() {
        let temp = TempDir::new().expect("temp dir");
        let real = temp.path().join("real");
        let alias = temp.path().join("alias");
        std::fs::create_dir_all(real.join("hidden")).expect("directory");
        std::os::unix::fs::symlink(&real, &alias).expect("directory alias");
        let args = ceiling_mount_plan(
            &[
                (&real, FileSystemAccessMode::Read),
                (&alias, FileSystemAccessMode::Read),
            ],
            &[real.join("hidden"), alias.join("hidden")],
            &[],
        )
        .expect("plan ceiling mounts");
        for path in [real, alias] {
            let root = path_to_string(&path);
            let hidden = path_to_string(&path.join("hidden"));
            let mount = args
                .windows(3)
                .position(|a| a == ["--ro-bind", &root, &root])
                .expect("read mount");
            assert!(
                args[mount + 3..]
                    .windows(2)
                    .any(|a| a == ["--remount-ro", &hidden]),
                "missing directory mask at {hidden}"
            );
        }
    }

    #[test]
    fn ceiling_mount_plan_keeps_directory_mask_coverage_inside_one_read_mount() {
        let temp = TempDir::new().expect("temp dir");
        let bundle = temp.path().join("bundle");
        let records = bundle.join("records");
        let link = bundle.join("shortcut");
        std::fs::create_dir_all(&records).expect("directory");
        std::fs::write(records.join("item"), []).expect("fixture");
        std::os::unix::fs::symlink("records", &link).expect("directory alias");
        let item = link.join("item");
        let args = ceiling_mount_plan(
            &[(&bundle, FileSystemAccessMode::Read)],
            &[records.clone(), item.clone()],
            &[],
        )
        .expect("plan ceiling mounts");
        assert!(
            args.windows(2)
                .any(|a| a == ["--remount-ro", &path_to_string(&records)])
        );
        assert!(
            !args
                .windows(3)
                .any(|a| a[0] == "--ro-bind-data" && a[2] == path_to_string(&item))
        );
    }

    #[test]
    fn ceiling_mount_plan_caps_write_through_a_stable_root_alias() {
        let temp = TempDir::new().expect("temp dir");
        let real = temp.path().join("real");
        let alias = temp.path().join("alias");
        std::fs::create_dir_all(real.join("records")).expect("directory");
        std::fs::write(real.join("records/entry"), []).expect("fixture");
        std::os::unix::fs::symlink(&real, &alias).expect("directory alias");
        let args = ceiling_mount_plan(
            &[
                (Path::new("/"), FileSystemAccessMode::Read),
                (&alias, FileSystemAccessMode::Write),
            ],
            &[],
            &[real.join("records/entry"), alias.join("records/entry")],
        )
        .expect("plan ceiling mounts");
        let root = path_to_string(&real);
        let record = path_to_string(&real.join("records/entry"));
        let mount = args
            .windows(3)
            .position(|a| a == ["--bind", &root, &root])
            .expect("writable root");
        let parent = path_to_string(&real.join("records"));
        let pin = args[mount + 3..]
            .windows(3)
            .position(|a| a == ["--bind", &parent, &parent])
            .expect("retain writable parent");
        assert!(
            args[mount + 3 + pin + 3..]
                .windows(3)
                .any(|a| a == ["--ro-bind", &record, &record])
        );
    }

    #[test]
    fn ceiling_mount_plan_reuses_file_mask_from_a_writable_bind() {
        let temp = TempDir::new().expect("temp dir");
        let work = temp.path().join("work");
        let alias = temp.path().join("alias");
        let nested = work.join("nested");
        std::fs::create_dir_all(&nested).expect("directory");
        let record = nested.join("record");
        std::fs::write(&record, []).expect("fixture");
        std::os::unix::fs::symlink(&record, &alias).expect("file alias");
        let directory_alias = temp.path().join("directory-alias");
        std::os::unix::fs::symlink(&nested, &directory_alias).expect("directory alias");
        let alias_record = directory_alias.join("record");
        let args = ceiling_mount_plan(
            &[
                (Path::new("/"), FileSystemAccessMode::Read),
                (&work, FileSystemAccessMode::Write),
                (&nested, FileSystemAccessMode::Write),
            ],
            &[record.clone(), alias.clone(), alias_record.clone()],
            &[],
        )
        .expect("plan ceiling mounts");
        let root = path_to_string(&work);
        let mount = args
            .windows(3)
            .position(|a| a == ["--bind", &root, &root])
            .expect("writable root");
        let nested = path_to_string(&nested);
        let rebound = args
            .windows(3)
            .rposition(|a| a == ["--bind", &nested, &nested])
            .expect("nested writable root");
        assert_file_masked(&args[mount + 3..rebound], &record);
        assert_file_masked(&args[rebound + 3..], &record);
        for path in [alias, alias_record] {
            assert!(
                !args
                    .windows(3)
                    .any(|a| a[0] == "--ro-bind-data" && a[2] == path_to_string(&path)),
                "unexpected additional file mask at {}",
                path.display()
            );
        }
    }

    #[test]
    fn ceiling_mount_plan_caps_a_canonicalized_top_level_write_grant() {
        let bin = Path::new("/bin");
        if !bin.is_symlink() {
            return; // This layout is specific to systems with a merged /usr.
        }
        let name = TempDir::new().expect("unique fixture name");
        let relative = name.path().file_name().expect("name");
        let logical = bin.join(relative);
        let physical = bin.canonicalize().expect("canonical bin").join(relative);
        let args = ceiling_mount_plan(
            &[(bin, FileSystemAccessMode::Write)],
            &[],
            &[logical, physical.clone()],
        )
        .expect("plan write carveout");
        assert_empty_file_bound_without_perms(&args, &physical);
    }

    #[test]
    fn ceiling_mount_plan_masks_an_absolute_directory_alias_at_its_destination() {
        let temp = TempDir::new().expect("temp dir");
        let real = temp.path().join("target");
        let alias = temp.path().join("alias");
        std::fs::create_dir(&real).expect("directory");
        std::os::unix::fs::symlink(&real, &alias).expect("absolute alias");
        let args = ceiling_mount_plan(
            &[(Path::new("/"), FileSystemAccessMode::Read)],
            &[alias.clone(), real.clone()],
            &[],
        )
        .expect("plan directory mask");
        assert!(
            args.windows(2)
                .any(|a| a == ["--tmpfs", &path_to_string(&real)])
        );
        assert!(
            !args
                .windows(2)
                .any(|a| a == ["--tmpfs", &path_to_string(&alias)])
        );
    }

    #[test]
    fn ceiling_mount_plan_rejects_a_missing_full_deny_on_a_read_only_mount() {
        let temp = TempDir::new().expect("temp dir");
        let directory = temp.path().join("documents");
        std::fs::create_dir(&directory).expect("read-only directory");
        let absent = directory.join("private-record");
        let read = (directory.as_path(), FileSystemAccessMode::Read);
        for grants in [
            vec![read],
            vec![(temp.path(), FileSystemAccessMode::Write), read],
        ] {
            let error = ceiling_mount_plan(&grants, std::slice::from_ref(&absent), &[])
                .expect_err("reject a live read mount without a mask");
            assert_eq!(
                error.to_string(),
                "Fatal error: filesystem.deny cannot mask a missing path on a read-only mount on Linux"
            );
        }
    }

    #[test]
    fn ceiling_mount_plan_uses_an_unreadable_placeholder_for_a_missing_full_deny() {
        let temp = TempDir::new().expect("temp dir");
        let absent = temp.path().join("record");
        let args = ceiling_mount_plan(
            &[(temp.path(), FileSystemAccessMode::Write)],
            std::slice::from_ref(&absent),
            &[],
        )
        .expect("plan missing full deny");
        assert_file_masked(&args, &absent);
    }

    #[test]
    fn default_unreadable_glob_scan_has_no_depth_cap() {
        assert_eq!(BwrapOptions::default().glob_scan_max_depth, None);
    }

    #[test]
    fn pid_inheritance_and_legacy_proc_modes_read_only() {
        assert_pid_namespace_args(&PermissionProfile::read_only().file_system_sandbox_policy());
    }

    #[test]
    fn pid_inheritance_and_legacy_proc_modes_full_filesystem() {
        assert_pid_namespace_args(&FileSystemSandboxPolicy::unrestricted());
    }

    fn assert_pid_namespace_args(policy: &FileSystemSandboxPolicy) {
        for (mount_proc, inherit_pid_namespace) in [(true, false), (false, false), (false, true)] {
            let args = create_bwrap_command_args(
                vec!["/bin/true".to_string()],
                policy,
                Path::new("/"),
                Path::new("/"),
                BwrapOptions {
                    mount_proc,
                    inherit_pid_namespace,
                    network_mode: BwrapNetworkMode::Isolated,
                    ..Default::default()
                },
            )
            .expect("create bwrap args")
            .args;

            assert_eq!(
                args.iter().any(|arg| arg == "--unshare-pid"),
                !inherit_pid_namespace
            );
            assert_eq!(args.iter().any(|arg| arg == "--proc"), mount_proc);
            assert!(args.iter().any(|arg| arg == "--unshare-user"));
            assert!(args.iter().any(|arg| arg == "--unshare-ipc"));
            assert!(args.iter().any(|arg| arg == "--unshare-net"));
            assert!(args.windows(2).any(|args| args == ["--cap-drop", "ALL"]));
        }
    }

    fn unreadable_glob_entry(pattern: String) -> FileSystemSandboxEntry {
        FileSystemSandboxEntry {
            path: FileSystemPath::GlobPattern { pattern },
            access: FileSystemAccessMode::Deny,
            missing_path_behavior: None,
        }
    }

    fn default_policy_with_unreadable_glob(pattern: String) -> FileSystemSandboxPolicy {
        let mut policy = FileSystemSandboxPolicy::default();
        policy.entries.push(unreadable_glob_entry(pattern));
        policy
    }

    #[test]
    fn full_disk_write_full_network_returns_unwrapped_command() {
        let command = vec!["/bin/true".to_string()];
        let args = create_bwrap_command_args(
            command.clone(),
            &FileSystemSandboxPolicy::unrestricted(),
            Path::new("/"),
            Path::new("/"),
            BwrapOptions {
                mount_proc: true,
                network_mode: BwrapNetworkMode::FullAccess,
                ..Default::default()
            },
        )
        .expect("create bwrap args");

        assert_eq!(args.args, command);
    }

    #[test]
    fn full_disk_write_proxy_only_keeps_full_filesystem_but_unshares_network() {
        let command = vec!["/bin/true".to_string()];
        let args = create_bwrap_command_args(
            command,
            &FileSystemSandboxPolicy::unrestricted(),
            Path::new("/"),
            Path::new("/"),
            BwrapOptions {
                mount_proc: true,
                network_mode: BwrapNetworkMode::ProxyOnly,
                ..Default::default()
            },
        )
        .expect("create bwrap args");

        assert_eq!(
            args.args,
            vec![
                "--new-session".to_string(),
                "--die-with-parent".to_string(),
                "--bind".to_string(),
                "/".to_string(),
                "/".to_string(),
                "--dev".to_string(),
                "/dev".to_string(),
                "--bind-try".to_string(),
                "/dev/shm".to_string(),
                "/dev/shm".to_string(),
                "--unshare-user".to_string(),
                "--unshare-ipc".to_string(),
                "--unshare-pid".to_string(),
                "--unshare-net".to_string(),
                "--proc".to_string(),
                "/proc".to_string(),
                "--cap-drop".to_string(),
                "ALL".to_string(),
                "--".to_string(),
                "/bin/true".to_string(),
            ]
        );
    }

    #[test]
    fn full_disk_write_with_unreadable_glob_still_wraps_and_masks_match() {
        if !ripgrep_available() {
            return;
        }

        let temp_dir = TempDir::new().expect("temp dir");
        let root_env = temp_dir.path().join(".env");
        std::fs::write(&root_env, "secret").expect("write env");
        let root_alias = temp_dir.path().join("root-alias");
        std::os::unix::fs::symlink("/", &root_alias).expect("create root symlink");
        let policy = FileSystemSandboxPolicy::restricted(vec![
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::Root,
                },
                access: FileSystemAccessMode::Write,
                missing_path_behavior: None,
            },
            unreadable_glob_entry(format!("{}/**/*.env", temp_dir.path().display())),
            FileSystemSandboxEntry::new(
                AbsolutePathBuf::from_absolute_path(root_alias)
                    .expect("absolute root alias")
                    .into(),
                FileSystemAccessMode::Write,
            ),
            FileSystemSandboxEntry::new(
                AbsolutePathBuf::try_from("/dev/zero")
                    .expect("device path")
                    .into(),
                FileSystemAccessMode::Deny,
            ),
        ]);
        let command = vec!["/bin/true".to_string()];

        let args = create_bwrap_command_args(
            command.clone(),
            &policy,
            temp_dir.path(),
            temp_dir.path(),
            BwrapOptions::default(),
        )
        .expect("create bwrap args");

        assert_ne!(
            args.args, command,
            "full-write policy with unreadable globs must still use bwrap"
        );
        assert_file_masked(&args.args, &root_env);
        assert_file_masked(&args.args, Path::new("/dev/zero"));
        assert_eq!(
            args.args
                .windows(3)
                .filter(|window| *window == ["--bind", "/", "/"])
                .count(),
            1,
        );
        let writable_root = args
            .args
            .windows(3)
            .position(|window| window == ["--bind", "/", "/"])
            .expect("writable root");
        let devices = args
            .args
            .windows(5)
            .rposition(|window| window == ["--dev", "/dev", "--bind-try", "/dev/shm", "/dev/shm"])
            .expect("minimal device tree with shared memory");
        let device_mask = args
            .args
            .windows(3)
            .position(|window| window[0] == "--ro-bind-data" && window[2] == "/dev/zero")
            .expect("explicit device deny mask");
        assert!(writable_root < devices && devices < device_mask);
    }

    #[cfg(unix)]
    #[test]
    fn restricted_policy_chdirs_to_canonical_command_cwd() {
        let temp_dir = TempDir::new().expect("temp dir");
        let real_root = temp_dir.path().join("real");
        let real_subdir = real_root.join("subdir");
        let link_root = temp_dir.path().join("link");
        std::fs::create_dir_all(&real_subdir).expect("create real subdir");
        std::os::unix::fs::symlink(&real_root, &link_root).expect("create symlinked root");

        let sandbox_policy_cwd = AbsolutePathBuf::from_absolute_path(&link_root)
            .expect("absolute symlinked root")
            .to_path_buf();
        let command_cwd = link_root.join("subdir");
        let canonical_command_cwd = real_subdir
            .canonicalize()
            .expect("canonicalize command cwd");
        let policy = FileSystemSandboxPolicy::restricted(vec![
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::Minimal,
                },
                access: FileSystemAccessMode::Read,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::project_roots(/*subpath*/ None),
                },
                access: FileSystemAccessMode::Write,
                missing_path_behavior: None,
            },
        ]);

        let args = create_bwrap_command_args(
            vec!["/bin/true".to_string()],
            &policy,
            sandbox_policy_cwd.as_path(),
            &command_cwd,
            BwrapOptions::default(),
        )
        .expect("create bwrap args");
        let canonical_sandbox_cwd = path_to_string(
            &real_root
                .canonicalize()
                .expect("canonicalize sandbox policy cwd"),
        );
        let canonical_command_cwd = path_to_string(&canonical_command_cwd);
        let link_sandbox_cwd = path_to_string(&link_root);
        let link_command_cwd = path_to_string(&command_cwd);

        assert!(
            args.args
                .windows(2)
                .any(|window| { window == ["--chdir", canonical_command_cwd.as_str()] })
        );
        assert!(args.args.windows(3).any(|window| {
            window
                == [
                    "--ro-bind",
                    canonical_sandbox_cwd.as_str(),
                    canonical_sandbox_cwd.as_str(),
                ]
        }));
        assert!(
            !args
                .args
                .windows(2)
                .any(|window| { window == ["--chdir", link_command_cwd.as_str()] })
        );
        assert!(!args.args.windows(3).any(|window| {
            window
                == [
                    "--ro-bind",
                    link_sandbox_cwd.as_str(),
                    link_sandbox_cwd.as_str(),
                ]
        }));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_writable_roots_bind_real_target_and_remap_carveouts() {
        let temp_dir = TempDir::new().expect("temp dir");
        let real_root = temp_dir.path().join("real");
        let link_root = temp_dir.path().join("link");
        let blocked = real_root.join("blocked");
        std::fs::create_dir_all(&blocked).expect("create blocked dir");
        std::os::unix::fs::symlink(&real_root, &link_root).expect("create symlinked root");

        let link_root =
            AbsolutePathBuf::from_absolute_path(&link_root).expect("absolute symlinked root");
        let link_blocked = link_root.join("blocked");
        let real_root_str = path_to_string(&real_root);
        let real_blocked_str = path_to_string(&blocked);
        let policy = FileSystemSandboxPolicy::restricted(vec![
            FileSystemSandboxEntry {
                path: link_root.into(),
                access: FileSystemAccessMode::Write,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: link_blocked.into(),
                access: FileSystemAccessMode::Deny,
                missing_path_behavior: None,
            },
        ]);

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");

        assert!(args.args.windows(3).any(|window| {
            window == ["--bind", real_root_str.as_str(), real_root_str.as_str()]
        }));
        assert!(args.args.windows(6).any(|window| {
            window
                == [
                    "--perms",
                    "000",
                    "--tmpfs",
                    real_blocked_str.as_str(),
                    "--remount-ro",
                    real_blocked_str.as_str(),
                ]
        }));
    }

    #[cfg(unix)]
    #[test]
    fn writable_roots_under_symlinked_ancestors_bind_real_target() {
        let temp_dir = TempDir::new().expect("temp dir");
        let logical_home = temp_dir.path().join("home");
        let real_codex = temp_dir.path().join("real-codex");
        let logical_codex = logical_home.join(".codex");
        let real_memories = real_codex.join("memories");
        let logical_memories = logical_codex.join("memories");
        std::fs::create_dir_all(&logical_home).expect("create logical home");
        std::fs::create_dir_all(&real_memories).expect("create memories dir");
        std::os::unix::fs::symlink(&real_codex, &logical_codex)
            .expect("create symlinked codex home");

        let logical_memories_root =
            AbsolutePathBuf::from_absolute_path(&logical_memories).expect("absolute memories");
        let real_memories_str = path_to_string(&real_memories);
        let logical_memories_str = path_to_string(&logical_memories);
        let policy = FileSystemSandboxPolicy::restricted(vec![FileSystemSandboxEntry {
            path: logical_memories_root.into(),
            access: FileSystemAccessMode::Write,
            missing_path_behavior: None,
        }]);

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");

        assert!(args.args.windows(3).any(|window| {
            window
                == [
                    "--bind",
                    real_memories_str.as_str(),
                    real_memories_str.as_str(),
                ]
        }));
        assert!(!args.args.windows(3).any(|window| {
            window
                == [
                    "--bind",
                    logical_memories_str.as_str(),
                    logical_memories_str.as_str(),
                ]
        }));
    }

    #[cfg(unix)]
    #[test]
    fn protected_symlinked_directory_subpaths_fail_closed() {
        let temp_dir = TempDir::new().expect("temp dir");
        let root = temp_dir.path().join("root");
        let agents_target = root.join("agents-target");
        let agents_link = root.join(".agents");
        std::fs::create_dir_all(&agents_target).expect("create agents target");
        std::os::unix::fs::symlink(&agents_target, &agents_link).expect("create symlinked .agents");

        let root = AbsolutePathBuf::from_absolute_path(&root).expect("absolute root");
        let agents_link_str = path_to_string(&agents_link);
        let mut policy = FileSystemSandboxPolicy::restricted(vec![FileSystemSandboxEntry {
            path: root.into(),
            access: FileSystemAccessMode::Write,
            missing_path_behavior: None,
        }]);
        policy.entries.push(FileSystemSandboxEntry::new(
            AbsolutePathBuf::from_absolute_path(&agents_link)
                .expect("absolute protected path")
                .into(),
            FileSystemAccessMode::Read,
        ));

        let err = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect_err("protected symlinked subpath should fail closed");
        let message = err.to_string();

        assert!(
            message.contains("cannot enforce sandbox read-only path"),
            "{message}"
        );
        assert!(message.contains(&agents_link_str), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_writable_roots_nested_symlink_escape_paths_fail_closed() {
        let temp_dir = TempDir::new().expect("temp dir");
        let real_root = temp_dir.path().join("real");
        let link_root = temp_dir.path().join("link");
        let outside = temp_dir.path().join("outside-private");
        let linked_private = real_root.join("linked-private");
        std::fs::create_dir_all(&real_root).expect("create real root");
        std::fs::create_dir_all(&outside).expect("create outside dir");
        std::os::unix::fs::symlink(&real_root, &link_root).expect("create symlinked root");
        std::os::unix::fs::symlink(&outside, &linked_private)
            .expect("create nested escape symlink");

        let link_root =
            AbsolutePathBuf::from_absolute_path(&link_root).expect("absolute symlinked root");
        let link_private = link_root.join("linked-private");
        let real_linked_private_str = path_to_string(&linked_private);
        let policy = FileSystemSandboxPolicy::restricted(vec![
            FileSystemSandboxEntry {
                path: link_root.into(),
                access: FileSystemAccessMode::Write,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: link_private.into(),
                access: FileSystemAccessMode::Deny,
                missing_path_behavior: None,
            },
        ]);

        let err = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect_err("deny-read path crossing writable symlink should fail closed");
        let message = err.to_string();

        assert!(
            message.contains("cannot enforce sandbox deny-read path"),
            "{message}"
        );
        assert!(message.contains(&real_linked_private_str), "{message}");
    }

    #[test]
    fn registry_protection_precedes_denied_parent_mask() {
        let registry_root = &MountRegistry::current().shared;
        let temp_root = registry_root.parent().expect("registry parent");
        let policy = FileSystemSandboxPolicy::restricted(vec![
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::Root,
                },
                access: FileSystemAccessMode::Write,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: AbsolutePathBuf::try_from(temp_root)
                    .expect("absolute temp root")
                    .into(),
                access: FileSystemAccessMode::Deny,
                missing_path_behavior: None,
            },
        ]);

        let args = create_filesystem_args(&policy, Path::new("/"), BwrapOptions::default())
            .expect("filesystem args");
        let registry_path = path_to_string(registry_root);
        let temp_path = path_to_string(temp_root);
        let registry_bind = args
            .args
            .windows(3)
            .position(|args| args == ["--ro-bind", registry_path.as_str(), registry_path.as_str()]);
        let temp_mask = args
            .args
            .windows(2)
            .position(|args| args == ["--tmpfs", temp_path.as_str()]);
        assert!(
            registry_bind.expect("registry read-only bind") < temp_mask.expect("temp deny mask"),
            "registry protection must not reopen denied temp paths"
        );
    }

    #[test]
    fn missing_read_only_subpath_uses_empty_file_bind_data() {
        let temp_dir = TempDir::new().expect("temp dir");
        let workspace = temp_dir.path().join("workspace");
        let blocked = workspace.join("blocked");
        let second_blocked = workspace.join("second-blocked");
        std::fs::create_dir_all(&workspace).expect("create workspace");

        let workspace_root =
            AbsolutePathBuf::from_absolute_path(&workspace).expect("absolute workspace");
        let blocked_root = AbsolutePathBuf::from_absolute_path(&blocked).expect("absolute blocked");
        let policy = FileSystemSandboxPolicy::restricted(vec![
            FileSystemSandboxEntry {
                path: workspace_root.into(),
                access: FileSystemAccessMode::Write,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: blocked_root.into(),
                access: FileSystemAccessMode::Read,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: AbsolutePathBuf::from_absolute_path(&second_blocked)
                    .expect("absolute second blocked")
                    .into(),
                access: FileSystemAccessMode::Read,
                missing_path_behavior: None,
            },
        ]);

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");

        assert_empty_file_bound_without_perms(&args.args, &blocked);
        assert_empty_file_bound_without_perms(&args.args, &second_blocked);
        assert_eq!(args.preserved_files.len(), 2);
        assert_bind_data_uses_distinct_preserved_fds(&args);
        assert_eq!(
            synthetic_mount_target_paths(&args),
            vec![blocked.clone(), second_blocked.clone(),]
        );
        assert!(
            !blocked.exists() && !second_blocked.exists(),
            "missing path mask should not materialize host-side metadata paths at arg construction time",
        );
    }

    #[test]
    fn transient_empty_preserved_file_uses_empty_file_bind_data() {
        let temp_dir = TempDir::new().expect("temp dir");
        let workspace = temp_dir.path().join("workspace");
        let dot_git = workspace.join(".git");
        std::fs::create_dir_all(&workspace).expect("create workspace");
        File::create(&dot_git).expect("create empty .git file");

        let workspace_root =
            AbsolutePathBuf::from_absolute_path(&workspace).expect("absolute workspace");
        let mut policy = FileSystemSandboxPolicy::restricted(vec![FileSystemSandboxEntry {
            path: workspace_root.into(),
            access: FileSystemAccessMode::Write,
            missing_path_behavior: None,
        }]);
        // Match the ordinary read-all baseline so this case exercises the
        // metadata mask without an independent readable-file bind.
        policy.entries.push(FileSystemSandboxEntry::new(
            FileSystemPath::Special {
                value: FileSystemSpecialPath::Root,
            },
            FileSystemAccessMode::Read,
        ));
        policy.entries.push(FileSystemSandboxEntry::new(
            AbsolutePathBuf::from_absolute_path(&dot_git)
                .expect("absolute protected path")
                .into(),
            FileSystemAccessMode::Read,
        ));

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");
        let dot_git_str = path_to_string(&dot_git);

        assert_empty_file_bound_without_perms(&args.args, &dot_git);
        assert_eq!(synthetic_mount_target_paths(&args), vec![dot_git.clone(),]);
        assert!(
            !args
                .args
                .windows(3)
                .any(|window| window == ["--ro-bind", dot_git_str.as_str(), dot_git_str.as_str()]),
            "transient empty preserved file should not be treated as a stable bind source",
        );
        let metadata = std::fs::symlink_metadata(&dot_git).expect("stat .git");
        assert!(
            !args.synthetic_mount_targets[0].should_remove_after_bwrap(&metadata),
            "pre-existing empty preserved files must not be cleaned up as synthetic targets",
        );
    }

    #[test]
    fn missing_child_git_under_parent_repo_is_mounted_read_only() {
        let temp_dir = TempDir::new().expect("temp dir");
        let repo = temp_dir.path().join("repo");
        let workspace = repo.join("workspace");
        let dot_git = workspace.join(".git");
        std::fs::create_dir_all(repo.join(".git")).expect("create parent .git");
        std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
        std::fs::create_dir_all(&workspace).expect("create workspace");

        let workspace_root =
            AbsolutePathBuf::from_absolute_path(&workspace).expect("absolute workspace");
        let mut policy = FileSystemSandboxPolicy::restricted(vec![FileSystemSandboxEntry {
            path: workspace_root.into(),
            access: FileSystemAccessMode::Write,
            missing_path_behavior: None,
        }]);
        policy.entries.push(FileSystemSandboxEntry::new(
            AbsolutePathBuf::from_absolute_path(&dot_git)
                .expect("absolute protected path")
                .into(),
            FileSystemAccessMode::Read,
        ));

        let args = create_filesystem_args(&policy, &workspace, BwrapOptions::default())
            .expect("filesystem args");
        assert_empty_directory_mounted_read_only(&args.args, &dot_git);
        assert_eq!(synthetic_mount_target_paths(&args), vec![dot_git,],);
        assert!(
            protected_create_target_paths(&args).is_empty(),
            "missing child .git should be mount protected before command execution",
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_missing_child_git_under_parent_repo_mounts_effective_path_read_only() {
        let temp_dir = TempDir::new().expect("temp dir");
        let repo = temp_dir.path().join("repo");
        let workspace = repo.join("workspace");
        let link_repo = temp_dir.path().join("link-repo");
        let link_workspace = link_repo.join("workspace");
        let dot_git = workspace.join(".git");
        std::fs::create_dir_all(repo.join(".git")).expect("create parent .git");
        std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
        std::fs::create_dir_all(&workspace).expect("create workspace");
        std::os::unix::fs::symlink(&repo, &link_repo).expect("create symlinked repo");

        let link_workspace_root = AbsolutePathBuf::from_absolute_path(&link_workspace)
            .expect("absolute symlinked workspace");
        let mut policy = FileSystemSandboxPolicy::restricted(vec![FileSystemSandboxEntry {
            path: link_workspace_root.into(),
            access: FileSystemAccessMode::Write,
            missing_path_behavior: None,
        }]);
        policy.entries.push(FileSystemSandboxEntry::new(
            AbsolutePathBuf::from_absolute_path(&link_workspace.join(".git"))
                .expect("absolute protected path")
                .into(),
            FileSystemAccessMode::Read,
        ));

        let args = create_filesystem_args(&policy, &link_workspace, BwrapOptions::default())
            .expect("filesystem args");
        assert_empty_directory_mounted_read_only(&args.args, &dot_git);
        assert_eq!(synthetic_mount_target_paths(&args), vec![dot_git,],);
        assert!(
            protected_create_target_paths(&args).is_empty(),
            "symlinked missing child .git should be mount protected before command execution",
        );
    }

    #[test]
    fn ignores_missing_writable_roots() {
        let temp_dir = TempDir::new().expect("temp dir");
        let existing_root = temp_dir.path().join("existing");
        let missing_root = temp_dir.path().join("missing");
        std::fs::create_dir(&existing_root).expect("create existing root");

        let policy = FileSystemSandboxPolicy::workspace_write(
            &[
                AbsolutePathBuf::try_from(existing_root.as_path()).expect("absolute existing root"),
                AbsolutePathBuf::try_from(missing_root.as_path()).expect("absolute missing root"),
            ],
            /*exclude_tmpdir_env_var*/ true,
            /*exclude_slash_tmp*/ true,
        );

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");
        let existing_root = path_to_string(&existing_root);
        let missing_root = path_to_string(&missing_root);

        assert!(
            args.args.windows(3).any(|window| {
                window == ["--bind", existing_root.as_str(), existing_root.as_str()]
            }),
            "existing writable root should be rebound writable",
        );
        assert!(
            !args.args.iter().any(|arg| arg == &missing_root),
            "missing writable root should be skipped",
        );
    }

    #[test]
    fn missing_project_root_metadata_carveouts_use_metadata_path_masks() {
        let temp_dir = TempDir::new().expect("temp dir");
        let policy = FileSystemSandboxPolicy::restricted(vec![
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::Root,
                },
                access: FileSystemAccessMode::Read,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::project_roots(/*subpath*/ None),
                },
                access: FileSystemAccessMode::Write,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::project_roots(Some(".git".into())),
                },
                access: FileSystemAccessMode::Read,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::project_roots(Some(".agents".into())),
                },
                access: FileSystemAccessMode::Read,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::project_roots(Some(".codex".into())),
                },
                access: FileSystemAccessMode::Read,
                missing_path_behavior: None,
            },
        ]);

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");
        let dot_git = path_to_string(&temp_dir.path().join(".git"));
        let dot_agents = path_to_string(&temp_dir.path().join(".agents"));
        let dot_codex = path_to_string(&temp_dir.path().join(".codex"));

        assert_empty_directory_mounted_read_only(&args.args, Path::new(&dot_git));
        assert_empty_directory_mounted_read_only(&args.args, Path::new(&dot_agents));
        assert_empty_directory_mounted_read_only(&args.args, Path::new(&dot_codex));
        assert!(args.preserved_files.is_empty());
        let synthetic_targets = synthetic_mount_target_paths(&args);
        assert!(synthetic_targets.contains(&PathBuf::from(&dot_git)));
        assert!(synthetic_targets.contains(&PathBuf::from(&dot_agents)));
        assert!(synthetic_targets.contains(&PathBuf::from(&dot_codex)));
        assert_eq!(
            protected_create_target_paths(&args),
            Vec::<PathBuf>::new(),
            "missing protected metadata paths should fail at creation time through read-only mounts",
        );
    }

    #[test]
    fn missing_user_project_root_subpath_rules_are_still_enforced() {
        let temp_dir = TempDir::new().expect("temp dir");
        let policy = FileSystemSandboxPolicy::restricted(vec![
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::Root,
                },
                access: FileSystemAccessMode::Read,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::project_roots(/*subpath*/ None),
                },
                access: FileSystemAccessMode::Write,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::project_roots(Some(".vscode".into())),
                },
                access: FileSystemAccessMode::Read,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::project_roots(Some(".secrets".into())),
                },
                access: FileSystemAccessMode::Deny,
                missing_path_behavior: None,
            },
        ]);

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");
        let dot_vscode = path_to_string(&temp_dir.path().join(".vscode"));
        let dot_secrets = path_to_string(&temp_dir.path().join(".secrets"));

        assert_empty_file_bound_without_perms(&args.args, Path::new(&dot_vscode));
        assert_empty_file_bound_without_perms(&args.args, Path::new(&dot_secrets));
    }

    #[test]
    fn mounts_dev_before_writable_dev_binds() {
        let temp_dir = TempDir::new().expect("temp dir");
        let mut sandbox_policy = FileSystemSandboxPolicy::workspace_write(
            &[
                AbsolutePathBuf::try_from(Path::new("/")).expect("root path"),
                AbsolutePathBuf::try_from(Path::new("/dev")).expect("/dev path"),
            ],
            /*exclude_tmpdir_env_var*/ true,
            /*exclude_slash_tmp*/ true,
        );
        // Root metadata ownership is unrelated to device mount ordering.
        // Keep metadata assertions under the owned temporary workspace.
        for name in [".git", ".agents", ".codex", ".aws"] {
            sandbox_policy.entries.push(FileSystemSandboxEntry::new(
                AbsolutePathBuf::from_absolute_path(Path::new("/").join(name))
                    .expect("metadata path")
                    .into(),
                FileSystemAccessMode::Write,
            ));
        }

        let args =
            create_filesystem_args(&sandbox_policy, temp_dir.path(), BwrapOptions::default())
                .expect("bwrap fs args");
        assert!(args.preserved_files.is_empty());
        assert_eq!(
            synthetic_mount_target_paths(&args),
            vec![
                temp_dir.path().join(".aws"),
                temp_dir.path().join(".git"),
                temp_dir.path().join(".agents"),
                temp_dir.path().join(".codex"),
            ]
        );
        let dev_mounts = args
            .args
            .windows(2)
            .enumerate()
            .filter_map(|(index, args)| (args == ["--dev", "/dev"]).then_some(index))
            .collect::<Vec<_>>();
        let [initial_dev_mount, restored_dev_mount] = dev_mounts.as_slice() else {
            panic!("expected exactly two /dev mounts, got {dev_mounts:?}");
        };
        let root_bind = args
            .args
            .windows(3)
            .position(|args| args == ["--bind", "/", "/"])
            .expect("root bind");
        let dev_bind = args
            .args
            .windows(3)
            .position(|args| args == ["--bind", "/dev", "/dev"])
            .expect("/dev bind");
        assert!(*initial_dev_mount < root_bind && root_bind < *restored_dev_mount);
        assert!(*restored_dev_mount < dev_bind);
    }

    #[test]
    fn non_utf8_daemon_socket_mask_path_is_rejected() {
        let daemon_directory =
            PathBuf::from(OsString::from_vec(b"/tmp/codex-daemon-\xff".to_vec()));
        assert!(
            append_daemon_socket_masks(
                &mut Vec::new(),
                Path::new("/"),
                &BTreeSet::from([daemon_directory]),
            )
            .is_err()
        );
    }

    #[test]
    fn read_only_tmp_carveout_keeps_daemon_sockets_masked() {
        let policy = FileSystemSandboxPolicy::restricted(
            [
                ("/", FileSystemAccessMode::Write),
                ("/tmp", FileSystemAccessMode::Read),
            ]
            .into_iter()
            .map(|(path, access)| {
                FileSystemSandboxEntry::new(
                    AbsolutePathBuf::from_absolute_path(path).unwrap().into(),
                    access,
                )
            })
            .collect(),
        );
        let args = create_filesystem_args(&policy, Path::new("/"), BwrapOptions::default())
            .expect("filesystem args");
        let tmp_bind = args
            .args
            .windows(3)
            .position(|window| window == ["--ro-bind", "/tmp", "/tmp"])
            .expect("read-only tmp bind");
        let daemon_directory =
            path_to_string(&codex_uds::shared_daemon_socket_directory().unwrap());
        assert_eq!(
            &args.args[tmp_bind + 3..tmp_bind + 9],
            [
                "--perms",
                "000",
                "--tmpfs",
                &daemon_directory,
                "--remount-ro",
                &daemon_directory
            ],
        );
    }

    #[test]
    fn restricted_read_only_uses_scoped_read_roots_instead_of_erroring() {
        let temp_dir = TempDir::new().expect("temp dir");
        let readable_root = temp_dir.path().join("readable");
        std::fs::create_dir(&readable_root).expect("create readable root");

        let policy = FileSystemSandboxPolicy::restricted(vec![FileSystemSandboxEntry {
            path: AbsolutePathBuf::try_from(readable_root.as_path())
                .expect("absolute readable root")
                .into(),
            access: FileSystemAccessMode::Read,
            missing_path_behavior: None,
        }]);

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");

        assert_eq!(args.args[0..4], ["--tmpfs", "/", "--dev", "/dev"]);

        let readable_root_str = path_to_string(&readable_root);
        assert!(args.args.windows(3).any(|window| {
            window
                == [
                    "--ro-bind",
                    readable_root_str.as_str(),
                    readable_root_str.as_str(),
                ]
        }));
    }

    #[test]
    fn restricted_read_only_with_platform_defaults_includes_usr_when_present() {
        let temp_dir = TempDir::new().expect("temp dir");
        let policy = FileSystemSandboxPolicy::restricted(vec![FileSystemSandboxEntry {
            path: FileSystemPath::Special {
                value: FileSystemSpecialPath::Minimal,
            },
            access: FileSystemAccessMode::Read,
            missing_path_behavior: None,
        }]);

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");

        assert!(
            args.args
                .starts_with(&["--tmpfs".to_string(), "/".to_string()])
        );

        if Path::new("/usr").exists() {
            assert!(
                args.args
                    .windows(3)
                    .any(|window| window == ["--ro-bind", "/usr", "/usr"])
            );
        }
    }

    #[test]
    fn split_policy_reapplies_unreadable_carveouts_after_writable_binds() {
        let temp_dir = TempDir::new().expect("temp dir");
        let writable_root = temp_dir.path().join("workspace");
        let blocked = writable_root.join("blocked");
        std::fs::create_dir_all(&blocked).expect("create blocked dir");
        let writable_root =
            AbsolutePathBuf::from_absolute_path(&writable_root).expect("absolute writable root");
        let blocked = AbsolutePathBuf::from_absolute_path(&blocked).expect("absolute blocked dir");
        let writable_root_str = path_to_string(writable_root.as_path());
        let blocked_str = path_to_string(blocked.as_path());
        let policy = FileSystemSandboxPolicy::restricted(vec![
            FileSystemSandboxEntry {
                path: writable_root.into(),
                access: FileSystemAccessMode::Write,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: blocked.into(),
                access: FileSystemAccessMode::Deny,
                missing_path_behavior: None,
            },
        ]);

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");

        assert!(args.args.windows(3).any(|window| {
            window
                == [
                    "--bind",
                    writable_root_str.as_str(),
                    writable_root_str.as_str(),
                ]
        }));
        let blocked_mask_index = args
            .args
            .windows(6)
            .position(|window| {
                window
                    == [
                        "--perms",
                        "000",
                        "--tmpfs",
                        blocked_str.as_str(),
                        "--remount-ro",
                        blocked_str.as_str(),
                    ]
            })
            .expect("blocked directory should be remounted unreadable");

        let writable_root_bind_index = args
            .args
            .windows(3)
            .position(|window| {
                window
                    == [
                        "--bind",
                        writable_root_str.as_str(),
                        writable_root_str.as_str(),
                    ]
            })
            .expect("writable root should be rebound writable");

        assert!(
            writable_root_bind_index < blocked_mask_index,
            "expected unreadable carveout to be re-applied after writable bind: {:#?}",
            args.args
        );
    }

    #[test]
    fn split_policy_reenables_nested_writable_subpaths_after_read_only_parent() {
        let temp_dir = TempDir::new().expect("temp dir");
        let writable_root = temp_dir.path().join("workspace");
        let docs = writable_root.join("docs");
        let docs_public = docs.join("public");
        std::fs::create_dir_all(&docs_public).expect("create docs/public");
        let writable_root =
            AbsolutePathBuf::from_absolute_path(&writable_root).expect("absolute writable root");
        let docs = AbsolutePathBuf::from_absolute_path(&docs).expect("absolute docs");
        let docs_public =
            AbsolutePathBuf::from_absolute_path(&docs_public).expect("absolute docs/public");
        let mut entries = vec![
            FileSystemSandboxEntry::new(writable_root.into(), FileSystemAccessMode::Write),
            FileSystemSandboxEntry::new(docs.clone().into(), FileSystemAccessMode::Read),
            FileSystemSandboxEntry::new(docs_public.clone().into(), FileSystemAccessMode::Write),
        ];
        for name in [".git", ".agents", ".codex", ".aws"] {
            entries.push(FileSystemSandboxEntry::skip_missing_path(
                docs_public.join(name).into(),
                FileSystemAccessMode::Read,
            ));
        }
        let policy = FileSystemSandboxPolicy::restricted(entries);

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");
        let docs_str = path_to_string(docs.as_path());
        let docs_public_str = path_to_string(docs_public.as_path());
        let docs_ro_index = args
            .args
            .windows(3)
            .position(|window| window == ["--ro-bind", docs_str.as_str(), docs_str.as_str()])
            .expect("docs should be remounted read-only");
        let docs_public_rw_index = args
            .args
            .windows(3)
            .position(|window| {
                window == ["--bind", docs_public_str.as_str(), docs_public_str.as_str()]
            })
            .expect("docs/public should be rebound writable");

        assert!(
            docs_ro_index < docs_public_rw_index,
            "expected read-only parent remount before nested writable bind: {:#?}",
            args.args
        );
        for name in [".git", ".agents", ".codex", ".aws"] {
            let metadata_path = path_to_string(docs_public.join(name).as_path());
            let mount_indices = args
                .args
                .windows(2)
                .enumerate()
                .filter_map(|(index, window)| {
                    (window == ["--tmpfs", metadata_path.as_str()]).then_some(index)
                })
                .collect::<Vec<_>>();
            assert_eq!(mount_indices.len(), 1, "one mount for {metadata_path}");
            assert!(
                docs_public_rw_index < mount_indices[0],
                "metadata must be mounted after its writable root: {:#?}",
                args.args
            );
        }
    }

    #[test]
    fn split_policy_reenables_writable_subpaths_after_unreadable_parent() {
        let temp_dir = TempDir::new().expect("temp dir");
        let blocked = temp_dir.path().join("blocked");
        let allowed = blocked.join("allowed");
        std::fs::create_dir_all(&allowed).expect("create blocked/allowed");
        let blocked = AbsolutePathBuf::from_absolute_path(&blocked).expect("absolute blocked");
        let allowed = AbsolutePathBuf::from_absolute_path(&allowed).expect("absolute allowed");
        let policy = FileSystemSandboxPolicy::restricted(vec![
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::Root,
                },
                access: FileSystemAccessMode::Read,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: blocked.clone().into(),
                access: FileSystemAccessMode::Deny,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: allowed.clone().into(),
                access: FileSystemAccessMode::Write,
                missing_path_behavior: None,
            },
        ]);

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");
        let blocked_str = path_to_string(blocked.as_path());
        let allowed_str = path_to_string(allowed.as_path());
        let blocked_none_index = args
            .args
            .windows(4)
            .position(|window| window == ["--perms", "111", "--tmpfs", blocked_str.as_str()])
            .expect("blocked should be masked first");
        let allowed_dir_index = args
            .args
            .windows(2)
            .position(|window| window == ["--dir", allowed_str.as_str()])
            .expect("allowed mount target should be recreated");
        let blocked_remount_ro_index = args
            .args
            .windows(2)
            .position(|window| window == ["--remount-ro", blocked_str.as_str()])
            .expect("blocked directory should be remounted read-only");
        let allowed_bind_index = args
            .args
            .windows(3)
            .position(|window| window == ["--bind", allowed_str.as_str(), allowed_str.as_str()])
            .expect("allowed path should be rebound writable");

        assert!(
            blocked_none_index < allowed_dir_index
                && allowed_dir_index < blocked_remount_ro_index
                && blocked_remount_ro_index < allowed_bind_index,
            "expected writable child target recreation before remounting and rebinding under unreadable parent: {:#?}",
            args.args
        );
    }

    #[test]
    fn split_policy_reenables_writable_files_after_unreadable_parent() {
        let temp_dir = TempDir::new().expect("temp dir");
        let blocked = temp_dir.path().join("blocked");
        let allowed_dir = blocked.join("allowed");
        let allowed_file = allowed_dir.join("note.txt");
        std::fs::create_dir_all(&allowed_dir).expect("create blocked/allowed");
        std::fs::write(&allowed_file, "ok").expect("create note");
        let blocked = AbsolutePathBuf::from_absolute_path(&blocked).expect("absolute blocked");
        let allowed_dir =
            AbsolutePathBuf::from_absolute_path(&allowed_dir).expect("absolute allowed dir");
        let allowed_file =
            AbsolutePathBuf::from_absolute_path(&allowed_file).expect("absolute allowed file");
        let policy = FileSystemSandboxPolicy::restricted(vec![
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::Root,
                },
                access: FileSystemAccessMode::Read,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: blocked.clone().into(),
                access: FileSystemAccessMode::Deny,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: allowed_file.clone().into(),
                access: FileSystemAccessMode::Write,
                missing_path_behavior: None,
            },
        ]);

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");
        let blocked_str = path_to_string(blocked.as_path());
        let allowed_dir_str = path_to_string(allowed_dir.as_path());
        let allowed_file_str = path_to_string(allowed_file.as_path());

        assert!(
            args.args
                .windows(2)
                .any(|window| window == ["--dir", allowed_dir_str.as_str()]),
            "expected ancestor directory to be recreated: {:#?}",
            args.args
        );
        assert!(
            !args
                .args
                .windows(2)
                .any(|window| window == ["--dir", allowed_file_str.as_str()]),
            "writable file target should not be converted into a directory: {:#?}",
            args.args
        );
        let blocked_none_index = args
            .args
            .windows(4)
            .position(|window| window == ["--perms", "111", "--tmpfs", blocked_str.as_str()])
            .expect("blocked should be masked first");
        let allowed_bind_index = args
            .args
            .windows(3)
            .position(|window| {
                window
                    == [
                        "--bind",
                        allowed_file_str.as_str(),
                        allowed_file_str.as_str(),
                    ]
            })
            .expect("allowed file should be rebound writable");

        assert!(
            blocked_none_index < allowed_bind_index,
            "expected unreadable parent mask before rebinding writable file child: {:#?}",
            args.args
        );
    }

    #[test]
    fn split_policy_reenables_nested_writable_roots_after_unreadable_parent() {
        let temp_dir = TempDir::new().expect("temp dir");
        let writable_root = temp_dir.path().join("workspace");
        let blocked = writable_root.join("blocked");
        let allowed = blocked.join("allowed");
        std::fs::create_dir_all(&allowed).expect("create blocked/allowed dir");
        let writable_root =
            AbsolutePathBuf::from_absolute_path(&writable_root).expect("absolute writable root");
        let blocked = AbsolutePathBuf::from_absolute_path(&blocked).expect("absolute blocked dir");
        let allowed = AbsolutePathBuf::from_absolute_path(&allowed).expect("absolute allowed dir");
        let blocked_str = path_to_string(blocked.as_path());
        let allowed_str = path_to_string(allowed.as_path());
        let policy = FileSystemSandboxPolicy::restricted(vec![
            FileSystemSandboxEntry {
                path: writable_root.into(),
                access: FileSystemAccessMode::Write,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: blocked.into(),
                access: FileSystemAccessMode::Deny,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: allowed.into(),
                access: FileSystemAccessMode::Write,
                missing_path_behavior: None,
            },
        ]);

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");
        let blocked_none_index = args
            .args
            .windows(4)
            .position(|window| window == ["--perms", "111", "--tmpfs", blocked_str.as_str()])
            .expect("blocked should be masked first");
        let allowed_dir_index = args
            .args
            .windows(2)
            .position(|window| window == ["--dir", allowed_str.as_str()])
            .expect("allowed mount target should be recreated");
        let allowed_bind_index = args
            .args
            .windows(3)
            .position(|window| window == ["--bind", allowed_str.as_str(), allowed_str.as_str()])
            .expect("allowed path should be rebound writable");

        assert!(
            blocked_none_index < allowed_dir_index && allowed_dir_index < allowed_bind_index,
            "expected unreadable parent mask before recreating and rebinding writable child: {:#?}",
            args.args
        );
    }

    #[test]
    fn split_policy_masks_root_read_directory_carveouts() {
        let temp_dir = TempDir::new().expect("temp dir");
        let blocked = temp_dir.path().join("blocked");
        std::fs::create_dir_all(&blocked).expect("create blocked dir");
        let blocked = AbsolutePathBuf::from_absolute_path(&blocked).expect("absolute blocked dir");
        let policy = FileSystemSandboxPolicy::restricted(vec![
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::Root,
                },
                access: FileSystemAccessMode::Read,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: blocked.clone().into(),
                access: FileSystemAccessMode::Deny,
                missing_path_behavior: None,
            },
        ]);

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");
        let blocked_str = path_to_string(blocked.as_path());

        assert!(
            args.args
                .windows(3)
                .any(|window| window == ["--ro-bind", "/", "/"])
        );
        assert!(
            args.args
                .windows(4)
                .any(|window| { window == ["--perms", "000", "--tmpfs", blocked_str.as_str()] })
        );
        assert!(
            args.args
                .windows(2)
                .any(|window| window == ["--remount-ro", blocked_str.as_str()])
        );
    }

    #[test]
    fn split_policy_masks_root_read_file_carveouts() {
        let temp_dir = TempDir::new().expect("temp dir");
        let blocked_file = temp_dir.path().join("blocked.txt");
        let second_blocked_file = temp_dir.path().join("second-blocked.txt");
        std::fs::write(&blocked_file, "secret").expect("create blocked file");
        std::fs::write(&second_blocked_file, "dummy secret").expect("create second blocked file");
        let blocked_file =
            AbsolutePathBuf::from_absolute_path(&blocked_file).expect("absolute blocked file");
        let policy = FileSystemSandboxPolicy::restricted(vec![
            FileSystemSandboxEntry {
                path: FileSystemPath::Special {
                    value: FileSystemSpecialPath::Root,
                },
                access: FileSystemAccessMode::Read,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: blocked_file.clone().into(),
                access: FileSystemAccessMode::Deny,
                missing_path_behavior: None,
            },
            FileSystemSandboxEntry {
                path: AbsolutePathBuf::from_absolute_path(&second_blocked_file)
                    .expect("absolute second blocked file")
                    .into(),
                access: FileSystemAccessMode::Deny,
                missing_path_behavior: None,
            },
        ]);

        let args = create_filesystem_args(&policy, temp_dir.path(), BwrapOptions::default())
            .expect("filesystem args");
        assert_eq!(args.preserved_files.len(), 2);
        assert_bind_data_uses_distinct_preserved_fds(&args);
        assert!(args.synthetic_mount_targets.is_empty());
        for blocked_file in [blocked_file.as_path(), second_blocked_file.as_path()] {
            assert!(args.args.windows(5).any(|window| {
                window[0] == "--perms"
                    && window[1] == "000"
                    && window[2] == "--ro-bind-data"
                    && window[4] == path_to_string(blocked_file)
            }));
        }
    }

    fn assert_bind_data_uses_distinct_preserved_fds(args: &BwrapArgs) {
        let mount_fds = args
            .args
            .windows(3)
            .filter(|window| window[0] == "--ro-bind-data")
            .map(|window| window[1].parse::<i32>().expect("bind-data fd"))
            .collect::<Vec<_>>();
        let distinct_fds = mount_fds.iter().copied().collect::<HashSet<_>>();
        assert_eq!(mount_fds.len(), distinct_fds.len());
        assert_eq!(
            distinct_fds,
            args.preserved_files
                .iter()
                .map(AsRawFd::as_raw_fd)
                .collect()
        );
    }

    #[test]
    fn unreadable_globs_expand_existing_matches_with_configured_depth() {
        if !ripgrep_available() {
            return;
        }

        let temp_dir = TempDir::new().expect("temp dir");
        let root_env = temp_dir.path().join(".env");
        let nested_env = temp_dir.path().join("app").join(".env");
        let too_deep_env = temp_dir.path().join("app").join("deep").join(".env");
        std::fs::create_dir_all(too_deep_env.parent().expect("parent")).expect("create parent");
        std::fs::write(temp_dir.path().join(".gitignore"), ".env\n").expect("write gitignore");
        std::fs::write(&root_env, "secret").expect("write root env");
        std::fs::write(&nested_env, "secret").expect("write nested env");
        std::fs::write(&too_deep_env, "secret").expect("write deep env");
        let policy =
            default_policy_with_unreadable_glob(format!("{}/**/*.env", temp_dir.path().display()));

        let args = create_filesystem_args(
            &policy,
            temp_dir.path(),
            BwrapOptions {
                glob_scan_max_depth: Some(2),
                ..Default::default()
            },
        )
        .expect("filesystem args");

        assert_file_masked(&args.args, &root_env);
        assert_file_masked(&args.args, &nested_env);
        assert!(
            !args
                .args
                .iter()
                .any(|arg| arg == &path_to_string(&too_deep_env)),
            "max depth should keep deeper matches out of bwrap args: {:#?}",
            args.args
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_globs_add_canonical_targets_for_symlink_matches() {
        if !ripgrep_available() {
            return;
        }

        let temp_dir = TempDir::new().expect("temp dir");
        let real_root = temp_dir.path().join("real");
        let link_root = temp_dir.path().join("link");
        let real_secret = real_root.join("secret.env");
        std::fs::create_dir_all(&real_root).expect("create real root");
        std::fs::write(&real_secret, "secret").expect("write real secret");
        std::os::unix::fs::symlink(&real_root, &link_root).expect("create symlink");
        let policy =
            default_policy_with_unreadable_glob(format!("{}/**/*.env", link_root.display()));

        let args = create_filesystem_args(
            &policy,
            temp_dir.path(),
            BwrapOptions {
                glob_scan_max_depth: Some(2),
                ..Default::default()
            },
        )
        .expect("filesystem args");

        assert_file_masked(&args.args, &real_secret);
    }

    #[test]
    fn root_prefix_unreadable_globs_fail_closed_on_linux() {
        let policy = default_policy_with_unreadable_glob("/**/*.env".to_string());
        let error = create_bwrap_command_args(
            vec!["/bin/true".to_string()],
            &policy,
            Path::new("/tmp"),
            Path::new("/tmp"),
            BwrapOptions::default(),
        )
        .expect_err("root-prefix deny-read glob must reject sandbox construction");

        assert_eq!(
            error.to_string(),
            "Fatal error: unreadable glob `/**/*.env` cannot be safely expanded; use a pattern with a non-root directory prefix"
        );
    }

    #[test]
    fn unclosed_character_classes_are_escaped_for_ripgrep() {
        let (search_root, glob) =
            split_pattern_for_ripgrep("/tmp/[*.env", Path::new("/")).expect("split pattern");

        assert_eq!(search_root.as_path(), Path::new("/tmp"));
        assert_eq!(glob, r"\[*.env");
    }

    fn ripgrep_available() -> bool {
        Command::new(GLOB_SCAN_PROGRAM)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    }

    /// Assert that `path` is masked due to a bwrap arg sequence like:
    ///
    /// `bwrap ... --perms 000 --ro-bind-data FD PATH`
    fn assert_file_masked(args: &[String], path: &Path) {
        let path = path_to_string(path);
        assert!(
            args.windows(5).any(|window| {
                window[0] == "--perms"
                    && window[1] == "000"
                    && window[2] == "--ro-bind-data"
                    && window[4] == path
            }),
            "expected file mask for {path}: {args:#?}"
        );
    }

    /// Assert that `path` is backed by an fd-supplied empty file without
    /// changing the next mount operation's permissions.
    fn assert_empty_file_bound_without_perms(args: &[String], path: &Path) {
        let path = path_to_string(path);
        assert!(
            args.windows(3)
                .any(|window| { window[0] == "--ro-bind-data" && window[2] == path }),
            "expected empty file bind for {path}: {args:#?}"
        );
        assert!(
            !args.windows(5).any(|window| {
                window[0] == "--perms"
                    && window[1] == "000"
                    && window[2] == "--ro-bind-data"
                    && window[4] == path
            }),
            "missing path bind should not set explicit file perms for {path}: {args:#?}"
        );
    }

    fn assert_empty_directory_mounted_read_only(args: &[String], path: &Path) {
        let path = path_to_string(path);
        assert!(
            args.windows(4)
                .any(|window| window == ["--perms", "555", "--tmpfs", path.as_str()]),
            "expected empty directory mount for {path}: {args:#?}"
        );
        assert!(
            args.windows(2)
                .any(|window| window == ["--remount-ro", path.as_str()]),
            "expected read-only remount for {path}: {args:#?}"
        );
    }

    fn synthetic_mount_target_paths(args: &BwrapArgs) -> Vec<PathBuf> {
        args.synthetic_mount_targets
            .iter()
            .map(|target| target.path().to_path_buf())
            .collect()
    }

    fn protected_create_target_paths(args: &BwrapArgs) -> Vec<PathBuf> {
        args.protected_create_targets
            .iter()
            .map(|target| target.path().to_path_buf())
            .collect()
    }
}
