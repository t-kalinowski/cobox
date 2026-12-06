//! Resolve executor-local state and launch the decoded MXC helper request.

use std::collections::HashMap;
use std::collections::HashSet;
use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsHandle;
use std::os::windows::io::OwnedHandle;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

use anyhow::Result;
use anyhow::ensure;
use codex_utils_absolute_path::AbsolutePathBuf;
use codex_windows_sandbox::DirectoryOpenDisposition;
use codex_windows_sandbox::create_directory_guard;
use codex_windows_sandbox::open_directory_no_reparse;
use windows_sys::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
use windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
use windows_sys::Win32::Storage::FileSystem::FILE_TRAVERSE;
use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;
use windows_sys::Win32::System::Com::COINIT_MULTITHREADED;
use windows_sys::Win32::System::Com::CoInitializeEx;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Com::CoUninitialize;
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
use windows_sys::Win32::UI::Shell::FOLDERID_ProgramData;
use windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles;
use windows_sys::Win32::UI::Shell::FOLDERID_ProgramFilesX86;
use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;
use wxc_common::models::ContainerPolicy;
use wxc_common::string_util::windows_paths_equal_ignore_case;

/// PSEC matches DOS long names. Expand generated 8.3 components without
/// resolving junctions or symlinks, which must stay bound by the native policy.
pub(super) fn expand_short_names(path: PathBuf) -> io::Result<PathBuf> {
    if !path.as_os_str().as_encoded_bytes().contains(&b'~') {
        return Ok(path);
    }
    let mut expanded = PathBuf::new();
    for component in path.components() {
        expanded.push(component);
        if !matches!(component, Component::Normal(name) if name.as_encoded_bytes().contains(&b'~'))
        {
            continue;
        }
        // Query only through this component: a grant or carveout may have
        // descendants that do not exist when the policy is constructed.
        let source = expanded
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<_>>();
        let mut long = vec![0; 32768];
        let count =
            unsafe { GetLongPathNameW(source.as_ptr(), long.as_mut_ptr(), long.len() as u32) }
                as usize;
        if count == 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound {
                // An absent literal name has no assigned DOS alternate name.
                continue;
            }
            return Err(error);
        }
        if count >= long.len() {
            return Err(io::Error::other(
                "Windows long path exceeds the native length limit",
            ));
        }
        expanded = PathBuf::from(OsString::from_wide(&long[..count]));
    }
    Ok(expanded)
}

/// Intersect the final MXC grants, including generated volume children. A
/// read-only rule is a grant, so introduce one only where MXC allowed a write.
fn apply_filesystem_ceiling(
    policy: &mut ContainerPolicy,
    deny: &[AbsolutePathBuf],
    deny_write: &[AbsolutePathBuf],
) -> io::Result<Vec<OwnedHandle>> {
    let ordinary_write = std::mem::take(&mut policy.readwrite_paths);
    let ordinary_writable = |path: &Path| {
        path.ancestors().find_map(|parent| {
            // A volume grant covers only the root itself. Its enumerated
            // children have separate recursive grants in this policy.
            if parent != path && parent.parent().is_none() {
                return None;
            }
            let matches = |entry: &String| {
                parent
                    .to_str()
                    .is_some_and(|s| windows_paths_equal_ignore_case(entry, s))
            };
            if policy
                .denied_paths
                .iter()
                .chain(&policy.readonly_paths)
                .any(matches)
            {
                Some(false)
            } else {
                ordinary_write.iter().any(matches).then_some(true)
            }
        }) == Some(true)
    };
    let mut restricted = Vec::new();
    let mut protected_directories = HashMap::new();
    let mut reparse_points = HashMap::new();
    for (path, full_deny) in deny
        .iter()
        .map(|path| (path, true))
        .chain(deny_write.iter().map(|path| (path, false)))
    {
        let field = if full_deny {
            "filesystem.deny"
        } else {
            "filesystem.deny_write"
        };
        // Pin parents first so a later component cannot be renamed during setup.
        let mut ancestors = path.as_path().ancestors().collect::<Vec<_>>();
        ancestors.reverse();
        for ancestor in ancestors {
            let may_move = ancestor
                .parent()
                .is_some_and(|parent| ordinary_writable(parent) || ordinary_writable(ancestor));
            match std::fs::symlink_metadata(ancestor) {
                Ok(meta) if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                    if !full_deny {
                        return Err(io::Error::other(
                            "Windows MXC cannot enforce filesystem.deny_write through a reparse point",
                        ));
                    }
                    pin_denied_reparse_point(
                        ancestor,
                        path.as_path()
                            .strip_prefix(ancestor)
                            .map_err(io::Error::other)?,
                        meta.is_dir(),
                        deny,
                        &mut reparse_points,
                    )?;
                    break;
                }
                Ok(meta)
                    if meta.is_dir()
                        && may_move
                        && !protected_directories.contains_key(ancestor) =>
                {
                    let handle = pin_directory(ancestor, field)?;
                    protected_directories.insert(ancestor.to_path_buf(), (handle, field));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if ancestor != path.as_path() && may_move {
                        return Err(io::Error::other(format!(
                            "Windows MXC cannot enforce {field} beneath a missing writable directory"
                        )));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        if !full_deny && ordinary_writable(path.as_path()) {
            restricted.push(path.clone());
        }
    }
    // A directory with a pinned child already stays nonempty. Only the ends
    // of these chains need a delete-on-close file to prevent reparse changes.
    let parents = protected_directories
        .keys()
        .chain(reparse_points.keys())
        .filter_map(|path| path.parent())
        .collect::<HashSet<_>>();
    let mut handles = Vec::new();
    for (path, (directory, field)) in &protected_directories {
        if !parents.contains(path.as_path()) {
            handles.push(create_directory_guard(directory.as_handle()).map_err(|_| {
                io::Error::other(format!(
                    "Windows MXC could not guard a directory required by {field}"
                ))
            })?);
        }
    }
    // A directory could have changed before its child or guard was pinned.
    // Verify every original path with the complete set of handles installed.
    for (path, (directory, field)) in protected_directories {
        drop(pin_directory(&path, field)?);
        handles.push(directory);
    }
    handles.extend(reparse_points.into_values());
    let ordinary_read = std::mem::take(&mut policy.readonly_paths);
    for (grants, writable) in [(ordinary_write, true), (ordinary_read, false)] {
        for grant in grants {
            let keep = if writable {
                &mut policy.readwrite_paths
            } else {
                &mut policy.readonly_paths
            };
            if deny.is_empty() && !writable {
                keep.push(grant);
                continue;
            }
            let path = AbsolutePathBuf::from_absolute_path_checked(&grant)?;
            // MXC grants may also reach a protected descendant through a separate junction.
            let resolved = resolve_grant(&path)?;
            let covered = |limits: &[AbsolutePathBuf]| {
                beneath_ceiling(path.as_path(), limits)
                    || beneath_ceiling(resolved.as_path(), limits)
            };
            if covered(deny) {
                continue;
            }
            if writable && covered(deny_write) {
                restricted.push(path);
            } else {
                keep.push(grant);
            }
        }
    }
    for path in deny {
        add_grant(&mut policy.denied_paths, path)?;
    }
    for path in restricted {
        let grants = match std::fs::symlink_metadata(path.as_path()) {
            Ok(_) => &mut policy.readonly_paths,
            // MXC protects an absent child of a writable directory by denying
            // its name. A later launch re-evaluates the ordinary read grant.
            Err(e) if e.kind() == io::ErrorKind::NotFound => &mut policy.denied_paths,
            Err(e) => return Err(e),
        };
        // A write-only adjustment must never reintroduce a full-denied name.
        if !beneath_ceiling(path.as_path(), deny) {
            add_grant(grants, &path)?;
        }
    }
    Ok(handles)
}

fn add_grant(grants: &mut Vec<String>, path: &AbsolutePathBuf) -> io::Result<()> {
    let path = path
        .to_str()
        .ok_or_else(|| io::Error::other("MXC requires Unicode filesystem paths"))?;
    if !grants
        .iter()
        .any(|p| windows_paths_equal_ignore_case(p, path))
    {
        grants.push(path.to_owned());
    }
    Ok(())
}

fn beneath_ceiling(path: &Path, limits: &[AbsolutePathBuf]) -> bool {
    path.ancestors().filter_map(Path::to_str).any(|ancestor| {
        limits
            .iter()
            .filter_map(|p| p.to_str())
            .any(|p| windows_paths_equal_ignore_case(p, ancestor))
    })
}

fn pin_directory(path: &Path, field: &str) -> io::Result<OwnedHandle> {
    open_directory_no_reparse(
        path,
        FILE_TRAVERSE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        DirectoryOpenDisposition::OpenExisting,
    )
    .map_err(|error| {
        if error.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::Unsupported) {
            io::Error::other(format!("Windows MXC requires a directly mounted local disk volume to pin directories for {field}"))
        } else {
            io::Error::other(format!("Windows MXC could not pin a directory required by {field}"))
        }
    })
}

/// Hold a full-deny link before reading its destination. A separate denial must
/// cover its direct target spelling and will guard that target's ancestors.
fn pin_denied_reparse_point(
    link: &Path,
    suffix: &Path,
    directory: bool,
    deny: &[AbsolutePathBuf],
    handles: &mut HashMap<PathBuf, OwnedHandle>,
) -> io::Result<()> {
    if !handles.contains_key(link) {
        let handle = std::fs::OpenOptions::new()
            .access_mode(if directory {
                FILE_TRAVERSE
            } else {
                FILE_READ_DATA
            })
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(link)
            .map_err(|_| {
                io::Error::other(
                    "Windows MXC could not pin a reparse point required by filesystem.deny",
                )
            })?;
        handles.insert(link.to_path_buf(), handle.into());
    }
    let invalid =
        || io::Error::other("Windows MXC cannot verify the reparse target of filesystem.deny");
    let target = std::fs::read_link(link).map_err(|_| invalid())?;
    let parent = link.parent().ok_or_else(invalid)?;
    let mirror = AbsolutePathBuf::from_absolute_path_checked(parent.join(target).join(suffix))
        .map_err(|_| invalid())?;
    if beneath_ceiling(mirror.as_path(), deny) {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn resolve_grant(path: &AbsolutePathBuf) -> io::Result<AbsolutePathBuf> {
    for ancestor in path.ancestors() {
        match ancestor.canonicalize() {
            Ok(base) => {
                let suffix = path
                    .as_path()
                    .strip_prefix(ancestor)
                    .map_err(io::Error::other)?;
                return AbsolutePathBuf::from_absolute_path_checked(base.as_path().join(suffix));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("MXC write grant has no existing ancestor"))
}

struct ComUninitializeGuard;

impl Drop for ComUninitializeGuard {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

pub(super) fn run(environment: Option<HashMap<String, String>>) -> Result<i32> {
    ensure!(
        crate::is_available(),
        "native MXC is unavailable on this Windows build"
    );
    // Read the already-filtered wrapper environment, rejecting lossy values
    // instead of inheriting a different environment inside the sandbox.
    let mut env = std::env::vars_os()
        .map(|(key, value)| {
            let key = key
                .into_string()
                .map_err(|_| anyhow::anyhow!("MXC requires Unicode environment variable names"))?;
            let value = value
                .into_string()
                .map_err(|_| anyhow::anyhow!("MXC requires Unicode environment variable values"))?;
            Ok((key, value))
        })
        .collect::<Result<HashMap<_, _>>>()?;
    // Serde errors can quote arbitrary payload values; do not print them to stderr.
    let command = crate::transport::decode(&mut env)
        .map_err(|_| anyhow::anyhow!("invalid MXC launcher request"))?;
    ensure!(
        command.supervised_filesystem.is_none() || environment.is_some(),
        "prepared MXC filesystem grants require the supervising launcher"
    );
    let env = environment.unwrap_or(env);
    // The transport itself proves this is an explicit child environment; it
    // may intentionally contain no variables once launcher state is removed.
    let command_cwd = std::env::current_dir()?;
    let (request, handles) = prepare_request(&command, &command_cwd, env)?;
    ensure!(
        handles.is_empty(),
        "Windows MXC requires a supervising Job to hold filesystem permission ceiling pins"
    );
    crate::native::launch(&request, command.ceiling_field())
}

/// Prepare the exact MXC filesystem grants before admitting the helper. The
/// caller must retain the returned noninheritable handles through Job retirement.
pub fn prepare_supervised_filesystem(
    env: &mut HashMap<String, String>,
    cwd: &Path,
) -> Result<Vec<OwnedHandle>> {
    let mut command = crate::transport::decode(env)
        .map_err(|_| anyhow::anyhow!("invalid MXC launcher request"))?;
    ensure!(
        command.supervised_filesystem.is_none(),
        "MXC filesystem grants have already been prepared"
    );
    let (request, handles) = prepare_request(&command, cwd, env.clone())?;
    command.supervised_filesystem = Some(crate::SupervisedFilesystem {
        readwrite_paths: request.policy.readwrite_paths,
        readonly_paths: request.policy.readonly_paths,
        denied_paths: request.policy.denied_paths,
    });
    crate::transport::encode(&command, env)?;
    Ok(handles)
}

fn prepare_request(
    command: &crate::MxcCommand,
    cwd: &Path,
    env: HashMap<String, String>,
) -> Result<(wxc_common::models::ExecutionRequest, Vec<OwnedHandle>)> {
    let (volumes, platform) = if command.supervised_filesystem.is_none() {
        (
            volume_roots(&command.sandbox_policy_cwd, cwd)?,
            platform_read_roots()?,
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let mut request = crate::policy::build_request(
        command,
        cwd,
        env.into_iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect(),
        &volumes,
        &platform,
    )?;
    let Some(field) = command.ceiling_field() else {
        return Ok((request, Vec::new()));
    };
    if command.supervised_filesystem.is_some() {
        return Ok((request, Vec::new()));
    }
    let handles =
        apply_filesystem_ceiling(&mut request.policy, &command.deny, &command.deny_write)?;
    request.policy = crate::policy::normalize_policy(request.policy)
        .map_err(|_| anyhow::anyhow!("Windows MXC could not verify {field} path identities"))?;
    Ok((request, handles))
}

pub(super) fn volume_roots(
    policy_cwd: &std::path::Path,
    command_cwd: &std::path::Path,
) -> Result<Vec<PathBuf>> {
    let mask = unsafe { GetLogicalDrives() };
    ensure!(
        mask != 0,
        "cannot enumerate Windows volumes: {}",
        std::io::Error::last_os_error()
    );
    let mut volumes: Vec<PathBuf> = (0..26)
        .filter(|index| mask & (1 << index) != 0)
        .map(|index| PathBuf::from(format!("{}:\\", (b'A' + index as u8) as char)))
        .collect();
    // An explicit UNC cwd has no drive letter and is absent from GetLogicalDrives.
    for cwd in [policy_cwd, command_cwd] {
        if let Some(root) = cwd.ancestors().last() {
            volumes.push(root.to_path_buf());
        }
    }
    Ok(volumes)
}

fn platform_read_roots() -> Result<Vec<PathBuf>> {
    let mut buffer = vec![0u16; 32768];
    let length = unsafe { GetWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    ensure!(
        length > 0 && (length as usize) < buffer.len(),
        "cannot locate the Windows directory"
    );
    let com_status = unsafe { CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED as u32) };
    ensure!(
        com_status >= 0 || com_status == RPC_E_CHANGED_MODE,
        "cannot initialize COM: HRESULT {com_status:#010x}"
    );
    let _com = (com_status >= 0).then(|| ComUninitializeGuard);
    let mut roots = vec![PathBuf::from(std::ffi::OsString::from_wide(
        &buffer[..length as usize],
    ))];
    for folder in [
        FOLDERID_ProgramFiles,
        FOLDERID_ProgramFilesX86,
        FOLDERID_ProgramData,
    ] {
        let mut path = std::ptr::null_mut();
        let status = unsafe {
            SHGetKnownFolderPath(&folder, /*dwflags*/ 0, std::ptr::null_mut(), &mut path)
        };
        if status >= 0 && !path.is_null() {
            let mut length = 0;
            unsafe {
                while *path.add(length) != 0 {
                    length += 1;
                }
                roots.push(PathBuf::from(std::ffi::OsString::from_wide(
                    std::slice::from_raw_parts(path, length),
                )));
                CoTaskMemFree(path.cast());
            }
        } else {
            if !path.is_null() {
                unsafe { CoTaskMemFree(path.cast()) };
            }
            anyhow::bail!(
                "cannot locate required Windows platform directory: HRESULT {status:#010x}"
            );
        }
    }
    Ok(roots)
}
