//! Enforce the permission ceiling after profiles and runner-owned grants.

use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use codex_network_proxy::NetworkProxyDomainFilter;
use codex_network_proxy::RemoteNetworkProxyConfig;
use codex_protocol::permissions::FileSystemAccessMode;
use codex_protocol::permissions::FileSystemPath;
use codex_protocol::permissions::FileSystemSandboxEntry;
use codex_protocol::permissions::FileSystemSandboxKind;
use codex_protocol::permissions::FileSystemSandboxPolicy;
use codex_protocol::permissions::FileSystemSandboxPolicyContext;
use codex_protocol::permissions::FileSystemSpecialPath;
use codex_protocol::permissions::NetworkSandboxPolicy;
use codex_utils_absolute_path::AbsolutePathBuf;
use codex_utils_path_uri::PathUri;
use serde::Deserialize;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PermissionCeiling {
    filesystem: FileSystemCeiling,
    network: NetworkCeiling,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileSystemCeiling {
    deny: Vec<String>,
    deny_write: Vec<String>,
}

#[derive(Default)]
pub struct ResolvedFilesystemCeiling {
    pub deny: Vec<AbsolutePathBuf>,
    pub deny_write: Vec<AbsolutePathBuf>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct NetworkCeiling {
    domains: DomainRules,
    deny_local_binding: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DomainRules {
    allow_only: Option<Vec<String>>,
    deny: Vec<String>,
}

impl PermissionCeiling {
    pub fn validate(&self) -> Result<()> {
        for (field, paths) in [
            ("filesystem.deny", &self.filesystem.deny),
            ("filesystem.deny_write", &self.filesystem.deny_write),
        ] {
            for (index, path) in paths.iter().enumerate() {
                literal_absolute_path(field, index, path)?;
            }
        }
        self.domain_filter().map(|_| ())
    }

    fn is_active(&self) -> bool {
        !self.filesystem.deny.is_empty()
            || !self.filesystem.deny_write.is_empty()
            || self.has_domain_filter()
            || self.network.deny_local_binding
    }

    fn has_domain_filter(&self) -> bool {
        self.network.domains.allow_only.is_some() || !self.network.domains.deny.is_empty()
    }

    #[cfg(windows)]
    pub fn validate_unused_proxy(
        &self,
        network: NetworkSandboxPolicy,
        proxy: &mut Option<RemoteNetworkProxyConfig>,
    ) -> Result<()> {
        // On a closed Windows network the caller can retain its original proxy
        // for native validation. The closed network never starts that proxy.
        if !network.is_enabled()
            && self
                .network
                .domains
                .allow_only
                .as_ref()
                .is_some_and(Vec::is_empty)
            && let Some(config) = proxy.take()
        {
            crate::windows_proxy::validated_state(config)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn denies_local_binding(&self) -> bool {
        self.network.deny_local_binding
    }

    pub fn domain_filter(&self) -> Result<Option<NetworkProxyDomainFilter>> {
        NetworkProxyDomainFilter::compile(
            self.network.domains.allow_only.as_deref(),
            &self.network.domains.deny,
        )
    }

    pub fn validate_resolved_policy(
        &self,
        filesystem: &FileSystemSandboxPolicy,
        network: NetworkSandboxPolicy,
        proxy: Option<&RemoteNetworkProxyConfig>,
    ) -> Result<()> {
        ensure!(
            !self.is_active() || filesystem.kind != FileSystemSandboxKind::ExternalSandbox,
            "cannot enforce a sandbox permission ceiling with an external-sandbox filesystem policy"
        );
        ensure!(
            !cfg!(windows) || !self.network.deny_local_binding,
            "Windows MXC cannot prohibit local socket binding for the sandbox permission ceiling"
        );
        if self.has_domain_filter() {
            ensure!(
                !cfg!(windows) || (!network.is_enabled() && proxy.is_none()),
                "Windows MXC requires restricted networking without a proxy to enforce the domain rules in the sandbox permission ceiling"
            );
            ensure!(
                !network.is_enabled() || proxy.is_some(),
                "an enabled network with a domain-filtered sandbox permission ceiling requires a managed proxy"
            );
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub fn append_seatbelt_network_rules(
        &self,
        policy: &mut String,
        proxy_endpoints: Option<(std::net::SocketAddr, Option<std::net::SocketAddr>)>,
    ) -> Result<()> {
        use std::net::IpAddr;
        use std::net::Ipv4Addr;
        use std::net::Ipv6Addr;

        if self.network.deny_local_binding {
            // Seatbelt distinguishes address-qualified bind and inbound rules
            // in the ordinary managed proxy profile from the unqualified rules.
            policy.push_str(concat!(
                "\n(deny network-bind network-inbound)\n",
                "(deny network-bind network-inbound (local ip \"*:*\"))\n",
                "(deny network-bind network-inbound (local unix-socket))\n",
            ));
        }
        if self.has_domain_filter() {
            // The ordinary profile already permits the proxy. Deny outbound
            // everywhere else after application extensions, including when
            // ordinary local binding permits other loopback connections.
            if let Some((http, socks)) = proxy_endpoints {
                policy.push_str("\n(deny network-outbound (require-not (require-any");
                for endpoint in std::iter::once(http).chain(socks) {
                    // Seatbelt accepts only "*" and "localhost" here. Select
                    // the TCP family so the rule matches the owned listener.
                    let family = match endpoint.ip() {
                        IpAddr::V4(Ipv4Addr::LOCALHOST) => "tcp4",
                        IpAddr::V6(Ipv6Addr::LOCALHOST) => "tcp6",
                        _ => anyhow::bail!("Seatbelt cannot represent proxy listener {endpoint}"),
                    };
                    policy.push_str(&format!(
                        " (remote {family} \"localhost:{}\")",
                        endpoint.port()
                    ));
                }
                policy.push_str(")))\n");
            } else {
                policy.push_str("\n(deny network-outbound)\n");
            }
        }
        Ok(())
    }

    /// Clamp full denies and pass both restrictions to the native enforcer.
    /// A write ceiling never adds an ordinary read grant.
    pub fn apply_filesystem(
        &self,
        filesystem: &mut FileSystemSandboxPolicy,
        cwd: &AbsolutePathBuf,
        workspace: &AbsolutePathBuf,
        private_storage: Option<&Path>,
    ) -> Result<ResolvedFilesystemCeiling> {
        if self.filesystem.deny.is_empty() && self.filesystem.deny_write.is_empty() {
            return Ok(ResolvedFilesystemCeiling::default());
        }
        if filesystem.kind == FileSystemSandboxKind::Unrestricted {
            // PermissionProfile discards the entries of an unrestricted policy.
            filesystem.entries.clear();
        }
        ensure!(
            self.filesystem.deny.is_empty()
                || !filesystem
                    .entries
                    .iter()
                    .any(|entry| entry.access.can_read()
                        && matches!(
                            &entry.path,
                            FileSystemPath::Special {
                                value: FileSystemSpecialPath::Minimal
                            }
                        )),
            "cannot enforce the filesystem permission ceiling with the minimal platform-default grant"
        );
        let denied = resolve_ceiling_paths("filesystem.deny", &self.filesystem.deny)?;
        let write_denied =
            resolve_ceiling_paths("filesystem.deny_write", &self.filesystem.deny_write)?;
        if let Some(storage) = private_storage {
            let storage = AbsolutePathBuf::from_absolute_path_checked(storage)?;
            ensure!(
                !path_aliases(&storage)?.iter().any(|path| denied
                    .iter()
                    .chain(&write_denied)
                    .any(|deny| overlaps(path, deny))),
                "the filesystem permission ceiling conflicts with required private storage"
            );
        }
        if !denied.is_empty() && filesystem.kind == FileSystemSandboxKind::Unrestricted {
            *filesystem = FileSystemSandboxPolicy::restricted(vec![FileSystemSandboxEntry::new(
                FileSystemPath::Special {
                    value: FileSystemSpecialPath::Root,
                },
                FileSystemAccessMode::Write,
            )]);
        }
        let cwd_uri = PathUri::from(cwd.clone());
        let workspace_uri = PathUri::from(workspace.clone());
        let temporary = std::env::var_os("TMPDIR")
            .filter(|path| !path.is_empty() && Path::new(path).is_absolute())
            .map(AbsolutePathBuf::from_absolute_path_checked)
            .transpose()?
            .map(PathUri::from)
            .into_iter()
            .collect::<Vec<_>>();
        let context = FileSystemSandboxPolicyContext {
            cwd: &cwd_uri,
            workspace_roots: std::slice::from_ref(&workspace_uri),
            user_home_dir: None,
            temporary_directories: Some(&temporary),
        };
        let mut entries = Vec::new();
        let mut grant_aliases = Vec::new();
        let covered = |path: &AbsolutePathBuf| denied.iter().any(|deny| contains(deny, path));
        let ordinary = filesystem.prepare_local_matching(&context)?;
        for entry in &filesystem.entries {
            match &entry.path {
                FileSystemPath::Special {
                    value: FileSystemSpecialPath::SlashTmp,
                } if !cfg!(unix) || !Path::new("/tmp").is_dir() => continue,
                FileSystemPath::GlobPattern { .. }
                | FileSystemPath::Special {
                    // The native backend expands Root to every Windows volume.
                    // Resolving it against cwd would select only the current drive.
                    value:
                        FileSystemSpecialPath::Root
                        | FileSystemSpecialPath::Minimal
                        | FileSystemSpecialPath::Unknown { .. },
                } => {
                    entries.push(entry.clone());
                    continue;
                }
                _ => {}
            }
            let single = FileSystemSandboxPolicy::restricted(vec![entry.clone()]);
            for (path, access) in single.resolved_entries(&context) {
                let native = path.to_abs_path().context(
                    "the filesystem permission ceiling requires native filesystem paths",
                )?;
                let resolved = match resolve_existing_prefix(&native, /*links*/ 0) {
                    Ok(path) => path,
                    #[cfg(target_os = "linux")]
                    Err(_)
                        if access.can_read()
                            && std::fs::metadata(native.as_path())
                                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotADirectory) =>
                    {
                        // A path below a non-directory cannot supply a bind or
                        // project any aliases. Keep ordinary Read entries for
                        // Linux's separate validation of writable-root carveouts.
                        if access.can_write() {
                            continue;
                        }
                        native.clone()
                    }
                    Err(error) => return Err(error),
                };
                let path = if access.can_read() {
                    if covered(&native) || covered(&resolved) {
                        if access.can_write() || ordinary.can_write_path(&path)? {
                            continue;
                        }
                        // Keep the ordinary Read as a source of native write
                        // restrictions (including a Git pointer's gitdir).
                        // Deny at the same specificity removes its read grant.
                        ensure!(
                            covered(&resolved),
                            "cannot enforce a filesystem permission ceiling across a read-only alias to a target outside the ceiling"
                        );
                        entries.push(FileSystemSandboxEntry::new(
                            native.clone().into(),
                            FileSystemAccessMode::Deny,
                        ));
                    } else if native != resolved {
                        grant_aliases.push((native.clone(), resolved));
                    }
                    native
                } else if covered(&native) {
                    if covered(&resolved) {
                        continue;
                    }
                    // The ceiling masks the logical name, but this ordinary
                    // deny independently protects its target outside the ceiling.
                    resolved
                } else {
                    // Retain the logical name for native validation even when
                    // the ceiling already masks its current physical target.
                    native
                };
                let mut concrete = entry.clone();
                concrete.path = path.into();
                concrete.access = access;
                entries.push(concrete);
            }
        }
        let deny = project_ceiling_paths("filesystem.deny", denied, &grant_aliases)?;
        let mut deny_write =
            project_ceiling_paths("filesystem.deny_write", write_denied, &grant_aliases)?;
        deny_write.retain(|path| !deny.iter().any(|full| contains(full, path)));
        if !deny.is_empty() {
            for path in &deny {
                entries.push(FileSystemSandboxEntry::new(
                    path.clone().into(),
                    FileSystemAccessMode::Deny,
                ));
            }
            filesystem.entries = entries;
        }
        Ok(ResolvedFilesystemCeiling { deny, deny_write })
    }
}

fn resolve_ceiling_paths(field: &str, values: &[String]) -> Result<Vec<AbsolutePathBuf>> {
    let mut paths = Vec::new();
    for (index, value) in values.iter().enumerate() {
        let path = literal_absolute_path(field, index, value)?;
        paths.extend(path_aliases(&path).with_context(|| format!("resolve {field}[{index}]"))?);
    }
    Ok(paths)
}

// Native mounts may rebind an alias's target after an earlier restriction.
// Give each retained grant the corresponding restriction in its own namespace.
fn project_ceiling_paths(
    field: &str,
    paths: Vec<AbsolutePathBuf>,
    grant_aliases: &[(AbsolutePathBuf, AbsolutePathBuf)],
) -> Result<Vec<AbsolutePathBuf>> {
    let mut projected = Vec::new();
    for (logical, resolved) in grant_aliases {
        for path in &paths {
            if contains(resolved, path) {
                // Component counts preserve Windows case-insensitive containment.
                let suffix: PathBuf = path
                    .as_path()
                    .components()
                    .skip(resolved.as_path().components().count())
                    .collect();
                // A retained grant can traverse more than one link. Validate each
                // intermediate spelling just as for a path named in the ceiling.
                let alias = join_literal_suffix(logical, &suffix)?;
                projected.extend(
                    path_aliases(&alias)
                        .with_context(|| format!("resolve {field} at an ordinary grant alias"))?,
                );
            }
        }
    }
    projected.extend(paths);
    // Sort each subtree immediately after its root. Once a root is retained,
    // only that last root can cover the next candidate.
    #[cfg(not(windows))]
    projected.sort_unstable_by(|a, b| a.as_path().cmp(b.as_path()));
    #[cfg(windows)]
    projected.sort_unstable_by(|a, b| compare_ordinal(&subtree_key(a), &subtree_key(b)));
    let mut minimal = Vec::new();
    for path in projected {
        if !minimal.last().is_some_and(|parent| contains(parent, &path)) {
            minimal.push(path);
        }
    }
    Ok(minimal)
}

// AbsolutePathBuf::join treats a leading tilde as the user's home. A suffix
// taken from a filesystem path already consists of literal components.
fn join_literal_suffix(base: &AbsolutePathBuf, suffix: &Path) -> Result<AbsolutePathBuf> {
    AbsolutePathBuf::from_absolute_path_checked(base.as_path().join(suffix))
        .map_err(path_resolution_error)
}

fn literal_absolute_path(field: &str, index: usize, value: &str) -> Result<AbsolutePathBuf> {
    let path = Path::new(value);
    ensure!(
        path.is_absolute(),
        "{field}[{index}] in the sandbox permission ceiling must be an absolute path"
    );
    ensure!(
        !value.contains('\0') && !path.components().any(|part| matches!(part,
            Component::Normal(name) if name.to_string_lossy().contains(['*', '?', '[', ']', '{', '}'])
        )),
        "{field}[{index}] in the sandbox permission ceiling must be a literal path without wildcards"
    );
    ensure!(
        !path.components().any(|part| part == Component::ParentDir),
        "{field}[{index}] in the sandbox permission ceiling must not contain parent components"
    );
    AbsolutePathBuf::from_absolute_path_checked(path)
        .map_err(|_| anyhow::anyhow!("{field}[{index}] is an invalid native path"))
}

#[cfg(not(windows))]
fn contains(parent: &AbsolutePathBuf, path: &AbsolutePathBuf) -> bool {
    path.as_path().starts_with(parent.as_path())
}

#[cfg(windows)]
fn subtree_key(path: &AbsolutePathBuf) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    // Include the separator so a sibling like "data-archive" cannot sort
    // between "data" and its children. Drive roots already end in a separator.
    let mut key: Vec<_> = path.as_path().as_os_str().encode_wide().collect();
    if !key.ends_with(&[u16::from(b'\\')]) {
        key.push(u16::from(b'\\'));
    }
    key
}

#[cfg(windows)]
fn compare_ordinal(left: &[u16], right: &[u16]) -> std::cmp::Ordering {
    use windows_sys::Win32::Foundation::TRUE;
    use windows_sys::Win32::Globalization::CSTR_EQUAL;
    use windows_sys::Win32::Globalization::CompareStringOrdinal;

    // The native API case-folds Unicode, including absent path components.
    let order = unsafe {
        CompareStringOrdinal(
            left.as_ptr(),
            left.len() as i32,
            right.as_ptr(),
            right.len() as i32,
            TRUE,
        )
    };
    assert_ne!(order, 0, "could not compare native filesystem paths");
    order.cmp(&CSTR_EQUAL)
}

#[cfg(windows)]
fn contains(parent: &AbsolutePathBuf, path: &AbsolutePathBuf) -> bool {
    let parent = subtree_key(parent);
    subtree_key(path)
        .get(..parent.len())
        .is_some_and(|prefix| compare_ordinal(prefix, &parent).is_eq())
}

fn overlaps(left: &AbsolutePathBuf, right: &AbsolutePathBuf) -> bool {
    contains(left, right) || contains(right, left)
}

#[cfg(windows)]
fn path_aliases(path: &AbsolutePathBuf) -> Result<Vec<AbsolutePathBuf>> {
    let resolved = resolve_existing_prefix(path, /*links*/ 0)?;
    Ok(if &resolved == path {
        vec![path.clone()]
    } else {
        vec![path.clone(), resolved]
    })
}

// Include every intermediate link name so the native backend can protect or
// reject each mutable component, including when the final leaf is absent.
#[cfg(unix)]
fn path_aliases(path: &AbsolutePathBuf) -> Result<Vec<AbsolutePathBuf>> {
    let mut paths = Vec::new();
    let mut current = path.clone();
    'resolve: loop {
        ensure!(paths.len() < 40, "too many symbolic links");
        // The native mount arguments and Seatbelt parameters are UTF-8.
        ensure!(
            current.as_path().to_str().is_some(),
            "resolved filesystem path is not UTF-8"
        );
        paths.push(current.clone());
        let mut component = PathBuf::new();
        for part in current.as_path().components() {
            component.push(part);
            let target = match std::fs::read_link(&component) {
                Ok(target) => target,
                Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                #[cfg(target_os = "linux")]
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotADirectory
                        && component.parent().is_some_and(|parent| {
                            codex_linux_sandbox::is_active_file_mount_placeholder(parent)
                                || std::fs::symlink_metadata(parent).is_err_and(|error| {
                                    error.kind() == std::io::ErrorKind::NotFound
                                })
                        }) =>
                {
                    // The remainder is absent. Every link before the registered
                    // mountpoint has already been expanded in this walk.
                    return Ok(paths);
                }
                Err(error) => return Err(path_resolution_error(error)),
            };
            validate_link_target(&target)?;
            let parent = component.parent().context("symbolic link has no parent")?;
            let suffix = current.as_path().strip_prefix(&component)?;
            current = AbsolutePathBuf::from_absolute_path_checked(parent.join(target).join(suffix))
                .map_err(|_| anyhow::anyhow!("invalid native symbolic link target"))?;
            continue 'resolve;
        }
        let canonical = resolve_existing_prefix(&current, /*links*/ 0)?;
        ensure!(
            canonical.as_path().to_str().is_some(),
            "resolved filesystem path is not UTF-8"
        );
        if !paths.contains(&canonical) {
            paths.push(canonical);
        }
        return Ok(paths);
    }
}

fn validate_link_target(target: &Path) -> Result<()> {
    // A leading '..' is relative to the already resolved parent. An embedded
    // '..' may follow another link within the target.
    ensure!(
        !target
            .components()
            .skip_while(|part| !matches!(part, Component::Normal(_)))
            .any(|part| part == Component::ParentDir),
        "a symbolic link target contains an embedded parent component"
    );
    Ok(())
}

// These errors can reach the caller through the runner's stderr. Only the
// owning ceiling field and index may identify the failing input.
fn path_resolution_error(error: std::io::Error) -> anyhow::Error {
    match error.kind() {
        std::io::ErrorKind::NotADirectory => anyhow::anyhow!("a path component is not a directory"),
        kind => anyhow::anyhow!("cannot resolve the native filesystem path ({kind})"),
    }
}

/// Resolve existing aliases even when the final components are absent. A
/// dangling symlink still contributes its target plus the absent suffix.
fn resolve_existing_prefix(path: &AbsolutePathBuf, links: usize) -> Result<AbsolutePathBuf> {
    ensure!(links < 40, "too many symbolic links");
    for ancestor in path.as_path().ancestors() {
        let suffix = path.as_path().strip_prefix(ancestor)?;
        match AbsolutePathBuf::from_absolute_path_checked(ancestor)
            .map_err(path_resolution_error)?
            .canonicalize()
        {
            Ok(base) => {
                if !suffix.as_os_str().is_empty() {
                    ensure!(
                        std::fs::metadata(base.as_path())
                            .map_err(path_resolution_error)?
                            .is_dir(),
                        "a path component is not a directory"
                    );
                }
                return join_literal_suffix(&base, suffix);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::symlink_metadata(ancestor) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        let target = std::fs::read_link(ancestor).map_err(path_resolution_error)?;
                        validate_link_target(&target)?;
                        let parent = ancestor.parent().context("symbolic link has no parent")?;
                        let expanded: PathBuf = if target.is_absolute() {
                            target
                        } else {
                            parent.join(target)
                        };
                        return resolve_existing_prefix(
                            &AbsolutePathBuf::from_absolute_path_checked(expanded.join(suffix))
                                .map_err(path_resolution_error)?,
                            links + 1,
                        );
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(path_resolution_error(error)),
                }
            }
            Err(error) => return Err(path_resolution_error(error)),
        }
    }
    anyhow::bail!("the filesystem path has no existing ancestor")
}
