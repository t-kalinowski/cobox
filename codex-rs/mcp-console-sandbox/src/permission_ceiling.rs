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
        for path in &self.filesystem.deny {
            literal_absolute_path(path)?;
        }
        self.domain_filter().map(|_| ())
    }

    fn is_active(&self) -> bool {
        !self.filesystem.deny.is_empty()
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

    /// Clamp concrete and symbolic grants, retaining broad grants with denied
    /// holes. The returned spellings also supply final macOS deny rules.
    pub fn apply_filesystem(
        &self,
        filesystem: &mut FileSystemSandboxPolicy,
        cwd: &AbsolutePathBuf,
        workspace: &AbsolutePathBuf,
        private_storage: Option<&Path>,
    ) -> Result<Vec<AbsolutePathBuf>> {
        if self.filesystem.deny.is_empty() {
            return Ok(Vec::new());
        }
        ensure!(
            !filesystem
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
        let mut denied = Vec::new();
        for value in &self.filesystem.deny {
            for path in path_aliases(&literal_absolute_path(value)?)? {
                if !denied.contains(&path) {
                    denied.push(path);
                }
            }
        }
        if let Some(storage) = private_storage {
            let storage = AbsolutePathBuf::from_absolute_path_checked(storage)?;
            ensure!(
                !path_aliases(&storage)?
                    .iter()
                    .any(|path| denied.iter().any(|deny| overlaps(path, deny))),
                "the filesystem permission ceiling conflicts with required private storage: {}",
                storage.display()
            );
        }
        if filesystem.kind == FileSystemSandboxKind::Unrestricted {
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
                let resolved = resolve_existing_prefix(&native, /*links*/ 0)?;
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
                            "cannot enforce a filesystem permission ceiling across a read-only alias to a target outside the ceiling: {}",
                            native.display()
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
        // Native mounts may rebind an alias's resolved target after an earlier
        // deny mask. Give each retained grant the corresponding logical deny,
        // so the backend reapplies it after that bind. Merely denying the real
        // path leaves a hole when /alias -> /real is itself a writable root.
        let mut projected = Vec::new();
        for (logical, resolved) in grant_aliases {
            for path in &denied {
                if contains(&resolved, path) {
                    // Component counts also handle Windows case variants; the
                    // containment check above already used native case folding.
                    let suffix: PathBuf = path
                        .as_path()
                        .components()
                        .skip(resolved.as_path().components().count())
                        .collect();
                    projected.push(logical.join(suffix));
                }
            }
        }
        denied.extend(projected);
        // Redundant nested admin denies need only one native mask. Keep both
        // logical and resolved aliases when neither contains the other.
        let mut minimal = Vec::new();
        for path in denied {
            if minimal.iter().any(|parent| contains(parent, &path)) {
                continue;
            }
            minimal.retain(|child| !contains(&path, child));
            minimal.push(path);
        }
        for path in &minimal {
            entries.push(FileSystemSandboxEntry::new(
                path.clone().into(),
                FileSystemAccessMode::Deny,
            ));
        }
        filesystem.entries = entries;
        Ok(minimal)
    }
}

fn literal_absolute_path(value: &str) -> Result<AbsolutePathBuf> {
    let path = Path::new(value);
    ensure!(
        path.is_absolute(),
        "filesystem.deny in the sandbox permission ceiling requires absolute paths: {value}"
    );
    ensure!(
        !value.contains('\0') && !path.components().any(|part| matches!(part,
            Component::Normal(name) if name.to_string_lossy().contains(['*', '?', '[', ']', '{', '}'])
        )),
        "filesystem.deny in the sandbox permission ceiling requires literal paths without wildcards: {value}"
    );
    ensure!(
        !path.components().any(|part| part == Component::ParentDir),
        "filesystem.deny in the sandbox permission ceiling does not accept parent components: {value}"
    );
    AbsolutePathBuf::from_absolute_path_checked(path).map_err(Into::into)
}

#[cfg(not(windows))]
fn contains(parent: &AbsolutePathBuf, path: &AbsolutePathBuf) -> bool {
    PathUri::from(path.clone()).starts_with(&PathUri::from(parent.clone()))
}

#[cfg(windows)]
fn contains(parent: &AbsolutePathBuf, path: &AbsolutePathBuf) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::TRUE;
    use windows_sys::Win32::Globalization::CSTR_EQUAL;
    use windows_sys::Win32::Globalization::CompareStringOrdinal;

    // Match Windows' native case folding, including missing Unicode path tails.
    // Existing prefixes have already had 8.3 and reparse aliases resolved.
    let parent: Vec<u16> = parent.as_path().as_os_str().encode_wide().collect();
    let path: Vec<u16> = path.as_path().as_os_str().encode_wide().collect();
    path.len() >= parent.len()
        && unsafe {
            CompareStringOrdinal(
                parent.as_ptr(),
                parent.len() as i32,
                path.as_ptr(),
                parent.len() as i32,
                TRUE,
            )
        } == CSTR_EQUAL
        && (path.len() == parent.len()
            || parent
                .last()
                .is_some_and(|c| *c == u16::from(b'\\') || *c == u16::from(b'/'))
            || path
                .get(parent.len())
                .is_some_and(|c| *c == u16::from(b'\\') || *c == u16::from(b'/')))
}

fn overlaps(left: &AbsolutePathBuf, right: &AbsolutePathBuf) -> bool {
    contains(left, right) || contains(right, left)
}

fn path_aliases(path: &AbsolutePathBuf) -> Result<Vec<AbsolutePathBuf>> {
    let resolved = resolve_existing_prefix(path, /*links*/ 0)?;
    Ok(if &resolved == path {
        vec![path.clone()]
    } else {
        vec![path.clone(), resolved]
    })
}

/// Resolve existing aliases even when the final components are absent. A
/// dangling symlink still contributes its target plus the absent suffix.
fn resolve_existing_prefix(path: &AbsolutePathBuf, links: usize) -> Result<AbsolutePathBuf> {
    ensure!(
        links < 40,
        "too many symbolic links in a filesystem permission ceiling path: {}",
        path.display()
    );
    for ancestor in path.as_path().ancestors() {
        let suffix = path.as_path().strip_prefix(ancestor)?;
        match AbsolutePathBuf::from_absolute_path_checked(ancestor)?.canonicalize() {
            Ok(base) => return Ok(base.join(suffix)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::symlink_metadata(ancestor) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        let target = std::fs::read_link(ancestor)?;
                        let parent = ancestor.parent().context("symbolic link has no parent")?;
                        let expanded: PathBuf = if target.is_absolute() {
                            target
                        } else {
                            parent.join(target)
                        };
                        return resolve_existing_prefix(
                            &AbsolutePathBuf::from_absolute_path_checked(expanded.join(suffix))?,
                            links + 1,
                        );
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(error)
                            .context("inspect filesystem permission ceiling path alias");
                    }
                }
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "resolve filesystem permission ceiling path {}",
                        path.display()
                    )
                });
            }
        }
    }
    anyhow::bail!(
        "cannot resolve filesystem permission ceiling path {}",
        path.display()
    )
}
