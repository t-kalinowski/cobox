#![cfg(windows)]

#[path = "windows_mxc_support/mod.rs"]
mod mxc_support;

use anyhow::Result;
use codex_utils_cargo_bin::cargo_bin;
use pretty_assertions::assert_eq;
use serde_json::Value;
use serde_json::json;
use std::process::Command;

fn proxy(allow_local_binding: bool, allow_destination: bool) -> Value {
    json!({"enabled":true,"enableSocks5":true,"enableSocks5Udp":false,
        "allowUpstreamProxy":false,"dangerouslyAllowAllUnixSockets":false,"mode":"full",
        "domains":{"127.0.0.1":if allow_destination {"allow"} else {"deny"}},
        "allowLocalBinding":allow_local_binding})
}

fn console(policy: Value) -> Result<Command> {
    let mut command = Command::new(cargo_bin("mcp-console-sandbox")?);
    command.env("CONSOLE_POLICY", policy.to_string()).args([
        "--config-env",
        "CONSOLE_POLICY",
        "--",
        "cmd.exe",
        "/d",
        "/c",
    ]);
    Ok(command)
}

#[test]
fn workspace_profile_reads_existing_metadata() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let workspace = tempfile::tempdir()?;
    let metadata = workspace.path().join(".git");
    std::fs::create_dir(&metadata)?;
    std::fs::write(metadata.join("HEAD"), b"ref: refs/heads/main")?;
    let policy = json!({
        "extends":":workspace", "workspace":workspace.path(),
        "workspace_options":{"exclude_tmpdir_env_var":true,"exclude_slash_tmp":true}
    });
    let output = console(policy)?
        .current_dir(workspace.path())
        .arg(r"type .git\HEAD")
        .output()?;
    assert_eq!(
        (output.status.code(), output.stdout, output.stderr),
        (Some(0), b"ref: refs/heads/main".to_vec(), vec![]),
    );
    Ok(())
}

#[test]
fn filesystem_write_ceiling_preserves_ordinary_reads_and_denies() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let root = directory.path().canonicalize()?;
    let protected = root.join("editable/protected");
    let nested = protected.join("nested");
    std::fs::create_dir_all(&nested)?;
    for name in ["readable", "ordinary-denied", "ceiling-denied"] {
        std::fs::write(nested.join(name), name)?;
    }
    let unreadable = root.join("unreadable");
    std::fs::create_dir(&unreadable)?;
    std::fs::write(unreadable.join("note"), "note")?;
    let script = r#"
$ErrorActionPreference = 'Stop'
$capped = $env:TEST_CAPPED -eq 'true'
$editable = Join-Path (Get-Location) 'editable'
$nested = Join-Path $editable 'protected/nested'
$renamed = Join-Path (Get-Location) 'renamed'
function Expect-Denied($operation) {
    try { & $operation } catch [UnauthorizedAccessException] { return }
    catch [IO.IOException] {
        if (($_.Exception.HResult -band 0xffff) -eq 32) { return }
        throw
    }
    throw 'expected access denied'
}
$readable = Join-Path $nested 'readable'
if ([IO.File]::ReadAllText($readable) -ne 'readable') { throw 'read failed' }
Expect-Denied { [IO.File]::ReadAllText((Join-Path $nested 'ordinary-denied')) }
Expect-Denied { [IO.File]::ReadAllText((Join-Path (Get-Location) 'unreadable/note')) }
$stronger = Join-Path $nested 'ceiling-denied'
$absent = Join-Path (Get-Location) 'missing'
if ($capped) {
    Expect-Denied { [IO.File]::AppendAllText($readable, 'changed') }
    Expect-Denied { [IO.File]::Delete($readable) }
    Expect-Denied { [IO.File]::WriteAllText((Join-Path $nested 'new'), 'new') }
    Expect-Denied { [IO.File]::ReadAllText($stronger) }
    Expect-Denied { [IO.File]::WriteAllText($absent, 'new') }
    Expect-Denied { [IO.Directory]::Move($editable, $renamed) }
} else {
    [IO.File]::WriteAllText($readable, 'readable')
    [IO.File]::WriteAllText((Join-Path $nested 'new'), 'new')
    [IO.File]::Delete((Join-Path $nested 'new'))
    [IO.File]::WriteAllText($absent, 'new')
    [IO.File]::Delete($absent)
    if ([IO.File]::ReadAllText($stronger) -ne 'ceiling-denied') { throw 'read failed' }
    [IO.Directory]::Move($editable, $renamed)
    [IO.Directory]::Move($renamed, $editable)
}
[IO.File]::WriteAllText((Join-Path $editable 'sibling'), 'allowed')
Write-Output 'access checked'
"#;
    for capped in [false, true] {
        let mut policy = json!({"filesystem":{"kind":"restricted","entries":[
            {"path":{"type":"special","value":{"kind":"root"}},"access":"read"},
            {"path":{"type":"path","path":root},"access":"write"},
            {"path":{"type":"path","path":nested},"access":"write"},
            {"path":{"type":"path","path":nested.join("ordinary-denied")},"access":"deny"},
            {"path":{"type":"path","path":unreadable},"access":"deny"}
        ]},"network":"restricted"});
        if capped {
            policy["permission_ceiling"] = json!({"filesystem":{
                "deny_write":[protected, unreadable.join("note"), root.join("missing")],
                "deny":[nested.join("ceiling-denied")]
            }});
        }
        let output = Command::new(cargo_bin("mcp-console-sandbox")?)
            .current_dir(&root)
            .env("CONSOLE_POLICY", policy.to_string())
            .env("TEST_CAPPED", capped.to_string())
            .args([
                "--config-env",
                "CONSOLE_POLICY",
                "--",
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ])
            .output()?;
        assert!(output.status.success(), "{capped}: {output:?}");
        assert_eq!(output.stdout, b"access checked\r\n");
        assert_eq!(std::fs::read(nested.join("readable"))?, b"readable");
        assert_eq!(std::fs::read(root.join("editable/sibling"))?, b"allowed");
        assert!(!root.join("missing").exists() && !nested.join("new").exists());
    }
    Ok(())
}

#[test]
fn project_root_grants_are_materialized_before_the_ceiling() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let workspace = directory.path().join("workspace");
    std::fs::create_dir(&workspace)?;
    std::fs::write(directory.path().join("ordinary-file"), "fixture")?;
    let mut policy = json!({"filesystem":{"kind":"restricted","entries":[
        {"path":{"type":"special","value":{"kind":"root"}},"access":"read"},
        {"path":{"type":"special","value":{"kind":"project_roots","subpath":"../ordinary-file/unused"}},"access":"write"}
    ]},"network":"restricted"});
    for capped in [false, true] {
        if capped {
            policy["permission_ceiling"] =
                json!({"filesystem":{"deny":[workspace.join("private")]}});
        }
        let output = console(policy.clone())?
            .current_dir(&workspace)
            .arg("echo ready")
            .output()?;
        assert_eq!(
            (output.status.code(), output.stdout, output.stderr),
            (Some(0), b"ready\r\n".to_vec(), vec![])
        );
    }
    Ok(())
}

#[test]
fn missing_write_grant_retains_a_literal_tilde_directory() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let root = directory.path().canonicalize()?;
    let name = root.file_name().unwrap();
    let grant = root.join("~").join(name);
    let home = codex_utils_absolute_path::AbsolutePathBufGuard::home_directory().unwrap();
    let mut policy = json!({"filesystem":{"kind":"restricted","entries":[
        {"path":{"type":"special","value":{"kind":"root"}},"access":"read"},
        {"path":{"type":"path","path":root},"access":"write"},
        {"path":{"type":"path","path":grant},"access":"write"}
    ]},"network":"restricted"});
    for capped in [false, true] {
        if capped {
            policy["permission_ceiling"] = json!({"filesystem":{"deny_write":[home.join(name)]}});
        }
        let output = console(policy.clone())?
            .current_dir(&root)
            .env("TEST_NAME", name)
            .arg(r"mkdir ~\%TEST_NAME% && echo allowed>~\%TEST_NAME%\sibling")
            .output()?;
        assert!(output.status.success(), "{capped}: {output:?}");
        assert_eq!(std::fs::read(grant.join("sibling"))?, b"allowed\r\n");
        std::fs::remove_dir_all(root.join("~"))?;
    }
    Ok(())
}

#[test]
fn missing_protected_leaf_retains_its_directory_until_exit() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let root = directory.path().canonicalize()?;
    let parent = root.join("editable");
    std::fs::create_dir(&parent)?;
    let policy = json!({"extends":":workspace","workspace":root,
        "permission_ceiling":{"filesystem":{"deny":[parent.join("missing")]}}});
    let output = console(policy)?
        .current_dir(&root)
        .arg(r"dir /a /b editable && echo allowed>editable\sibling")
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(!output.stdout.is_empty());
    assert_eq!(std::fs::read(parent.join("sibling"))?, b"allowed\r\n");
    assert_eq!(std::fs::read_dir(&parent)?.count(), 1);
    Ok(())
}

#[test]
fn full_filesystem_ceiling_keeps_parent_stable_and_sibling_writable() -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::DELETE;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

    if !mxc_support::available()? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let root = directory.path().canonicalize()?;
    let parent = root.join("editable");
    std::fs::create_dir(&parent)?;
    let protected = parent.join("note");
    let sibling = parent.join("sibling");
    std::fs::write(&protected, "protected")?;
    let junction = root.join("editable-link");
    let created = Command::new("cmd.exe")
        .current_dir(&root)
        .args(["/d", "/c", "mklink", "/J", "editable-link", "editable"])
        .output()?;
    anyhow::ensure!(created.status.success(), "create junction: {created:?}");
    for (ceiling, ancestor) in [
        (json!({"deny":[protected]}), &parent),
        (
            json!({"deny":[protected],"deny_write":[protected]}),
            &parent,
        ),
        (json!({"deny":[junction.join("note")]}), &junction),
    ] {
        let policy = json!({"extends":":workspace", "workspace":root, "network":"restricted",
            "permission_ceiling":{"filesystem":ceiling}});
        let run = || -> Result<_> {
            Ok(console(policy.clone())?
                .current_dir(&root)
                .arg(r"echo allowed>editable\sibling")
                .output()?)
        };
        // A host handle requesting delete access conflicts with an ancestor
        // lease. Opening and closing it does not modify the directory.
        let hold = std::fs::OpenOptions::new()
            .access_mode(DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(ancestor)?;
        let busy = run()?;
        assert_eq!(busy.status.code(), Some(1), "{busy:?}");
        assert!(busy.stdout.is_empty() && !sibling.exists());
        drop(hold);
        let ready = run()?;
        assert!(ready.status.success(), "{ready:?}");
        assert_eq!(std::fs::read(&sibling)?, b"allowed\r\n");
        assert_eq!(std::fs::read(&protected)?, b"protected");
        std::fs::remove_file(&sibling)?;
    }
    Ok(())
}

#[test]
fn filesystem_write_ceiling_rejects_unstable_paths_before_launch() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let root = directory.path().canonicalize()?;
    std::fs::create_dir(root.join("documents"))?;
    let junction = Command::new("cmd.exe")
        .current_dir(&root)
        .args(["/d", "/c", "mklink", "/J", "private-alias", "documents"])
        .output()?;
    anyhow::ensure!(junction.status.success(), "create junction: {junction:?}");
    for (path, reason) in [
        ("private-alias", "reparse point"),
        ("private-missing/note", "missing writable directory"),
    ] {
        let output = console(json!({
            "extends":":workspace", "workspace":root, "network":"restricted",
            "permission_ceiling":{"filesystem":{"deny_write":[root.join(path)]}}
        }))?
        .current_dir(&root)
        .arg("echo launched")
        .output()?;
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let diagnostic = String::from_utf8(output.stderr)?;
        assert!(diagnostic.contains("filesystem.deny_write"), "{diagnostic}");
        assert!(diagnostic.contains(reason), "{diagnostic}");
        assert!(!diagnostic.contains("private-"), "{diagnostic}");
    }
    Ok(())
}

#[test]
fn short_directory_name_grants_the_same_write_as_its_long_name() -> Result<()> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

    if !mxc_support::available()? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let writable = directory.path().join("directory with a long name");
    std::fs::create_dir(&writable)?;
    let long = writable
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect::<Vec<_>>();
    let mut short = vec![0; 32768];
    let length = unsafe { GetShortPathNameW(long.as_ptr(), short.as_mut_ptr(), short.len() as u32) }
        as usize;
    anyhow::ensure!(
        length != 0 && length < short.len(),
        "query short directory name: {}",
        std::io::Error::last_os_error()
    );
    let short = PathBuf::from(OsString::from_wide(&short[..length]));
    if short.file_name() == writable.file_name() {
        eprintln!("SKIP: filesystem does not assign 8.3 directory names");
        return Ok(());
    }
    let policy = json!({"filesystem":{"kind":"restricted","entries":[
        {"path":{"type":"special","value":{"kind":"root"}},"access":"read"},
        {"path":{"type":"path","path":short},"access":"write"}
    ]},"network":"restricted"});
    let output = console(policy)?
        .current_dir(&writable)
        .arg("echo allowed>result.txt")
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(std::fs::read(writable.join("result.txt"))?, b"allowed\r\n");
    Ok(())
}

#[test]
fn writable_roots_cover_complete_subtrees_across_launches() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let writable = directory.path().join("writable");
    std::fs::create_dir(&writable)?;
    std::fs::write(writable.join("read-only"), "unchanged")?;
    std::fs::write(writable.join("secret"), "private")?;
    let policy = json!({"filesystem":{"kind":"restricted","entries":[
        {"path":{"type":"special","value":{"kind":"root"}},"access":"read"},
        {"path":{"type":"path","path":writable},"access":"write"},
        {"path":{"type":"path","path":writable.join("read-only")},"access":"read"},
        {"path":{"type":"path","path":writable.join("secret")},"access":"deny"}
    ]},"network":"restricted"});
    let script = r#"
$ErrorActionPreference = 'Stop'
$root = Join-Path (Get-Location) 'writable'
foreach ($name in '.git', '.agents', '.codex', '.aws', '.claude') {
    if ($env:TEST_LAUNCH -eq '1' -and [IO.Directory]::Exists((Join-Path $root $name))) { throw 'unexpected metadata directory' }
    foreach ($nested in 'ordinary', '.git', '.agents', '.codex', '.aws', '.claude') {
        $path = Join-Path (Join-Path $root $name) $nested
        [IO.Directory]::CreateDirectory($path) | Out-Null
        $value = Join-Path $path 'value'
        if ($env:TEST_LAUNCH -eq '2' -and [IO.File]::ReadAllText($value) -ne '1') { throw 'previous write lost' }
        [IO.File]::WriteAllText($value, $env:TEST_LAUNCH)
        if ([IO.File]::ReadAllText($value) -ne $env:TEST_LAUNCH) { throw 'write failed' }
        $remove = Join-Path $path 'remove'
        [IO.File]::WriteAllText($remove, 'disposable')
        [IO.File]::Delete($remove)
    }
}
foreach ($path in (Join-Path $root 'read-only'), (Join-Path $root 'secret'), (Join-Path (Get-Location) 'outside')) {
    $denied = $false
    try { [IO.File]::WriteAllText($path, 'escaped') } catch [UnauthorizedAccessException] { $denied = $true }
    if (-not $denied) { throw "unexpected write: $path" }
}
$denied = $false
try { [IO.File]::ReadAllText((Join-Path $root 'secret')) | Out-Null } catch [UnauthorizedAccessException] { $denied = $true }
if (-not $denied) { throw 'unexpected secret read' }
Write-Output 'complete subtree writable; explicit exclusions retained'
"#;
    for launch in [1, 2] {
        let output = Command::new(cargo_bin("mcp-console-sandbox")?)
            .current_dir(directory.path())
            .env("CONSOLE_POLICY", policy.to_string())
            .env("TEST_LAUNCH", launch.to_string())
            .args([
                "--config-env",
                "CONSOLE_POLICY",
                "--",
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ])
            .output()?;
        assert_eq!(
            (
                output.status.code(),
                String::from_utf8(output.stdout)?,
                String::from_utf8(output.stderr)?
            ),
            (
                Some(0),
                "complete subtree writable; explicit exclusions retained\r\n".to_owned(),
                String::new()
            )
        );
        assert_eq!(std::fs::read(writable.join("read-only"))?, b"unchanged");
        assert_eq!(std::fs::read(writable.join("secret"))?, b"private");
        assert!(!directory.path().join("outside").exists());
    }
    Ok(())
}

#[test]
fn mxc_launch_uses_the_default_policy() -> Result<()> {
    let available = mxc_support::available()?;
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        use std::io::Write;
        let mut summary = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        writeln!(
            summary,
            "- Native MXC: {}.",
            if available {
                "available; runtime contracts execute"
            } else {
                "unavailable; runtime contracts skipped; unsupported-host rejection checked"
            }
        )?;
    }
    // Exercise the shipping layout independently of other Cargo artifacts.
    let directory = tempfile::tempdir()?;
    let executable = directory.path().join("mcp-console-sandbox.exe");
    std::fs::copy(cargo_bin("mcp-console-sandbox")?, &executable)?;
    let output = Command::new(executable)
        .current_dir(directory.path())
        .env(
            "CONSOLE_POLICY",
            json!({"extends":":read-only"}).to_string(),
        )
        .args([
            "--config-env",
            "CONSOLE_POLICY",
            "--",
            "cmd.exe",
            "/d",
            "/c",
            "echo MXC_OK",
        ])
        .output()?;
    if available {
        assert_eq!(
            (output.status.code(), output.stdout, output.stderr),
            (Some(0), b"MXC_OK\r\n".to_vec(), vec![])
        );
    } else {
        assert_eq!((output.status.code(), output.stdout), (Some(1), vec![]));
        assert!(String::from_utf8(output.stderr)?.contains("WINDOWS.html#native-sandbox"));
    }
    assert_eq!(std::fs::read_dir(directory.path())?.count(), 1);
    Ok(())
}

#[test]
fn required_validation_fails_when_native_mxc_is_unavailable() -> Result<()> {
    if codex_sandboxing::windows_mxc_available() {
        return Ok(());
    }
    let output = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "mxc_launch_uses_the_default_policy",
            "--nocapture",
        ])
        .env("MCP_CONSOLE_SANDBOX_REQUIRE_MXC", "1")
        .output()?;
    assert!(!output.status.success(), "{output:?}");
    let diagnostic = format!(
        "{}{}",
        String::from_utf8(output.stdout)?,
        String::from_utf8(output.stderr)?
    );
    assert!(
        diagnostic.contains("required native MXC validation is unavailable"),
        "{diagnostic}"
    );
    Ok(())
}

#[test]
fn public_mxc_proxy_projects_environment_and_enforces_allow_and_deny() -> Result<()> {
    use std::io::Read;
    use std::io::Write;
    if !mxc_support::available()? {
        return Ok(());
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}/", listener.local_addr()?);
    let origin = std::thread::spawn(move || -> Result<()> {
        let (mut connection, _) = listener.accept()?;
        connection.set_read_timeout(Some(std::time::Duration::from_secs(/*secs*/ 5)))?;
        anyhow::ensure!(
            connection.read(&mut [0; 4096])? > 0,
            "expected an HTTP request"
        );
        connection.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nMXC_OK",
        )?;
        Ok(())
    });
    for allowed in [true, false] {
        let output = console(json!({"extends":":read-only", "proxy":proxy(/*allow_local_binding*/ true, allowed)}))?
                .env("hTtP_pRoXy", "http://127.0.0.1:1")
            .arg(format!("curl.exe --disable --silent --show-error --fail --max-time 5 --noproxy localhost --proxy %HTTP_PROXY% {url}"))
            .output()?;
        assert_eq!(
            (output.status.code(), output.stdout),
            if allowed {
                (Some(0), b"MXC_OK".to_vec())
            } else {
                (Some(22), vec![])
            },
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if !allowed {
            assert!(String::from_utf8(output.stderr)?.contains("403"));
        }
    }
    origin.join().expect("origin thread")?;
    Ok(())
}

#[test]
fn empty_domain_allowlist_closes_host_egress() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?.to_string();
    let ordinary = json!({"extends":":read-only","network":"enabled"});
    let mut capped = json!({"extends":":read-only","network":"restricted"});
    capped["permission_ceiling"] = json!({"network":{"domains":{"allow_only":[]}}});
    let mut capped_proxy = capped.clone();
    capped_proxy["proxy"] = proxy(
        /*allow_local_binding*/ true, /*allow_destination*/ true,
    );
    for (config, expected) in [
        (ordinary, "connected"),
        (capped, "blocked"),
        (capped_proxy, "blocked"),
    ] {
        let output = Command::new(cargo_bin("mcp-console-sandbox")?)
            .env("CONSOLE_POLICY", config.to_string())
            .args(["--config-env", "CONSOLE_POLICY", "--"])
            .arg(cargo_bin("mcp-console-sandbox-fixture")?)
            .args(["connect", &address])
            .output()?;
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(String::from_utf8(output.stdout)?.trim(), expected);
    }
    Ok(())
}

#[test]
fn unsupported_proxy_modes_fail_before_launch_or_state_creation() -> Result<()> {
    let root = tempfile::tempdir()?;
    for (key, value, diagnostic) in [
        ("enableSocks5Udp", json!(true), "SOCKS5 UDP"),
        (
            "dangerouslyAllowAllUnixSockets",
            json!(true),
            "Unix sockets",
        ),
        (
            "unixSockets",
            json!({"/tmp/proxy.sock": "allow"}),
            "Unix sockets",
        ),
    ] {
        let mut proxy = proxy(
            /*allow_local_binding*/ true, /*allow_destination*/ true,
        );
        proxy[key] = value;
        let output = console(json!({"extends":":read-only", "proxy":proxy,
                        "lifecycle":{"private_tmp":{"parent":root.path(),"environment":["TMP"]}}}))?
        .arg("echo launched")
        .output()?;
        assert_eq!((output.status.code(), output.stdout), (Some(1), vec![]));
        let error = String::from_utf8(output.stderr)?;
        assert!(error.contains(diagnostic), "{error}");
        assert_eq!(std::fs::read_dir(root.path())?.count(), 0);
    }
    Ok(())
}

#[test]
fn disabled_proxy_matches_absent_proxy() -> Result<()> {
    if !mxc_support::available()? {
        return Ok(());
    }
    let mut disabled = proxy(
        /*allow_local_binding*/ false, /*allow_destination*/ false,
    );
    disabled["enabled"] = json!(false);
    disabled["enableSocks5Udp"] = json!(true);
    disabled["dangerouslyAllowAllUnixSockets"] = json!(true);
    for selected in [Value::Null, disabled] {
        let output =
            console(json!({"extends":":read-only", "network":"enabled", "proxy":selected}))?
                .env_remove("HTTP_PROXY")
                .arg("if defined HTTP_PROXY (exit /b 42) else echo PROXY_DISABLED")
                .output()?;
        assert_eq!(
            (output.status.code(), output.stdout, output.stderr),
            (Some(0), b"PROXY_DISABLED\r\n".to_vec(), vec![])
        );
    }
    Ok(())
}

#[test]
fn managed_proxy_rejects_configuration_transport_collisions_before_launch() -> Result<()> {
    let root = tempfile::tempdir()?;
    for name in [
        "hTtP_pRoXy",
        "NoDe_UsE_EnV_PrOxY",
        "CoDeX_NeTwOrK_PrOxY_AtTrIbUtIoN",
    ] {
        let output = Command::new(cargo_bin("mcp-console-sandbox")?)
            .env(
                name,
                json!({"extends":":read-only",
                    "proxy":proxy(/*allow_local_binding*/ true, /*allow_destination*/ true)})
                .to_string(),
            )
            .args([
                "--config-env",
                name,
                "--",
                "cmd.exe",
                "/d",
                "/c",
                "echo launched",
            ])
            .output()?;
        assert_eq!((output.status.code(), output.stdout), (Some(1), vec![]));
        let diagnostic = String::from_utf8(output.stderr)?;
        assert!(
            diagnostic.contains("configuration transport conflicts with managed proxy environment"),
            "{diagnostic}"
        );
        assert_eq!(std::fs::read_dir(root.path())?.count(), 0);
    }
    Ok(())
}
