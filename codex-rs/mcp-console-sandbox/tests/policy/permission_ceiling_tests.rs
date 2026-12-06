use super::*;
use pretty_assertions::assert_eq;

#[test]
fn filesystem_ceiling_rejects_non_utf8_aliases_with_the_field_index() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join(OsStr::from_bytes(b"native-\xff"));
    // The link itself can carry native bytes even on a UTF-8 filesystem.
    let alias = root.path().join("utf8-alias");
    std::os::unix::fs::symlink(target, &alias).unwrap();
    for field in ["deny", "deny_write"] {
        let mut value = request(&["/bin/echo", "ready"]);
        value["permission_ceiling"] = json!({"filesystem":{field:[alias]}});
        let output = run(frame(&value), &[]);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(
            message.contains(&format!("filesystem.{field}[0]")),
            "{message}"
        );
        assert!(message.contains("UTF-8"), "{message}");
        assert!(!message.contains("utf8-alias"), "{message}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn sibling_write_ceilings_share_ancestor_rules_in_native_setup() {
    let root = tempfile::tempdir().unwrap();
    let parent = root
        .path()
        .canonicalize()
        .unwrap()
        .join("group/".repeat(70));
    std::fs::create_dir_all(&parent).unwrap();
    let siblings = (0..192)
        .map(|i| parent.join(format!("leaf-{i}")))
        .collect::<Vec<_>>();
    let mut value = request(&["/bin/echo", "ready"]);
    value["permission_ceiling"] = json!({"filesystem":{"deny_write":siblings}});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"ready\n");
}

#[test]
fn filesystem_denies_clamp_descendant_grants_and_unrestricted_profiles() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let denied = root.join("private");
    std::fs::create_dir_all(denied.join("nested")).unwrap();
    std::fs::write(denied.join("nested/secret"), "secret").unwrap();
    for unrestricted in [false, true] {
        let mut value = request(&[
            "/bin/sh",
            "-c",
            "echo started; if cat private/nested/secret 2>/dev/null; then exit 31; fi; if echo bad > private/nested/new 2>/dev/null; then exit 32; fi; echo allowed > public; echo clamped",
        ]);
        // Filesystem enforcement is independent of networking. Avoid requiring
        // a host capable of creating a network namespace for this contract.
        value["network"] = json!("enabled");
        value["cwd"] = json!(root);
        value["filesystem"] = if unrestricted {
            json!({"kind":"unrestricted"})
        } else {
            json!({"kind":"restricted", "entries":[
                {"path":{"type":"special","value":{"kind":"root"}},"access":"read"},
                {"path":{"type":"path","path":root},"access":"write"},
                {"path":{"type":"special","value":{"kind":"project_roots","subpath":"private/nested"}},"access":"write"},
                {"path":{"type":"path","path":denied.join("nested")},"access":"read"}
            ]})
        };
        value["permission_ceiling"] =
            json!({"filesystem":{"deny":[denied, denied.join("nested")]}});
        let output = run(frame(&value), &[]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"started\nclamped\n");
        assert_eq!(
            std::fs::read_to_string(root.join("public")).unwrap(),
            "allowed\n"
        );
        assert!(!denied.join("nested/new").exists());
    }
}

#[test]
fn unrestricted_ignores_discarded_grants_when_a_ceiling_is_present() {
    let dir = tempfile::tempdir().unwrap();
    let regular_file = dir.path().join("regular");
    std::fs::write(&regular_file, "fixture").unwrap();
    let mut value = request(&["/bin/echo", "ready"]);
    value["filesystem"] = json!({
        "kind": "unrestricted",
        "entries": [{"path": {"type": "path", "path": regular_file.join("ignored")}, "access": "read"}],
    });
    for ceiling in [
        json!({}),
        json!({"filesystem":{"deny_write":[regular_file]}}),
    ] {
        value["permission_ceiling"] = ceiling;
        let output = run(frame(&value), &[]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"ready\n");
    }
}

// Linux skips nonexistent bind sources. Seatbelt diagnoses the ordinary grant.
#[cfg(target_os = "linux")]
#[test]
fn unmountable_ordinary_grants_keep_their_native_behavior() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("regular-file");
    std::fs::write(&file, "ordinary fixture").unwrap();
    let separate = dir.path().join("separate");
    std::fs::write(&separate, "covered fixture").unwrap();
    for access in ["write", "read"] {
        let mut value = request(&["/bin/echo", "ready"]);
        value["filesystem"]["entries"]
            .as_array_mut()
            .unwrap()
            .push(json!({"path":{"type":"path","path":file.join("absent")},"access":access}));
        for ceiling in [
            json!({}),
            json!({"filesystem":{"deny":[separate]}}),
            json!({"filesystem":{"deny_write":[separate]}}),
        ] {
            value["permission_ceiling"] = ceiling;
            let output = run(frame(&value), &[]);
            assert!(output.status.success(), "{access}: {output:?}");
            assert_eq!(output.stdout, b"ready\n");
        }
    }
}

#[test]
fn filesystem_denies_cover_symlink_grants_and_missing_descendants() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let denied = root.join("private");
    std::fs::create_dir(&denied).unwrap();
    std::fs::write(denied.join("secret"), "secret").unwrap();
    std::os::unix::fs::symlink(&denied, root.join("alias")).unwrap();
    let mut value = request(&[
        "/bin/sh",
        "-c",
        "echo started; if cat alias/secret 2>/dev/null; then exit 31; fi; if mkdir -p alias/missing 2>/dev/null; then exit 32; fi; echo clamped",
    ]);
    value["network"] = json!("enabled");
    value["cwd"] = json!(root);
    value["filesystem"]["entries"].as_array_mut().unwrap().extend([
        json!({"path":{"type":"path","path":root},"access":"write"}),
        json!({"path":{"type":"path","path":root.join("alias")},"access":"write"}),
        json!({"path":{"type":"path","path":root.join("alias/missing/child")},"access":"write"}),
    ]);
    value["permission_ceiling"] = json!({"filesystem":{"deny":[denied]}});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"started\nclamped\n");
    assert!(!denied.join("missing").exists());
}

#[test]
fn filesystem_denies_cover_a_subtree_of_a_writable_alias() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let real = root.join("real");
    let alias = root.join("alias");
    std::fs::create_dir_all(real.join("private")).unwrap();
    std::fs::write(real.join("private/secret"), "secret").unwrap();
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    let mut value = fixture(
        "probe-filesystem-denies",
        &[
            alias.join("private/secret").to_str().unwrap(),
            alias.join("private/new").to_str().unwrap(),
            alias.join("public").to_str().unwrap(),
        ],
    );
    value["network"] = json!("enabled");
    value["permission_ceiling"] = json!({"filesystem":{"deny":[real.join("private")]}});
    for grant in [&real, &alias] {
        let mut value = value.clone();
        value["filesystem"]["entries"]
            .as_array_mut()
            .unwrap()
            .push(json!({"path":{"type":"path","path":grant},"access":"write"}));
        let output = run(frame(&value), &[]);
        // Seatbelt rejects a writable root that contains a user-controlled
        // symlink. Access through the alias under a physical grant is supported.
        if cfg!(target_os = "macos") && grant == &alias {
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("symlinked writable roots are not supported"),
                "{output:?}"
            );
        } else {
            assert!(output.status.success(), "{output:?}");
            assert_eq!(output.stdout, b"started\nclamped\n");
            assert_eq!(
                std::fs::read_to_string(real.join("public")).unwrap(),
                "allowed"
            );
        }
    }
}

#[test]
fn invalid_permission_ceiling_and_external_enforcement_fail_before_target_start() {
    for ceiling in [
        json!({"filesystem":{"deny":["relative/path"]}}),
        json!({"filesystem":{"deny":["/tmp/*.secret"]}}),
        json!({"filesystem":{"deny":["/tmp/parent/../child"]}}),
        json!({"filesystem":{"deny_write":["relative/path"]}}),
        json!({"filesystem":{"deny_write":["/tmp/parent/../child"]}}),
        json!({"network":{"deny_local_binding":null}}),
        json!({"filesystem":{"deny":["/tmp/secret"]},"unknown":true}),
    ] {
        let mut value = request(&["/bin/echo", "launched"]);
        value["permission_ceiling"] = ceiling;
        let output = run(frame(&value), &[]);
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
    }
    let mut value = request(&["/bin/echo", "launched"]);
    value["filesystem"] = json!({"kind":"external-sandbox"});
    value["permission_ceiling"] = json!({"filesystem":{"deny":["/tmp/secret"]}});
    let output = run(frame(&value), &[]);
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("permission ceiling"),
        "{output:?}"
    );
}

#[test]
fn private_storage_cannot_reopen_a_denied_path() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let mut value = request(&["/bin/echo", "launched"]);
    value["lifecycle"] = json!({"private_tmp":{"parent":root,"environment":["TMPDIR"]}});
    for filesystem in [json!({"deny":[root]}), json!({"deny_write":[root]})] {
        value["permission_ceiling"] = json!({"filesystem":filesystem});
        let output = run(frame(&value), &[]);
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("permission ceiling conflicts with required private storage"),
            "{output:?}"
        );
    }
}

#[test]
fn filesystem_ceiling_resolution_errors_identify_the_rule_without_disclosing_paths() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let file = root.join("private-fixture-file");
    let ambiguous = root.join("private-fixture-link");
    std::fs::write(&file, "fixture").unwrap();
    std::fs::create_dir(root.join("existing")).unwrap();
    std::os::unix::fs::symlink("existing/../absent", &ambiguous).unwrap();
    for (path, reason) in [
        (file.join("child"), "a path component is not a directory"),
        (
            ambiguous.join("child"),
            "a symbolic link target contains an embedded parent component",
        ),
    ] {
        for field in ["deny", "deny_write"] {
            let mut value = request(&["/bin/echo", "launched"]);
            value["network"] = json!("enabled");
            value["permission_ceiling"] = json!({"filesystem":{field:[root.join("other"), path]}});
            let output = run(frame(&value), &[]);
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert!(output.stdout.is_empty(), "{output:?}");
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(
                stderr,
                format!("mcp-console-sandbox: resolve filesystem.{field}[1]: {reason}\n")
            );
        }
    }
}

#[test]
fn write_ceiling_diagnostics_identify_the_rule_without_disclosing_its_path() {
    let mut value = request(&["/bin/echo", "launched"]);
    value["permission_ceiling"] =
        json!({"filesystem":{"deny_write":["/valid","private-fixture-name"]}});
    let output = run(frame(&value), &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("filesystem.deny_write[1]"), "{stderr}");
    assert!(stderr.contains("absolute"), "{stderr}");
    assert!(!stderr.contains("private-fixture-name"), "{stderr}");
}

#[cfg(target_os = "macos")]
#[test]
fn write_ceiling_preserves_ordinary_reads_after_seatbelt_extensions() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let protected = root.join("protected");
    let nested = protected.join("nested");
    let alias = root.join("alias");
    std::fs::create_dir_all(&nested).unwrap();
    std::os::unix::fs::symlink(&protected, root.join("intermediate")).unwrap();
    std::os::unix::fs::symlink("intermediate", &alias).unwrap();
    std::fs::write(nested.join("visible"), "fixture").unwrap();
    std::fs::write(nested.join("hidden"), "private fixture").unwrap();
    let mut value = request(&[
        "/bin/sh",
        "-c",
        r#"
set -eu
test "$(cat protected/nested/visible)" = fixture
test ! -w protected/nested/visible
test ! -w alias/nested/visible
test ! -r protected/nested/hidden
mkdir future
if mkdir future/child 2>/dev/null; then exit 1; fi
echo sibling > writable
"#,
    ]);
    value["network"] = json!("enabled");
    value["cwd"] = json!(root);
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"path":{"type":"path","path":root},"access":"write"}),
            json!({"path":{"type":"path","path":nested},"access":"write"}),
            json!({"path":{"type":"path","path":nested.join("hidden")},"access":"deny"}),
        ]);
    value["macos_seatbelt_profile_extension"] = json!(format!(
        "(allow file-write* (subpath {}))",
        serde_json::to_string(&root).unwrap()
    ));
    value["permission_ceiling"] =
        json!({"filesystem":{"deny_write":[alias,root.join("future/child")]}});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(root.join("writable")).unwrap(),
        "sibling\n"
    );
    assert!(!root.join("future/child").exists());
}

#[test]
fn unresolved_network_permissions_fail_before_target_start() {
    let mut value = request(&["/bin/echo", "launched"]);
    value["network"] = json!("enabled");
    value["permission_ceiling"] = json!({"network":{"domains":{"allow_only":["*.example.com"]}}});
    let mut upstream_proxy = proxy_config();
    upstream_proxy["allowUpstreamProxy"] = json!(true);
    let mut unix_proxy = proxy_config();
    unix_proxy["dangerouslyAllowAllUnixSockets"] = json!(true);
    for (proxy, message) in [
        (Value::Null, "requires a managed proxy"),
        (upstream_proxy, "upstream proxy routing"),
        (unix_proxy, "host Unix sockets"),
    ] {
        value["proxy"] = proxy;
        let output = run(frame(&value), &[]);
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(message),
            "{output:?}"
        );
    }
}

#[test]
fn domain_rules_filter_the_requested_proxy() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let response = serve_allowed_response(listener);
    let mut value = fixture("proxy-get", &[&url]);
    value["proxy"] = proxy_config();
    value["proxy"]["allowLocalBinding"] = json!(false);
    #[cfg(target_os = "macos")]
    {
        value["macos_seatbelt_profile_extension"] = json!("(allow network*)");
    }
    for domains in [json!({"deny":["127.0.0.1"]}), json!({"allow_only":[]})] {
        value["permission_ceiling"] =
            json!({"network":{"domains":domains,"deny_local_binding":true}});
        let output = run(frame(&value), &[]);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stdout.starts_with(b"HTTP/1.1 403"), "{output:?}");
    }
    value["permission_ceiling"] =
        json!({"network":{"domains":{"allow_only":["127.0.0.1"]},"deny_local_binding":true}});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.ends_with(b"allowed"), "{output:?}");
    response.join().unwrap();
}

#[test]
fn domain_filter_preserves_restricted_networking() {
    let mut value = fixture("context", &[]);
    value["permission_ceiling"] =
        json!({"network":{"domains":{"allow_only":["*.example.com"]},"deny_local_binding":false}});
    #[cfg(target_os = "macos")]
    {
        value["macos_seatbelt_profile_extension"] = json!("(allow network*)");
    }
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    let context: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        context["environment"].get("HTTP_PROXY").is_none(),
        "{context}"
    );
    #[cfg(target_os = "macos")]
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        value["command"] = fixture(
            "probe-denied-connect",
            &[&listener.local_addr().unwrap().to_string()],
        )["command"]
            .clone();
        let output = run(frame(&value), &[]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"started\ndenied\n");
    }
}

#[test]
fn local_binding_denial_preserves_outbound_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    for deny_local_binding in [None, Some(false), Some(true)] {
        let denied = deny_local_binding.unwrap_or(false);
        let mut value = fixture(
            "probe-local-binding",
            &[if denied { "denied" } else { "allowed" }, &address],
        );
        value["network"] = json!("enabled");
        #[cfg(target_os = "macos")]
        {
            value["macos_seatbelt_profile_extension"] = json!("(allow network*)");
        }
        if let Some(deny_local_binding) = deny_local_binding {
            value["permission_ceiling"] =
                json!({"network":{"deny_local_binding":deny_local_binding}});
        }
        let output = run(frame(&value), &[]);
        assert!(
            output.status.success(),
            "{deny_local_binding:?}: {output:?}"
        );
        assert_eq!(
            output.stdout,
            if denied {
                b"started\nbinding-denied\nconnected\n".as_slice()
            } else {
                b"started\nbound\nconnected\n".as_slice()
            }
        );
    }
}

#[test]
fn domain_filter_blocks_direct_host_loopback_with_local_binding_allowed() {
    // On Linux a separate host address distinguishes the destination from
    // listeners in the target's network namespace.
    let host = if cfg!(target_os = "linux") {
        "127.0.0.2"
    } else {
        "127.0.0.1"
    };
    let listener = TcpListener::bind((host, 0)).unwrap();
    let mut value = fixture(
        "probe-denied-connect",
        &[&listener.local_addr().unwrap().to_string()],
    );
    value["proxy"] = proxy_config();
    value["permission_ceiling"] = json!({"network":{"domains":{"deny":[host]}}});
    #[cfg(target_os = "macos")]
    {
        value["macos_seatbelt_profile_extension"] = json!("(allow network*)");
    }
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"started\ndenied\n");
}

#[test]
fn binding_ceiling_preserves_private_destinations_through_the_proxy() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}/", listener.local_addr().unwrap());
    let response = serve_allowed_response(listener);
    let mut value = fixture("proxy-get-with-binding-denied", &[&origin]);
    value["proxy"] = proxy_config();
    value["proxy"]["domains"] = json!({"*": "allow"});
    value["permission_ceiling"] = json!({"network":{"deny_local_binding":true}});
    #[cfg(target_os = "macos")]
    {
        value["macos_seatbelt_profile_extension"] = json!("(allow network*)");
    }
    // The wildcard permits this private destination only with the ordinary
    // proxy's private-network permission. The target cannot bind in either case.
    value["proxy"]["allowLocalBinding"] = json!(false);
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert!(
        output
            .stdout
            .starts_with(b"started\nbinding-denied\nHTTP/1.1 403"),
        "{output:?}"
    );
    value["proxy"]["allowLocalBinding"] = json!(true);
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert!(
        output
            .stdout
            .starts_with(b"started\nbinding-denied\nHTTP/1.1 200"),
        "{output:?}"
    );
    assert!(output.stdout.ends_with(b"allowed"), "{output:?}");
    response.join().unwrap();
}

fn serve_allowed_response(listener: TcpListener) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        use std::io::BufRead;
        let (mut stream, _) = listener.accept().unwrap();
        for line in std::io::BufReader::new(&stream).lines() {
            if line.unwrap().is_empty() {
                break;
            }
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nallowed")
            .unwrap();
    })
}

#[cfg(target_os = "macos")]
#[test]
fn domain_filter_allows_matching_proxy_requests_and_local_binding() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let response = serve_allowed_response(listener);
    let mut value = fixture("proxy-get", &[&format!("http://{address}/")]);
    value["proxy"] = proxy_config();
    value["permission_ceiling"] = json!({"network":{"domains":{"allow_only":["127.0.0.1"]}}});
    value["macos_seatbelt_profile_extension"] = json!("(allow network*)");
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.ends_with(b"allowed"), "{output:?}");
    response.join().unwrap();
    value["command"] = fixture("proxy-listener-transport", &[])["command"].clone();
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"bound\nproxy TCP endpoint only\n");
}

#[cfg(target_os = "macos")]
#[test]
fn filesystem_denies_survive_macos_extension_grants() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let denied = root.join("private");
    std::fs::create_dir_all(denied.join("nested")).unwrap();
    let secret = denied.join("nested/secret");
    std::fs::write(&secret, "secret").unwrap();
    let mut value = fixture(
        "probe-filesystem-denies",
        &[
            secret.to_str().unwrap(),
            denied.join("nested/new").to_str().unwrap(),
            root.join("public").to_str().unwrap(),
        ],
    );
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":{"type":"path","path":root},"access":"write"}));
    value["permission_ceiling"] = json!({"filesystem":{"deny":[denied]}});
    value["macos_seatbelt_profile_extension"] = json!(format!(
        "(allow file-read* file-write* (subpath {}))",
        serde_json::to_string(&denied.join("nested")).unwrap()
    ));
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"started\nclamped\n");
}

#[test]
fn ceiling_covering_a_read_only_git_pointer_keeps_its_gitdir_read_only() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let checkout = root.join("checkout");
    let store = root.join("store");
    let gitdir = store.join("metadata");
    std::fs::create_dir(&checkout).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    let pointer = checkout.join(".git");
    std::fs::write(&pointer, "gitdir: ../store/metadata\n").unwrap();
    let mut value = request(&[]);
    value["network"] = json!("enabled");
    value["cwd"] = json!(root);
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"path":{"type":"path","path":root},"access":"write"}),
            json!({"path":{"type":"path","path":pointer},"access":"read"}),
        ]);
    for (extra, access_check) in [
        (None, "test -r store/metadata && test ! -w store/metadata"),
        (Some((&store, "deny")), "test ! -r store/metadata"),
        (Some((&gitdir, "write")), "test -w store/metadata"),
        (Some((&pointer, "write")), "test -w store/metadata"),
    ] {
        let mut value = value.clone();
        value["command"] = json!(["/bin/sh", "-c", access_check]);
        if let Some((path, mode)) = extra {
            value["filesystem"]["entries"]
                .as_array_mut()
                .unwrap()
                .push(json!({"path":{"type":"path","path":path},"access":mode}));
        }
        for ceiling in [
            json!({}),
            json!({"filesystem":{"deny":[pointer]}}),
            json!({"filesystem":{"deny":[checkout]}}),
        ] {
            value["permission_ceiling"] = ceiling;
            let output = run(frame(&value), &[]);
            assert!(output.status.success(), "{value}: {output:?}");
        }
    }
}

#[test]
fn read_only_alias_to_an_independent_target_is_rejected_before_launch() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let hidden = root.join("hidden");
    let shared = root.join("shared");
    let alias = hidden.join("alias");
    std::fs::create_dir(&hidden).unwrap();
    std::fs::create_dir(&shared).unwrap();
    std::os::unix::fs::symlink(&shared, &alias).unwrap();
    let mut value = request(&["/bin/echo", "launched"]);
    value["network"] = json!("enabled");
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":{"type":"path","path":alias},"access":"read"}));
    value["permission_ceiling"] = json!({"filesystem":{"deny":[hidden]}});
    let output = run(frame(&value), &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("read-only alias to a target outside the ceiling"),
        "{output:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn ceiling_preserves_native_validation_of_ordinary_logical_restrictions() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let work = root.join("work");
    let private = root.join("private");
    std::fs::create_dir(&work).unwrap();
    std::fs::create_dir(&private).unwrap();
    std::fs::write(private.join("key"), "fixture").unwrap();
    std::os::unix::fs::symlink(&private, work.join("alias")).unwrap();
    let logical = work.join("alias/key");
    let mut value = request(&["/bin/echo", "launched"]);
    value["network"] = json!("enabled");
    for access in ["deny", "read"] {
        let mut value = value.clone();
        value["filesystem"]["entries"]
            .as_array_mut()
            .unwrap()
            .extend([
                json!({"path":{"type":"path","path":work},"access":"write"}),
                json!({"path":{"type":"path","path":logical},"access":access}),
            ]);
        for ceiling in [json!({}), json!({"filesystem":{"deny":[private]}})] {
            value["permission_ceiling"] = ceiling;
            let output = run(frame(&value), &[]);
            assert!(!output.status.success(), "{access}: {output:?}");
            assert!(output.stdout.is_empty(), "{output:?}");
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            assert!(
                diagnostic.contains("crosses writable symlink"),
                "{output:?}"
            );
            assert!(diagnostic.contains(logical.to_str().unwrap()), "{output:?}");
        }
    }
}

#[test]
fn full_ceiling_keeps_a_read_only_alias_beneath_an_existing_directory_mask() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for (alias_name, target_name, ordinary_mask) in [
        ("alias", "private", false),
        ("short", "store/deep/tree/private", false),
        ("shared", "masked", true),
    ] {
        let target = root.join(target_name);
        let alias = root.join(alias_name);
        std::fs::create_dir_all(target.join("child")).unwrap();
        std::fs::write(target.join("child/record"), "fixture").unwrap();
        std::os::unix::fs::symlink(&target, &alias).unwrap();
        let work = if ordinary_mask {
            target.join("work")
        } else {
            root.join("work")
        };
        std::fs::create_dir_all(&work).unwrap();
        let mut value = request(&[
            "/bin/sh",
            "-ec",
            r#"test ! -e "$1/child/record"; test ! -e "$2/child/record"; echo ready > "$3/ready""#,
            "sh",
            alias.to_str().unwrap(),
            target.to_str().unwrap(),
            work.to_str().unwrap(),
        ]);
        value["cwd"] = json!(root);
        value["network"] = json!("enabled");
        value["filesystem"]["entries"]
            .as_array_mut()
            .unwrap()
            .extend([
                json!({"path":{"type":"path","path":work},"access":"write"}),
                json!({"path":{"type":"path","path":alias.join("child")},"access":"write"}),
                json!({"path":{"type":"path","path":alias.join("child/record")},"access":"read"}),
            ]);
        let ceiling = if ordinary_mask {
            value["filesystem"]["entries"]
                .as_array_mut()
                .unwrap()
                .push(json!({"path":{"type":"path","path":target},"access":"deny"}));
            target.join("child")
        } else {
            target
        };
        value["permission_ceiling"] = json!({"filesystem":{"deny":[ceiling]}});
        let output = run(frame(&value), &[]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            std::fs::read_to_string(work.join("ready")).unwrap(),
            "ready\n"
        );
    }
}

#[test]
fn ordinary_deny_keeps_its_resolved_path_outside_the_ceiling() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let private = root.join("private");
    let physical = root.join("physical");
    let work = root.join("work");
    for path in [&private, &physical, &work] {
        std::fs::create_dir(path).unwrap();
    }
    std::os::unix::fs::symlink(&physical, private.join("alias")).unwrap();
    let key = physical.join("key");
    std::fs::write(&key, "fixture").unwrap();
    let mut value = fixture(
        "probe-filesystem-denies",
        &[
            key.to_str().unwrap(),
            key.to_str().unwrap(),
            work.join("public").to_str().unwrap(),
        ],
    );
    value["network"] = json!("enabled");
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"path":{"type":"path","path":work},"access":"write"}),
            json!({"path":{"type":"path","path":private.join("alias/key")},"access":"deny"}),
        ]);
    value["permission_ceiling"] = json!({"filesystem":{"deny":[private]}});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"started\nclamped\n");
}

#[cfg(target_os = "linux")]
#[test]
fn nested_ceiling_mask_respects_ordinary_denies_and_grants() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let private = root.join("private");
    let reopened = private.join("reopened");
    let work = root.join("work");
    std::fs::create_dir_all(&reopened).unwrap();
    std::fs::create_dir(&work).unwrap();
    let alias = root.join("alias");
    std::os::unix::fs::symlink(&reopened, &alias).unwrap();
    for (key, writable, writable_parent) in [
        (private.join("key"), &work, false),
        (private.join("key"), &reopened, false),
        (reopened.join("key"), &reopened, false),
        (reopened.join("key"), &alias, false),
        (reopened.join("key"), &reopened, true),
    ] {
        std::fs::write(&key, "fixture").unwrap();
        let mut value = fixture(
            "probe-filesystem-denies",
            &[
                key.to_str().unwrap(),
                key.to_str().unwrap(),
                writable.join("public").to_str().unwrap(),
            ],
        );
        value["network"] = json!("enabled");
        value["filesystem"]["entries"]
            .as_array_mut()
            .unwrap()
            .extend([
                json!({"path":{"type":"path","path":private},"access":"deny"}),
                json!({"path":{"type":"path","path":writable},"access":"write"}),
            ]);
        if writable_parent {
            value["filesystem"]["entries"]
                .as_array_mut()
                .unwrap()
                .push(json!({"path":{"type":"path","path":root},"access":"write"}));
        }
        value["permission_ceiling"] = json!({"filesystem":{"deny":[key]}});
        let output = run(frame(&value), &[]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"started\nclamped\n");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn ceiling_deny_below_an_intervening_read_grant_keeps_the_native_setup_error() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let readonly = root.join("private/readonly");
    let key = readonly.join("key");
    std::fs::create_dir_all(&readonly).unwrap();
    std::fs::write(&key, "fixture").unwrap();
    let mut value = request(&["/bin/echo", "launched"]);
    value["network"] = json!("enabled");
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"path":{"type":"path","path":root.join("private")},"access":"deny"}),
            json!({"path":{"type":"path","path":readonly},"access":"read"}),
        ]);
    value["permission_ceiling"] = json!({"filesystem":{"deny":[key]}});
    let output = run(frame(&value), &[]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.starts_with("bwrap: Can't ")
            && stderr.contains(&format!("{}: Read-only file system", key.display())),
        "{stderr}"
    );
}

#[test]
fn literal_tilde_directory_in_ceiling_preserves_access_to_home() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let physical = root.join("data");
    let alias = root.join("data-alias");
    std::fs::create_dir(&physical).unwrap();
    std::os::unix::fs::symlink(&physical, &alias).unwrap();
    let literal = physical.join("~");
    let home = std::env::home_dir().unwrap();
    let mut value = request(&["/bin/test", "-r", home.to_str().unwrap()]);
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"path":{"type":"path","path":alias},"access":"read"}),
            json!({"path":{"type":"path","path":physical},"access":"write"}),
        ]);
    value["permission_ceiling"] = json!({"filesystem":{"deny":[literal]}});
    let output = run(frame(&value), &[]);
    assert!(
        output.status.success(),
        "missing literal directory: {output:?}"
    );
    std::fs::create_dir(&literal).unwrap();
    let output = run(frame(&value), &[]);
    assert!(
        output.status.success(),
        "existing literal directory: {output:?}"
    );
}
