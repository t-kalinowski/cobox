use super::*;
use pretty_assertions::assert_eq;

#[test]
fn concurrent_ceilings_share_the_first_missing_component() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let placeholder = root.join("future");
    let first_temp = tempfile::tempdir().unwrap();
    let second_temp = tempfile::tempdir().unwrap();
    for (first_field, second_field, denied) in [
        ("deny", "deny", placeholder.join("record")),
        ("deny", "deny", placeholder.clone()),
        ("deny_write", "deny", placeholder.join("record")),
        ("deny", "deny_write", placeholder.clone()),
    ] {
        let mut request = fixture("ready-stdin", &[]);
        request["filesystem"]["entries"]
            .as_array_mut()
            .unwrap()
            .push(json!({"path":{"type":"path","path":root},"access":"write"}));
        let mut start = |field: &str, temp: &Path| {
            request["permission_ceiling"] = json!({"filesystem":{(field):[denied]}});
            start_ready(&root, temp, &request)
        };
        let first = start(first_field, first_temp.path());
        let second = start(second_field, second_temp.path());
        assert!(first.wait_with_output().unwrap().status.success());
        assert!(
            placeholder.is_file(),
            "second launch still owns the mountpoint"
        );
        assert!(second.wait_with_output().unwrap().status.success());
        assert!(!placeholder.exists(), "last launch released the mountpoint");
    }
}

#[test]
fn ordinary_and_capped_launches_share_workspace_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let first_temp = tempfile::tempdir().unwrap();
    let second_temp = tempfile::tempdir().unwrap();
    let metadata = root.join(".git");
    let published = root.join("published");
    std::fs::write(&published, "original").unwrap();
    let mut ordinary = fixture("ready-stdin", &[]);
    ordinary["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"path":{"type":"path","path":root},"access":"write"}),
            json!({"path":{"type":"path","path":metadata},"access":"read"}),
        ]);
    let mut capped = ordinary.clone();
    capped["permission_ceiling"] = json!({"filesystem":{"deny_write":[published]}});
    let mut denied_metadata = ordinary.clone();
    denied_metadata["permission_ceiling"] = json!({"filesystem":{"deny":[metadata]}});
    for (first, second) in [
        (&ordinary, &capped),
        (&capped, &ordinary),
        (&ordinary, &denied_metadata),
        (&denied_metadata, &ordinary),
    ] {
        let first = start_ready(&root, first_temp.path(), first);
        assert!(
            metadata.exists(),
            "first launch reserved repository metadata"
        );
        let second = start_ready(&root, second_temp.path(), second);
        assert!(first.wait_with_output().unwrap().status.success());
        assert!(
            metadata.exists(),
            "second launch still holds repository metadata"
        );
        assert!(second.wait_with_output().unwrap().status.success());
        assert!(
            !metadata.exists(),
            "last launch released repository metadata"
        );
        assert_eq!(std::fs::read_to_string(&published).unwrap(), "original");
    }
}

#[test]
fn ordinary_and_capped_launches_share_a_missing_file_prefix() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let first_temp = tempfile::tempdir().unwrap();
    let second_temp = tempfile::tempdir().unwrap();
    let first_missing = root.join("future");
    let requested = first_missing.join("record");
    let mut capped = fixture("ready-stdin", &[]);
    capped["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":{"type":"path","path":root},"access":"write"}));
    let mut ordinary = capped.clone();
    ordinary["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":{"type":"path","path":requested},"access":"read"}));
    capped["permission_ceiling"] = json!({"filesystem":{"deny":[requested]}});
    for (first_request, second_request) in [(&ordinary, &capped), (&capped, &ordinary)] {
        let first = start_ready(&root, first_temp.path(), first_request);
        let second = start_ready(&root, second_temp.path(), second_request);
        assert!(first.wait_with_output().unwrap().status.success());
        assert!(
            first_missing.is_file(),
            "second launch still holds the file"
        );
        assert!(second.wait_with_output().unwrap().status.success());
        assert!(!first_missing.exists(), "last launch released the file");
    }
}

#[test]
fn ordinary_launch_retires_files_on_the_system_temporary_filesystems() {
    use std::os::unix::fs::MetadataExt;
    let primary = std::fs::metadata("/tmp").unwrap().dev();
    let secondary = std::fs::symlink_metadata("/var/tmp")
        .ok()
        .filter(|m| {
            m.is_dir() && m.uid() == 0 && (m.mode() & 0o022 == 0 || m.mode() & libc::S_ISVTX != 0)
        })
        .map(|m| m.dev());
    for location in ["/tmp", "/var/tmp", "/dev/shm"] {
        let Ok(workspace) = tempfile::tempdir_in(location) else {
            continue;
        };
        let device = workspace.path().metadata().unwrap().dev();
        let protected = workspace.path().join("future");
        let mut value = request(&["/bin/true"]);
        value["filesystem"]["entries"]
            .as_array_mut()
            .unwrap()
            .extend([
                json!({"path":{"type":"path","path":workspace.path()},"access":"write"}),
                json!({"path":{"type":"path","path":protected.join("record")},"access":"read"}),
            ]);
        let output = run(frame(&value), &[]);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty());
        if device == primary || secondary == Some(device) {
            assert!(output.stderr.is_empty(), "{output:?}");
            assert!(!protected.exists());
        } else {
            assert_eq!(
                std::str::from_utf8(&output.stderr).unwrap(),
                "sandbox retained a temporary mountpoint: no protected same-mount cleanup location was available\n"
            );
            assert!(protected.is_file());
            assert_eq!(std::fs::metadata(protected).unwrap().len(), 0);
        }
    }
}

fn start_ready(root: &Path, launcher_temp: &Path, request: &Value) -> std::process::Child {
    let (mut child, mut bootstrap) = spawn(
        runner(root)
            .env("TMPDIR", launcher_temp)
            .stdin(Stdio::piped()),
    );
    bootstrap.write_all(&frame(request)).unwrap();
    drop(bootstrap);
    let mut ready = [0; 5];
    if child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut ready)
        .is_err()
    {
        panic!(
            "launch did not reach ready: {:?}",
            child.wait_with_output().unwrap()
        );
    }
    assert_eq!(&ready, b"ready");
    child
}

#[test]
fn write_ceiling_applies_the_restricted_filesystem_socket_policy_with_open_networking() {
    let dir = tempfile::tempdir().unwrap();
    let protected = dir.path().join("record");
    std::fs::write(&protected, "fixture").unwrap();
    let mut value = fixture("filesystem-socket-policy", &[]);
    value["network"] = json!("enabled");
    for filesystem in [value["filesystem"].clone(), json!({"kind":"unrestricted"})] {
        value["filesystem"] = filesystem;
        if value["filesystem"]["kind"] == "unrestricted" {
            value["permission_ceiling"] = json!({"filesystem":{"deny_write":[protected]}});
        }
        let output = run(frame(&value), &[]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"local pair allowed; VM family denied\n");
    }
}

#[test]
fn write_ceiling_validates_intermediate_links_of_a_projected_grant() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let source = root.join("source");
    let alias = root.join("grant");
    std::fs::create_dir(&source).unwrap();
    std::fs::create_dir(root.join("detour")).unwrap();
    std::os::unix::fs::symlink("detour/../source", root.join("intermediate")).unwrap();
    std::os::unix::fs::symlink("intermediate", &alias).unwrap();
    let mut value = request(&["/bin/true"]);
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":{"type":"path","path":alias},"access":"write"}));
    value["permission_ceiling"] = json!({"filesystem":{"deny_write":[source.join("record")]}});
    let output = run(frame(&value), &[]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "mcp-console-sandbox: resolve filesystem.deny_write at an ordinary grant alias: a symbolic link target contains an embedded parent component\n"
    );
}

#[test]
fn write_ceiling_retains_the_directory_containing_a_protected_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let parent = root.join("documents");
    let record = parent.join("record");
    std::fs::create_dir(&parent).unwrap();
    std::fs::write(&record, "original").unwrap();
    let mut value = request(&[
        "/bin/sh",
        "-ec",
        "test \"$(cat documents/record)\" = original; echo permitted > documents/notes; if mv documents archive 2>/dev/null; then exit 31; fi",
    ]);
    value["cwd"] = json!(root);
    value["network"] = json!("enabled");
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":{"type":"path","path":root},"access":"write"}));
    value["permission_ceiling"] = json!({"filesystem":{"deny_write":[record]}});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(parent.join("notes")).unwrap(),
        "permitted\n"
    );
}

#[test]
fn full_ceiling_retains_writable_ancestors_of_a_denied_path() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let documents = root.join("documents");
    let work = documents.join("work");
    let record = work.join("record");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(&record, "fixture").unwrap();
    for write_denied in [json!([]), json!([record])] {
        let mut value = request(&[
            "/bin/sh",
            "-ec",
            r#"
            while IFS=' ' read -r id parent device root mount options; do
                printf '%b\0' "$mount"
            done </proc/self/mountinfo
            if cat documents/work/record 2>/dev/null; then exit 31; fi
            echo permitted > documents/work/notes
            "#,
        ]);
        value["cwd"] = json!(root);
        value["network"] = json!("enabled");
        value["filesystem"]["entries"]
            .as_array_mut()
            .unwrap()
            .push(json!({"path":{"type":"path","path":root},"access":"write"}));
        value["permission_ceiling"] =
            json!({"filesystem":{"deny":[record],"deny_write":write_denied}});
        let output = run(frame(&value), &[]);
        assert!(output.status.success(), "{output:?}");
        // The kernel lists each bind mount separately, even when its source
        // and parent have the same device number. The shell decoded each
        // mountinfo pathname and terminated it with a NUL.
        for expected in [&documents, &work] {
            assert!(
                output
                    .stdout
                    .split(|byte| *byte == 0)
                    .any(|mount| { mount == expected.as_os_str().as_encoded_bytes() }),
                "missing ancestor mount: {}",
                expected.display()
            );
        }
        assert_eq!(
            std::fs::read_to_string(work.join("notes")).unwrap(),
            "permitted\n"
        );
    }
}

#[test]
fn full_ceiling_on_a_stable_file_alias_preserves_an_unrelated_command() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let target = root.join("document");
    let alias = root.join("shortcut");
    std::fs::write(&target, "fixture").unwrap();
    std::os::unix::fs::symlink("document", &alias).unwrap();
    let mut value = request(&["/bin/echo", "unrelated command ran"]);
    value["network"] = json!("enabled");
    value["permission_ceiling"] = json!({"filesystem":{"deny":[alias]}});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"unrelated command ran\n");
}

#[test]
fn full_ceiling_reports_a_writable_symlink_without_disclosing_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let target = root.join("target");
    let alias = root.join("private-link-name");
    std::fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(target, &alias).unwrap();
    let mut value = request(&["/bin/echo", "target started"]);
    value["network"] = json!("enabled");
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":{"type":"path","path":root},"access":"write"}));
    value["permission_ceiling"] = json!({"filesystem":{"deny":[alias.join("document")]}});
    let output = run(frame(&value), &[]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("filesystem.deny cannot cross a writable symbolic link"),
        "{output:?}"
    );
    assert!(!stderr.contains("private-link-name"), "{output:?}");
}

#[test]
fn full_ceiling_rejects_linux_procfs_before_target_start() {
    let dir = tempfile::tempdir().unwrap();
    let alias = dir.path().join("process-metadata");
    std::os::unix::fs::symlink("/proc", &alias).unwrap();
    for path in [
        Path::new("/"),
        Path::new("/proc"),
        Path::new("/proc/version"),
        &alias.join("version"),
    ] {
        let mut value = request(&["/bin/echo", "target started"]);
        value["network"] = json!("enabled");
        value["permission_ceiling"] = json!({"filesystem":{"deny":[path]}});
        let output = run(frame(&value), &[]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("filesystem.deny cannot cover the Linux /proc mount"),
            "{output:?}"
        );
        assert!(
            !stderr.contains("process-metadata") && !stderr.contains("/proc/version"),
            "{output:?}"
        );
    }
}

#[test]
fn full_ceiling_uses_only_granted_mounts_under_the_linux_device_tree() {
    let mut value = request(&["/bin/echo", "target started"]);
    value["network"] = json!("enabled");
    value["permission_ceiling"] = json!({"filesystem":{"deny":["/dev/zero"]}});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"target started\n");

    let dir = tempfile::tempdir_in("/dev/shm").unwrap();
    let record = dir.path().join("record");
    std::fs::write(&record, "fixture").unwrap();
    value["permission_ceiling"] = json!({"filesystem":{"deny":[record]}});
    let output = run(frame(&value), &[]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("filesystem.deny requires a mounted directory beneath /dev"),
        "{output:?}"
    );
    assert!(!stderr.contains("record"), "{output:?}");

    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":{"type":"path","path":"/dev/shm"},"access":"write"}));
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"target started\n");
}

#[test]
fn write_ceiling_preserves_reads_and_subtracts_nested_writes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let protected = root.join("protected");
    let nested = protected.join("nested");
    let hidden = protected.join("hidden");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::create_dir(&hidden).unwrap();
    std::fs::write(nested.join("record"), "original").unwrap();
    std::fs::write(hidden.join("record"), "private").unwrap();
    std::fs::write(protected.join("secret"), "private").unwrap();
    let mut value = request(&[
        "/bin/sh",
        "-ec",
        r#"
        test "$(cat protected/nested/record)" = original
        if (echo changed > protected/nested/record) 2>/dev/null; then exit 31; fi
        if (echo new > protected/nested/new) 2>/dev/null; then exit 32; fi
        if cat protected/hidden/record 2>/dev/null; then exit 33; fi
        if (echo new > future) 2>/dev/null; then exit 34; fi
        if cat protected/secret 2>/dev/null; then exit 35; fi
        echo permitted > public
        "#,
    ]);
    value["cwd"] = json!(root);
    value["network"] = json!("enabled");
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"path":{"type":"path","path":root},"access":"write"}),
            json!({"path":{"type":"path","path":nested},"access":"write"}),
            json!({"path":{"type":"path","path":hidden},"access":"deny"}),
        ]);
    value["permission_ceiling"] = json!({"filesystem":{
        "deny_write":[protected, root.join("future")], "deny":[protected.join("secret")]
    }});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(nested.join("record")).unwrap(),
        "original"
    );
    assert!(!root.join("future").exists());
    assert_eq!(
        std::fs::read_to_string(root.join("public")).unwrap(),
        "permitted\n"
    );
}

#[test]
fn write_ceiling_restricts_an_unrestricted_filesystem_through_a_path_alias() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let protected = root.join("protected");
    std::fs::create_dir(&protected).unwrap();
    std::fs::write(protected.join("record"), "original").unwrap();
    std::os::unix::fs::symlink(&protected, root.join("alias")).unwrap();
    let mut value = request(&[
        "/bin/sh",
        "-ec",
        "test \"$(cat alias/record)\" = original; if (echo changed > protected/record) 2>/dev/null; then exit 31; fi; echo permitted > public",
    ]);
    value["cwd"] = json!(root);
    value["network"] = json!("enabled");
    value["filesystem"] = json!({"kind":"unrestricted"});
    value["permission_ceiling"] = json!({"filesystem":{"deny_write":[protected]}});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(protected.join("record")).unwrap(),
        "original"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("public")).unwrap(),
        "permitted\n"
    );
}

#[test]
fn write_ceiling_rejects_linux_virtual_mounts_before_start() {
    let dir = tempfile::tempdir().unwrap();
    let alias = dir.path().join("devices");
    std::os::unix::fs::symlink("/dev", &alias).unwrap();
    for path in [Path::new("/proc"), Path::new("/"), &alias.join("shm")] {
        let mut value = request(&["/bin/echo", "target started"]);
        value["network"] = json!("enabled");
        value["permission_ceiling"] = json!({"filesystem":{"deny_write":[path]}});
        let output = run(frame(&value), &[]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Linux /dev or /proc mount"), "{output:?}");
        assert!(
            !stderr.contains("devices/shm") && !stderr.contains("/dev/shm"),
            "{output:?}"
        );
    }
}

#[test]
fn write_ceiling_preserves_a_granted_child_of_an_unreadable_directory() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let hidden = root.join("hidden");
    let visible = hidden.join("visible");
    std::fs::create_dir_all(&visible).unwrap();
    std::fs::write(visible.join("record"), "original").unwrap();
    std::fs::write(hidden.join("private"), "private").unwrap();
    let mut value = request(&[
        "/bin/sh",
        "-ec",
        r#"
        test "$(cat hidden/visible/record)" = original
        if (echo new > hidden/visible/new) 2>/dev/null; then exit 31; fi
        if cat hidden/private 2>/dev/null; then exit 32; fi
        "#,
    ]);
    value["cwd"] = json!(root);
    value["network"] = json!("enabled");
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"path":{"type":"path","path":hidden},"access":"deny"}),
            json!({"path":{"type":"path","path":visible},"access":"write"}),
        ]);
    value["permission_ceiling"] = json!({"filesystem":{"deny_write":[hidden]}});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert!(!visible.join("new").exists());
}

#[test]
fn write_ceiling_masks_the_first_missing_component() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    for existing_parent in [false, true] {
        let output = root.join("output");
        if existing_parent {
            std::fs::create_dir(&output).unwrap();
        }
        let mut value = request(&[
            "/bin/sh",
            "-ec",
            "if mkdir -p output/private 2>/dev/null; then exit 31; fi; mkdir -p output/public",
        ]);
        value["cwd"] = json!(root);
        value["network"] = json!("enabled");
        value["filesystem"]["entries"]
            .as_array_mut()
            .unwrap()
            .push(json!({"path":{"type":"path","path":root},"access":"write"}));
        value["permission_ceiling"] = json!({"filesystem":{"deny_write":[output.join("private")]}});
        let result = run(frame(&value), &[]);
        assert_eq!(result.status.success(), existing_parent, "{result:?}");
        assert_eq!(output.join("public").is_dir(), existing_parent);
        assert!(!output.join("private").exists());
    }
}

#[test]
fn write_ceiling_does_not_grant_reads_below_ordinary_denies() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let hidden = root.join("hidden");
    std::fs::create_dir(&hidden).unwrap();
    let record = hidden.join("record");
    std::fs::write(&record, "private").unwrap();
    let mut value = request(&[
        "/bin/sh",
        "-ec",
        "if cat hidden/record 2>/dev/null; then exit 31; fi; echo permitted > public",
    ]);
    value["cwd"] = json!(root);
    value["network"] = json!("enabled");
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"path":{"type":"path","path":root},"access":"write"}),
            json!({"path":{"type":"path","path":hidden},"access":"deny"}),
        ]);
    value["permission_ceiling"] = json!({"filesystem":{"deny_write":[record]}});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(root.join("public")).unwrap(),
        "permitted\n"
    );
}

#[test]
fn write_capped_workspace_keeps_a_missing_read_only_carveout_absent() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    std::fs::write(root.join("record"), "present").unwrap();
    std::fs::write(root.join("hidden"), "private").unwrap();
    let mut value = request(&[
        "/bin/sh",
        "-ec",
        "test ! -e future; test ! -r hidden; cat record",
    ]);
    value["cwd"] = json!(root);
    value["network"] = json!("enabled");
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"path":{"type":"path","path":root},"access":"write"}),
            json!({"path":{"type":"path","path":root.join("future/child")},"access":"read"}),
            json!({"path":{"type":"path","path":root.join("hidden")},"access":"deny"}),
        ]);
    value["permission_ceiling"] = json!({"filesystem":{"deny_write":[root]}});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"present");
    assert!(!root.join("future").exists());
}

#[test]
fn full_ceiling_on_missing_workspace_metadata_allows_an_unrelated_write() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let metadata = root.join(".git");
    let mut value = request(&["/bin/sh", "-ec", "test ! -r .git; echo ready > notes"]);
    value["cwd"] = json!(root);
    value["network"] = json!("enabled");
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":{"type":"path","path":root},"access":"write"}));
    value["permission_ceiling"] = json!({"filesystem":{"deny":[metadata]}});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(root.join("notes")).unwrap(),
        "ready\n"
    );
    assert!(
        !metadata.exists(),
        "the missing metadata mountpoint was released"
    );
}

#[test]
fn full_ceiling_reuses_a_directory_mask_after_a_sibling_grant_reopens() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let work = root.join("work");
    let private = work.join("private");
    let reopened = private.join("output");
    let alias = root.join("archive");
    std::fs::create_dir_all(&reopened).unwrap();
    std::fs::write(private.join("record"), "hidden").unwrap();
    std::fs::write(reopened.join("record"), "hidden").unwrap();
    std::os::unix::fs::symlink(&private, &alias).unwrap();
    let mut value = request(&[
        "/bin/sh",
        "-ec",
        r#"
        test ! -e archive/record
        test ! -r archive/output/record
        echo ready > work/private/output/notes
    "#,
    ]);
    value["cwd"] = json!(root);
    value["network"] = json!("enabled");
    value["filesystem"]["entries"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"path":{"type":"path","path":work},"access":"write"}),
            json!({"path":{"type":"path","path":private},"access":"deny"}),
            json!({"path":{"type":"path","path":reopened},"access":"write"}),
        ]);
    value["permission_ceiling"] =
        json!({"filesystem":{"deny":[alias.join("record"), alias.join("output/record")]}});
    let output = run(frame(&value), &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(reopened.join("notes")).unwrap(),
        "ready\n"
    );
}
