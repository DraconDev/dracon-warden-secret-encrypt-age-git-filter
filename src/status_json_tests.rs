//! Tests for the machine-readable `dracon-warden status --json` document.
//!
//! The contract these tests protect (2026-12-18 sync-console goal):
//!   - the document is valid JSON with the keys the console reads;
//!   - a plaintext secret never reaches the document, even when the file
//!     that holds it is the file being reported;
//!   - hook classification treats a non-executable hook as missing;
//!   - the findings scan stays bounded and ignores `.git`/binary noise.

use super::status_json::{
    build_status, dracon_filter_state, hooks_state, keys_index, local_hooks_state, render,
    scan_repo_markers, PolicyFacts, ScanBudget, ScanLimits, EXPECTED_HOOKS,
};
use std::fs;
use std::path::{Path, PathBuf};

fn write(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, content).expect("write");
}

#[cfg(unix)]
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path).expect("metadata").permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(path, permissions).expect("chmod");
}

#[test]
fn status_document_is_valid_json_with_the_console_keys() {
    let temp = tempfile::TempDir::new().expect("tmpdir");
    let keys = temp.path().join("keys");
    fs::create_dir_all(&keys).expect("keys dir");
    write(&keys.join("machine_host.age"), "ciphertext");
    write(&keys.join("owner_host.pub"), "age1....");
    write(
        &keys.join("manifest.toml"),
        "# machine_host.age / owner_host.pub -> repo: demo\n",
    );
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).expect("git dir");
    write(
        &repo.join(".git/config"),
        "[filter \"dracon\"]\n\tclean = git-crypt clean\n\tsmudge = git-crypt smudge\n",
    );

    let status = build_status(
        PolicyFacts {
            policy_path: Path::new("/tmp/policy.toml"),
            policy_valid: true,
            deprecation: None,
            repo_roots: vec![PathBuf::from("/home/dracon/Dev")],
            discovery_roots: vec![],
            pubkey_path: None,
            keys_dir: &keys,
        },
        std::slice::from_ref(&repo),
        &|_rel| true,
        &|_repo| Vec::new(),
        ScanLimits::default(),
    )
    .expect("build status");

    let rendered = render(&status).expect("render");
    let value: serde_json::Value = serde_json::from_str(&rendered).expect("valid json");
    let object = value.as_object().expect("object");
    for key in [
        "generated_at",
        "version",
        "policy",
        "roots",
        "identity",
        "hooks",
        "index",
        "managed_repos",
        "findings",
    ] {
        assert!(object.contains_key(key), "missing key {key}");
    }
    assert_eq!(status.index.secret_keys, 1);
    assert_eq!(status.index.public_keys, 1);
    assert_eq!(status.index.manifest_entries, 1);
    assert_eq!(status.managed_repos.managed, 1);
    assert_eq!(status.managed_repos.filter_configured, 1);
    // A clean repo reports zero findings — never a null body.
    assert_eq!(status.findings.plaintext_marker_files, 0);
    assert!(
        status.generated_at.contains('T'),
        "rfc3339 timestamp expected"
    );
}

#[test]
fn findings_report_the_path_but_never_the_secret_bytes() {
    let temp = tempfile::TempDir::new().expect("tmpdir");
    let repo = temp.path().join("repo");
    const SECRET: &str = "SUPER_SECRET_VALUE_DO_NOT_EMIT_42";
    // A still-encrypted worktree file: marker present, secret adjacent.
    write(
        &repo.join("config/.env"),
        &format!("API_KEY=[DRACON_SECRET:age1abcd]\nplaintext={SECRET}\n"),
    );
    let keys = temp.path().join("keys");
    fs::create_dir_all(&keys).expect("keys dir");

    let status = build_status(
        PolicyFacts {
            policy_path: Path::new("/tmp/policy.toml"),
            policy_valid: true,
            deprecation: None,
            repo_roots: vec![],
            discovery_roots: vec![],
            pubkey_path: None,
            keys_dir: &keys,
        },
        std::slice::from_ref(&repo),
        &|rel| rel.ends_with(".env"),
        &|_repo| vec!["config/.env".to_string()],
        ScanLimits::default(),
    )
    .expect("build status");
    let rendered = render(&status).expect("render");

    assert_eq!(status.findings.plaintext_marker_files, 1);
    assert!(
        status.findings.files[0].ends_with("config/.env"),
        "finding path expected, got {:?}",
        status.findings.files
    );
    assert!(
        !rendered.contains(SECRET),
        "the status document must never carry file content"
    );
    assert!(!rendered.contains("age1abcd"), "no ciphertext payloads");
}

#[test]
fn scanner_ignores_git_metadata_and_binary_files() {
    let temp = tempfile::TempDir::new().expect("tmpdir");
    let repo = temp.path().join("repo");
    write(
        &repo.join(".git/objects/pack"),
        "API_KEY=[DRACON_SECRET:should-not-count]\n",
    );
    let mut binary = vec![0u8, 1, 2, 3];
    binary.extend_from_slice(b"[DRACON_SECRET:binary]");
    fs::create_dir_all(&repo).expect("repo");
    fs::write(repo.join("image.bin"), &binary).expect("binary");
    write(&repo.join("notes.md"), "plain text without markers\n");

    let mut budget = ScanBudget::new(ScanLimits::default());
    let found = scan_repo_markers(
        &repo,
        &|_rel| true,
        &|_repo| vec!["notes.md".to_string(), "image.bin".to_string()],
        &mut budget,
    );
    assert!(found.is_empty(), "unexpected findings: {found:?}");
}

#[test]
fn hook_state_treats_non_executable_hook_as_missing() {
    let temp = tempfile::TempDir::new().expect("tmpdir");
    let hooks = temp.path().join("hooks");
    fs::create_dir_all(&hooks).expect("hooks dir");
    write(&hooks.join("pre-commit"), "#!/bin/sh\n");
    #[cfg(unix)]
    make_executable(&hooks.join("pre-commit"));
    write(&hooks.join("pre-push"), "#!/bin/sh\n");
    #[cfg(unix)]
    {
        // Deliberately NOT executable: a silent bypass must read as missing.
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(hooks.join("pre-push"))
            .expect("meta")
            .permissions();
        permissions.set_mode(0o644);
        fs::set_permissions(hooks.join("pre-push"), permissions).expect("chmod");
    }

    let state = hooks_state(Some(hooks.clone()));
    assert_eq!(state.expected, EXPECTED_HOOKS.map(String::from).to_vec());
    assert_eq!(state.installed, vec!["pre-commit".to_string()]);
    assert_eq!(
        state.missing,
        vec!["pre-push".to_string(), "pre-rebase".to_string()]
    );

    let absent = hooks_state(None);
    assert!(absent.hooks_path.is_none());
    assert_eq!(absent.installed.len(), 0);
    assert_eq!(absent.missing.len(), EXPECTED_HOOKS.len());
}

#[test]
fn keys_index_counts_names_without_reading_secrets() {
    let temp = tempfile::TempDir::new().expect("tmpdir");
    let keys = temp.path().join("keys");
    fs::create_dir_all(&keys).expect("keys dir");
    write(
        &keys.join("machine_a.age"),
        "-----BEGIN AGE ENCRYPTED FILE-----",
    );
    write(
        &keys.join("machine_b.age"),
        "-----BEGIN AGE ENCRYPTED FILE-----",
    );
    write(&keys.join("owner_a.pub"), "age1aaa");
    write(&keys.join("master.pub"), "age1bbb");
    let index = keys_index(&keys);
    assert_eq!(index.secret_keys, 2);
    assert_eq!(index.public_keys, 2);
    assert_eq!(index.manifest_entries, 0);
}

#[test]
fn dracon_filter_state_distinguishes_section_from_clean_command() {
    let temp = tempfile::TempDir::new().expect("tmpdir");
    let with_clean = temp.path().join("with-clean");
    let section_only = temp.path().join("section-only");
    let plain = temp.path().join("plain");
    for path in [&with_clean, &section_only, &plain] {
        fs::create_dir_all(path.join(".git")).expect("git dir");
    }
    write(
        &with_clean.join(".git/config"),
        "[filter \"dracon\"]\n\tprocess = dracon-warden filter-process\n",
    );
    write(
        &section_only.join(".git/config"),
        "[filter \"dracon\"]\n\tsmudge = only-smudge\n",
    );
    write(&plain.join(".git/config"), "[core]\n\tbare = false\n");

    assert_eq!(dracon_filter_state(&with_clean), (true, true));
    assert_eq!(dracon_filter_state(&section_only), (true, false));
    assert_eq!(dracon_filter_state(&plain), (false, false));
}

#[test]
fn findings_scan_is_bounded_by_the_limits() {
    let temp = tempfile::TempDir::new().expect("tmpdir");
    let repo = temp.path().join("repo");
    for index in 0..20 {
        write(
            &repo.join(format!("dir{index}/secret.txt")),
            "[DRACON_SECRET:abc]\n",
        );
    }
    let limits = ScanLimits {
        max_repos: 1,
        max_bytes: 64,
        max_file_bytes: 1024,
        time_budget: std::time::Duration::from_secs(5),
    };
    let mut budget = ScanBudget::new(limits);
    let candidates: Vec<String> = (0..20)
        .map(|index| format!("dir{index}/secret.txt"))
        .collect();
    let found = scan_repo_markers(
        &repo,
        &|_rel| true,
        &|_repo| candidates.clone(),
        &mut budget,
    );
    assert!(
        found.len() < 20,
        "byte budget should truncate, got {found:?}"
    );
    assert!(budget.capped, "truncation must be reported as capped");
}

/// The objective asks for "global/local hook install state": the global
/// `core.hooksPath` is only one of two enforcement paths, because the global
/// wrapper chains the repo's own hook. A repo whose local warden hooks were
/// deleted runs unguarded even with a perfect global directory, so the
/// document must name partial local sets instead of reporting a single
/// global "installed 3/3" that hides them.
#[test]
fn local_hook_state_reports_partial_and_foreign_hook_sets() {
    let temp = tempfile::TempDir::new().expect("tmpdir");

    // A repo with a partial warden-owned local set: pre-commit + pre-push
    // carry the marker, pre-rebase is absent.
    let partial = temp.path().join("partial");
    let hooks = partial.join(".git/hooks");
    fs::create_dir_all(&hooks).expect("hooks dir");
    write(
        &hooks.join("pre-commit"),
        "# dracon-warden-managed-hook-v1\nexec true\n",
    );
    write(
        &hooks.join("pre-push"),
        "# dracon-warden-managed-hook-v1\nexec true\n",
    );

    // A repo whose hooks belong to the user, not to warden.
    let foreign = temp.path().join("foreign");
    let foreign_hooks = foreign.join(".git/hooks");
    fs::create_dir_all(&foreign_hooks).expect("hooks dir");
    write(
        &foreign_hooks.join("pre-commit"),
        "#!/bin/sh\n# user hook\nexit 0\n",
    );

    // A repo with a complete warden-owned set.
    let complete = temp.path().join("complete");
    let complete_hooks = complete.join(".git/hooks");
    fs::create_dir_all(&complete_hooks).expect("hooks dir");
    for hook in EXPECTED_HOOKS {
        write(
            &complete_hooks.join(hook),
            "# dracon-warden-managed-hook-v1\nexec true\n",
        );
    }

    let repos = vec![partial.clone(), foreign.clone(), complete.clone()];
    let state = local_hooks_state(&repos);

    assert_eq!(state.repos_checked, 3);
    assert_eq!(state.installed, 2, "only warden-owned sets count");
    assert_eq!(state.complete, 1, "only the full set is complete");
    assert!(!state.capped);

    let partial_entry = state
        .repos
        .iter()
        .find(|entry| entry.repo == partial.display().to_string())
        .expect("partial repo listed");
    assert_eq!(partial_entry.installed, vec!["pre-commit", "pre-push"]);
    assert_eq!(partial_entry.missing, vec!["pre-rebase"]);
    assert!(
        partial_entry.hooks_dir.ends_with(".git/hooks"),
        "hooks dir is reported so an operator can look at it: {}",
        partial_entry.hooks_dir
    );

    assert!(
        !state
            .repos
            .iter()
            .any(|entry| entry.repo == foreign.display().to_string()),
        "a foreign hook is not warden enforcement"
    );
}

/// The local block has to reach the serialized document, otherwise the panel
/// cannot render it.
#[test]
fn status_document_serializes_the_local_hook_block() {
    let temp = tempfile::TempDir::new().expect("tmpdir");
    let keys = temp.path().join("keys");
    fs::create_dir_all(&keys).expect("keys dir");
    let repo = temp.path().join("repo");
    let hooks = repo.join(".git/hooks");
    fs::create_dir_all(&hooks).expect("hooks dir");
    write(
        &hooks.join("pre-commit"),
        "# dracon-warden-managed-hook-v1\nexec true\n",
    );

    let status = build_status(
        PolicyFacts {
            policy_path: Path::new("/tmp/policy.toml"),
            policy_valid: true,
            deprecation: None,
            repo_roots: vec![PathBuf::from("/home/dracon/Dev")],
            discovery_roots: vec![],
            pubkey_path: None,
            keys_dir: &keys,
        },
        std::slice::from_ref(&repo),
        &|_| false,
        &|_| Vec::new(),
        ScanLimits::default(),
    )
    .expect("status");

    let rendered = render(&status).expect("render");
    let parsed: serde_json::Value = serde_json::from_str(&rendered).expect("json");
    let local = &parsed["hooks"]["local"];
    assert_eq!(local["repos_checked"], 1);
    assert_eq!(local["installed"], 1);
    assert_eq!(local["complete"], 0);
    assert_eq!(local["capped"], false);
    assert_eq!(local["repos"][0]["installed"][0], "pre-commit");
}
