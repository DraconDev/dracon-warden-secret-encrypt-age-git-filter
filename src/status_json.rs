//! Machine-readable `dracon-warden status --json`.
//!
//! WHY THIS MODULE (2026-12-18, sync-console goal): the console needs one
//! stable document describing what warden actually has in place — policy,
//! roots, identity, git hooks, key index, managed repos and plaintext-marker
//! findings. The human `status` table answers a different question (it lists
//! policy resolution), so the JSON path computes its own, wider snapshot.
//!
//! SECRET DISCIPLINE: this module NEVER reads key material. The key index
//! counts *file names* in the keys directory; a secret file's bytes are not
//! opened, and the findings scanner only reports worktree paths whose content
//! carries a `[DRACON_SECRET:` marker. `status_json_tests.rs` seeds a
//! plaintext secret and asserts it never reaches the document.

use anyhow::{Context, Result};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Worktree marker that means "this file is still ciphertext".
pub(crate) const MARKER_PREFIX: &[u8] = b"[DRACON_SECRET:";

/// Hooks warden installs globally. Order is the document's order.
pub(crate) const EXPECTED_HOOKS: [&str; 3] = ["pre-commit", "pre-push", "pre-rebase"];

/// Bounds for the read-only findings scan. A dashboard must never turn into
/// a full-fleet I/O storm, so the scanner stops on whichever budget runs out
/// first and reports `capped: true`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ScanLimits {
    pub max_repos: usize,
    pub max_bytes: u64,
    pub max_file_bytes: u64,
    pub time_budget: Duration,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_repos: 50,
            max_bytes: 32 * 1024 * 1024,
            max_file_bytes: 1024 * 1024,
            time_budget: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct StatusPolicy {
    pub path: String,
    pub valid: bool,
    pub deprecation: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct StatusRoots {
    pub repo_roots: Vec<String>,
    pub discovery_roots: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct StatusIdentity {
    pub pubkey_path: String,
    pub pubkey_present: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct StatusHooks {
    /// Global `core.hooksPath`, if git has one.
    pub hooks_path: Option<String>,
    pub expected: Vec<String>,
    pub installed: Vec<String>,
    pub missing: Vec<String>,
    /// Repo-local `.git/hooks` fallback state. Warden installs global hooks,
    /// but `setup-hooks --local` and the pre-existing per-repo installs are a
    /// SECOND enforcement path: the global wrapper chains `$LOCAL_HOOK`, so a
    /// repo whose local hooks vanished still runs unguarded. Reporting only
    /// the global path would hide exactly that regression.
    pub local: StatusLocalHooks,
}

#[derive(Debug, Serialize, Default, Clone, PartialEq, Eq)]
pub(crate) struct StatusLocalHooks {
    /// Repos whose `.git/hooks` holds at least one warden-owned hook.
    pub installed: usize,
    /// Repos whose local hook set covers every hook warden installs.
    pub complete: usize,
    pub repos_checked: usize,
    /// Bounded sample of repos carrying local hooks (path + which ones).
    pub repos: Vec<StatusLocalHookRepo>,
    /// True when the sample list hit `LOCAL_HOOK_SAMPLE_LIMIT`.
    pub capped: bool,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub(crate) struct StatusLocalHookRepo {
    pub repo: String,
    pub hooks_dir: String,
    pub installed: Vec<String>,
    pub missing: Vec<String>,
}

/// How many repos the local-hook sample names before it stops listing them.
pub(crate) const LOCAL_HOOK_SAMPLE_LIMIT: usize = 20;

#[derive(Debug, Serialize)]
pub(crate) struct StatusKeyIndex {
    pub keys_dir: String,
    pub secret_keys: usize,
    pub public_keys: usize,
    pub manifest_entries: usize,
}

#[derive(Debug, Serialize)]
pub(crate) struct StatusManagedRepos {
    pub discovered: usize,
    pub managed: usize,
    pub filter_configured: usize,
    /// True when discovery was truncated by the scan budget.
    pub capped: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct StatusFindings {
    pub scanned_repos: usize,
    pub plaintext_marker_files: usize,
    pub capped: bool,
    pub files: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct WardenStatus {
    pub generated_at: String,
    pub version: String,
    pub policy: StatusPolicy,
    pub roots: StatusRoots,
    pub identity: StatusIdentity,
    pub hooks: StatusHooks,
    pub index: StatusKeyIndex,
    pub managed_repos: StatusManagedRepos,
    pub findings: StatusFindings,
}

pub(crate) fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Classify the hooks directory WITHOUT guessing: a hook counts as installed
/// only when it exists and is executable (a non-executable pre-commit file is
/// a silent bypass, which is exactly the state an operator needs to see).
pub(crate) fn hooks_state(hooks_path: Option<PathBuf>) -> StatusHooks {
    let expected: Vec<String> = EXPECTED_HOOKS.iter().map(|hook| hook.to_string()).collect();
    let mut installed = Vec::new();
    let mut missing = Vec::new();
    for hook in &expected {
        let present = hooks_path
            .as_ref()
            .map(|dir| is_executable_file(&dir.join(hook)))
            .unwrap_or(false);
        if present {
            installed.push(hook.clone());
        } else {
            missing.push(hook.clone());
        }
    }
    StatusHooks {
        hooks_path: hooks_path.map(|path| path.display().to_string()),
        expected,
        installed,
        missing,
        local: StatusLocalHooks::default(),
    }
}

/// Classify each repo's LOCAL hooks without ever writing: a hook counts only
/// when the file exists AND carries a warden marker (a user hook is not
/// warden enforcement). Bounded by `LOCAL_HOOK_SAMPLE_LIMIT`.
pub(crate) fn local_hooks_state(repos: &[PathBuf]) -> StatusLocalHooks {
    let mut state = StatusLocalHooks {
        repos_checked: repos.len(),
        ..StatusLocalHooks::default()
    };
    for repo in repos {
        let Some(hooks_dir) = crate::common_hooks_dir(repo) else {
            continue;
        };
        let mut installed = Vec::new();
        let mut missing = Vec::new();
        for hook in EXPECTED_HOOKS {
            let path = hooks_dir.join(hook);
            if crate::is_warden_hook(&path) || crate::is_legacy_warden_hook(&path) {
                installed.push(hook.to_string());
            } else {
                missing.push(hook.to_string());
            }
        }
        if installed.is_empty() {
            continue;
        }
        state.installed += 1;
        if missing.is_empty() {
            state.complete += 1;
        }
        if state.repos.len() < LOCAL_HOOK_SAMPLE_LIMIT {
            state.repos.push(StatusLocalHookRepo {
                repo: repo.display().to_string(),
                hooks_dir: hooks_dir.display().to_string(),
                installed,
                missing,
            });
        } else {
            state.capped = true;
        }
    }
    state
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match fs::metadata(path) {
        Ok(metadata) => metadata.is_file() && metadata.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|metadata| metadata.is_file())
        .unwrap_or(false)
}

/// Read the global `core.hooksPath`. A missing git binary, missing config, or
/// a non-zero exit all mean "no global hooks path" — never an error, because
/// status must still answer when git is unavailable.
pub(crate) fn global_hooks_path() -> Option<PathBuf> {
    let output = std::process::Command::new("git")
        .args(["config", "--global", "--get", "core.hooksPath"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(PathBuf::from(text))
    }
}

/// Count key files by NAME only. Contents are never opened here.
pub(crate) fn keys_index(keys_dir: &Path) -> StatusKeyIndex {
    let mut secret_keys = 0usize;
    let mut public_keys = 0usize;
    if let Ok(entries) = fs::read_dir(keys_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("machine_") && name.ends_with(".age") {
                secret_keys += 1;
            } else if name.ends_with(".pub") {
                public_keys += 1;
            }
        }
    }
    let manifest_entries = fs::read_to_string(keys_dir.join("manifest.toml"))
        .map(|text| {
            text.lines()
                .filter(|line| line.trim_start().starts_with('#') && line.contains("-> repo:"))
                .count()
        })
        .unwrap_or(0);
    StatusKeyIndex {
        keys_dir: keys_dir.display().to_string(),
        secret_keys,
        public_keys,
        manifest_entries,
    }
}

/// True when a repo's local git config carries a usable dracon filter, i.e.
/// the `[filter "dracon"]` section exists AND declares a `clean` command.
pub(crate) fn dracon_filter_state(repo: &Path) -> (bool, bool) {
    let config = match fs::read_to_string(repo.join(".git").join("config")) {
        Ok(text) => text,
        Err(_) => match fs::read_to_string(repo.join(".git")) {
            // Worktree/submodule gitdir indirection: `.git` is a file.
            Ok(file) => {
                let text = file.trim();
                let target = text.strip_prefix("gitdir:").map(str::trim).unwrap_or(text);
                let path = if Path::new(target).is_absolute() {
                    PathBuf::from(target)
                } else {
                    repo.join(target)
                };
                fs::read_to_string(path.join("config")).unwrap_or_default()
            }
            Err(_) => return (false, false),
        },
    };
    let mut in_section = false;
    let mut managed = false;
    let mut clean = false;
    for line in config.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_section = trimmed.contains("filter \"dracon\"") || trimmed.contains("filter.dracon");
            if in_section {
                managed = true;
            } else if trimmed.contains("filter.dracon.clean") {
                managed = true;
                clean = true;
            }
            continue;
        }
        // The fleet declares the filter as a long-running process
        // (`process = dracon-warden filter-process`); older repos use
        // clean/smudge commands. Either declaration is "configured".
        if in_section && (trimmed.starts_with("clean") || trimmed.starts_with("process")) {
            clean = true;
        }
        if trimmed.starts_with("filter.dracon.clean") {
            managed = true;
            clean = true;
        }
    }
    (managed, clean)
}

/// Read-only budgeted marker scan of one worktree.
///
/// Returns the repo-relative paths whose content still carries a ciphertext
/// marker. Skips `.git`, oversized files and binary files; consumes from the
/// shared budget so a fleet-wide scan cannot run unbounded.
pub(crate) fn scan_repo_markers(
    repo: &Path,
    is_protected: &dyn Fn(&str) -> bool,
    candidates: &dyn Fn(&Path) -> Vec<String>,
    budget: &mut ScanBudget,
) -> Vec<String> {
    let mut found = Vec::new();
    if budget.exhausted() {
        return found;
    }
    for relative in candidates(repo) {
        if budget.exhausted() {
            break;
        }
        let rel_norm = relative.replace('\\', "/");
        // Warden's rule: only files its encryption patterns cover can be
        // "still ciphertext". Docs and scripts that merely mention the
        // marker are not findings.
        if !is_protected(&rel_norm) {
            continue;
        }
        let full = repo.join(&relative);
        // Plaintext-sibling escape hatch: an intentional plaintext twin is
        // not a stuck ciphertext file.
        if repo.join(format!("{rel_norm}.plaintext")).exists() {
            continue;
        }
        let metadata = match fs::metadata(&full) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if !metadata.is_file() {
            continue;
        }
        let size = metadata.len();
        if size == 0 || size > budget.max_file_bytes {
            continue;
        }
        if size > budget.bytes_left {
            budget.capped = true;
            break;
        }
        let bytes = match fs::read(&full) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        budget.bytes_left = budget.bytes_left.saturating_sub(bytes.len() as u64);
        if looks_binary(&bytes) {
            continue;
        }
        budget.files_scanned = budget.files_scanned.saturating_add(1);
        if contains_marker(&bytes) {
            found.push(rel_norm);
        }
    }
    found
}

fn looks_binary(bytes: &[u8]) -> bool {
    let window = &bytes[..bytes.len().min(8192)];
    window.contains(&0u8)
}

fn contains_marker(bytes: &[u8]) -> bool {
    if bytes.len() < MARKER_PREFIX.len() {
        return false;
    }
    bytes
        .windows(MARKER_PREFIX.len())
        .any(|window| window == MARKER_PREFIX)
}

/// Shared, single-use budget for one status run.
pub(crate) struct ScanBudget {
    pub repos_left: usize,
    pub bytes_left: u64,
    pub max_file_bytes: u64,
    pub files_scanned: usize,
    pub capped: bool,
    deadline: Instant,
}

impl ScanBudget {
    pub fn new(limits: ScanLimits) -> Self {
        Self {
            repos_left: limits.max_repos,
            bytes_left: limits.max_bytes,
            max_file_bytes: limits.max_file_bytes,
            files_scanned: 0,
            capped: false,
            deadline: Instant::now() + limits.time_budget,
        }
    }

    pub fn exhausted(&self) -> bool {
        self.repos_left == 0 || self.bytes_left == 0 || Instant::now() >= self.deadline
    }
}

/// Everything the caller already resolved from the policy. Grouped into one
/// struct so `build_status` stays inside the lint's argument budget and the
/// call site reads as policy facts + scan inputs.
pub(crate) struct PolicyFacts<'a> {
    pub policy_path: &'a Path,
    pub policy_valid: bool,
    pub deprecation: Option<String>,
    pub repo_roots: Vec<PathBuf>,
    pub discovery_roots: Vec<PathBuf>,
    pub pubkey_path: Option<PathBuf>,
    pub keys_dir: &'a Path,
}

/// Build the document from already-resolved policy facts plus a bounded scan.
pub(crate) fn build_status(
    facts: PolicyFacts<'_>,
    repos: &[PathBuf],
    is_protected: &dyn Fn(&str) -> bool,
    candidates: &dyn Fn(&Path) -> Vec<String>,
    limits: ScanLimits,
) -> Result<WardenStatus> {
    let mut budget = ScanBudget::new(limits);
    let mut managed = 0usize;
    let mut filter_configured = 0usize;
    let mut findings: Vec<String> = Vec::new();
    let mut scanned_repos = 0usize;

    for repo in repos {
        if budget.repos_left == 0 {
            budget.capped = true;
            break;
        }
        budget.repos_left -= 1;
        let (has_filter, has_clean) = dracon_filter_state(repo);
        if has_filter {
            managed += 1;
        }
        if has_clean {
            filter_configured += 1;
        }
        scanned_repos += 1;
        for path in scan_repo_markers(repo, is_protected, candidates, &mut budget) {
            findings.push(format!("{}/{}", repo.display(), path));
        }
        if budget.exhausted() {
            if budget.bytes_left == 0 {
                budget.capped = true;
            }
            break;
        }
    }

    let mut hooks = hooks_state(global_hooks_path());
    hooks.local = local_hooks_state(repos);
    let index = keys_index(facts.keys_dir);

    Ok(WardenStatus {
        generated_at: now_rfc3339(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        policy: StatusPolicy {
            path: facts.policy_path.display().to_string(),
            valid: facts.policy_valid,
            deprecation: facts.deprecation,
        },
        roots: StatusRoots {
            repo_roots: facts
                .repo_roots
                .iter()
                .map(|path| path.display().to_string())
                .collect(),
            discovery_roots: facts
                .discovery_roots
                .iter()
                .map(|path| path.display().to_string())
                .collect(),
        },
        identity: StatusIdentity {
            pubkey_path: facts
                .pubkey_path
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "NOT_FOUND (set DRACON_OWNER_PUBKEY)".to_string()),
            pubkey_present: facts
                .pubkey_path
                .as_ref()
                .map(|p| p.exists())
                .unwrap_or(false),
        },
        hooks,
        index,
        managed_repos: StatusManagedRepos {
            discovered: repos.len(),
            managed,
            filter_configured,
            capped: budget.capped,
        },
        findings: StatusFindings {
            scanned_repos,
            plaintext_marker_files: findings.len(),
            capped: budget.capped,
            files: findings,
        },
    })
}

/// Serialize for `--json`. Pretty-printed like every other dracon CLI.
pub(crate) fn render(status: &WardenStatus) -> Result<String> {
    serde_json::to_string_pretty(status).context("serialize warden status")
}
