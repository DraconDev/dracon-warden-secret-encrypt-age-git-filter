# Dracon Warden

**Git filter + repo hardening tool.** Secret, encrypt, age, git-filter — repository hardening and smudge/clean encryption. Encrypts secrets at rest in git while keeping plaintext in your working tree. Uses git hooks (not a daemon) as an advisory defense-in-depth layer — hooks are client-side and bypassable (`--no-verify`, `core.hooksPath`, fresh clones without `setup-hooks`), so they catch accidents, not adversaries. There is no server-side scan.

![Dracon Warden page: git hooks, encrypted files, keys and policy](https://raw.githubusercontent.com/DraconDev/dracon-warden-secret-encrypt-age-git-filter/main/docs/status-output.png)

*Sample data, shown in the Dracon web console. The console is a separate app and is not included in this package; `dracon-warden status` gives the same information in the terminal.*

This page is the user guide for `dracon-warden` (also rendered on
crates.io). This repo is the canonical, live source on `main`
(mirrored to GitLab and Codeberg). For workspace builds it is also
checked out as a nested standalone repo under `dracon-warden/` in the
[`dracon-utilities`](https://github.com/DraconDev/dracon-utilities)
parent repo — a regular nested repo, not a submodule.

## Install

```bash
cargo install dracon-warden
```

The binary lands at `~/.cargo/bin/dracon-warden` (version 0.113.6 on
crates.io). Or build the locked source artifact from a checkout:

```bash
git clone https://github.com/DraconDev/dracon-warden-secret-encrypt-age-git-filter.git
cd dracon-warden-secret-encrypt-age-git-filter
cargo build --release --locked
```

## External-payload streaming preview

Unreleased source builds provide `storage-encrypt --repo <repo>` and
`storage-decrypt --repo <repo>`, reading stdin and writing stdout. They use
existing authorized recipients and identity discovery for whole-payload age
encryption. `--max-bytes` bounds plaintext input/output (default 4 GiB),
independently of the Git filter size limit.

Write to a private temporary destination and publish it only after successful
exit. Output can be partial on failure, including failed authentication at the
end of decryption. These commands do not configure filters, generate keys,
enroll storage paths, or upload to a backend. Dracon Sync integration is pending.

## Mental Model (Important)

- **Working tree is plaintext**: `filter.smudge` decrypts so your app can read normal config/secrets.
- **Git blobs are ciphertext**: `filter.clean` encrypts so secrets are encrypted-at-rest in history.

To verify what is stored in git (not your working tree), use:

```sh
git show HEAD:path/to/file
```

If encryption is active for that path, you should see marker payloads like `[DRACON_SECRET:...]`
in the `git show` output (even though your working tree file is plaintext).

## Features

### Age-Based Encryption
- Uses [age](https://age-encryption.org/) encryption with x25519 keys
- Secrets encrypted with per-repo keys
- Team key distribution for collaboration
- Master key hierarchy for key recovery

### Secret Scanning
- Two-tier patterns: Tier-1 structured provider tokens (Stripe,
  GitHub, GitLab, Slack, Twilio, SendGrid, Mailchimp, NPM, OpenAI
  `sk-`, PEM blocks — fixed prefix + rigid body) encrypt in EVERY
  text file including source; Tier-2 generic/keyword/low-floor
  patterns stay scoped to protected paths
- Comprehensive regex patterns for AWS, GCP, Azure, GitHub, Slack, etc.
- Scans for API keys, tokens, passwords, private keys
- Configurable allowlists for legitimate plaintext patterns
- Prevents accidental secret exposure in git history
- Test fixture convention: no live-format secret strings committed
  anywhere including tests — assemble tokens at runtime or use
  structurally-invalid placeholders

### Clean/Smudge Filter Pipeline
- `filter.clean`: Encrypts secrets when staging files
- `filter.smudge`: Decrypts secrets when checking out files
- `filter-process`: the long-running pkt-line variant of the pair
  (`filter.dracon.process`) — one process handles the handshake and then every
  file, so firehose-scale adds/diffs stop paying a process startup per file
  (a 4092-file `git diff` went from 78s to ~1s on 2026-09-19). Called by git,
  not for direct use.
- Idempotent operations (safe to run multiple times)
- Handles binary files, large files, already-encrypted content

### Repo Hardening
- Sets up git filter configuration
- Publishes repo public keys
- Manages `.gitattributes` for encryption patterns
- Creates encryption manifests

### Team Collaboration
- Owner keys for repo authorization
- Team keys for shared access
- Registry credentials management
- Key rotation support

### Plaintext-Sibling Escape Hatch (Opt-In)
- Some files contain values that should never be encrypted (public example
  keys, fixture data, benchmark datasets)
- Touch a `<file>.plaintext` sibling to opt a specific file in to plaintext
  storage — the clean filter returns it unchanged, the pre-push hook
  silently skips it
- Revocation: `rm <file>.plaintext` and the next commit re-encrypts
- The hatch is per-file; the rest of the repo is unaffected
- See `docs/design/warden-plaintext-sibling.md` for threat model and
  what the hatch does NOT protect against
- Default install behaviour is unchanged: no `.plaintext` sibling → encryption

## Installation

### Quick Install

Run the repository installer from the repository root:

```bash
cd dracon-utilities
./install.sh
```

This will:
1. Build the release binary
2. Install to `~/.local/bin/dracon-warden`
3. Install git hooks globally via `dracon-warden setup-hooks --global`

The per-utility directories do not contain standalone installers; use the root `install.sh` for all utilities.

### Platform Safety

Hardening reads existing `.gitignore` and `.gitattributes` files without
following symlinks. Unix builds use an atomic no-follow open; non-Unix builds
fail closed for existing inputs rather than risk reading through a symlink.
Missing files may still be created normally.

### Manual Install

```bash
# Build the locked release artifact
cargo build --release --locked

# Install atomically (GNU/Linux)
install -d "$HOME/.local/bin"
tmp="$(mktemp "$HOME/.local/bin/.dracon-warden.XXXXXX")"
install -m 0755 target/release/dracon-warden "$tmp"
mv -f -- "$tmp" "$HOME/.local/bin/dracon-warden"

# Verify the installed binary, then install git hooks globally
# (run from the repo root; from a dracon-utilities checkout add the dracon-warden/ prefix)
scripts/verify-install.sh "$HOME/.local/bin/dracon-warden"
dracon-warden setup-hooks --global
```

## Usage

### Commands

```bash
# Show resolved policy path and repo roots
dracon-warden status

# Run one hardening pass and exit
dracon-warden once
dracon-warden once <repo>

# Generate new age keypair (never overwrites an existing key — back it up;
# losing it means losing every secret it encrypted)
dracon-warden keygen

# Git filter operations (used by git automatically)
dracon-warden filter-clean   # stdin -> stdout
dracon-warden filter-smudge  # stdin -> stdout
dracon-warden filter-process # long-running pkt-line filter (filter.dracon.process)

# Git merge driver (invoked by git via `merge.dracon.driver`, not by hand)
dracon-warden merge

# Recovery tools
dracon-warden scrub-markers   # Scan DRACON_SECRET markers
dracon-warden scrub-markers --apply  # Fix markers in JSON

# Fix ciphertext stuck in working tree
dracon-warden resmudge
dracon-warden resmudge --apply

# System-wide repair pass
dracon-warden repair
dracon-warden repair --dry-run
dracon-warden repair --strict

# Install git hooks globally (advisory defense-in-depth, bypassable
# via --no-verify: pre-commit blocks unconfigured filters, pre-push
# scans for secrets)
dracon-warden setup-hooks --global
```

## Configuration

The live config lives at `~/.dracon/utilities/warden/dracon-warden.toml`.
The annotated template is `dracon-warden.example.toml` in this repo
(`dracon-warden/dracon-warden.example.toml` from the monorepo root).
Only these keys exist — anything else is silently ignored, so do not invent
new ones:

```toml
# Directories to scan for git repos (canonical field)
repo_roots = ["~/.dracon", "~/Dev"]

# Additional discovery roots (optional; if omitted, repo_roots is used)
# discover_roots = ["~/extra-search-root"]

# Glob patterns for files that MUST be encrypted (age filter + gitattributes).
# Empty keeps the legacy scan-everything posture; a non-empty list is
# default-deny (only listed patterns are encrypted).
protected_patterns = []

# Extra encryption scope WITHOUT un-ignoring matching files. This permits
# tracked credentials to stay encrypted while new credentials remain ignored.
# Default [] adds nothing. Same path-pattern semantics as protected_patterns.
encryption_only_patterns = []

# Glob patterns for files that must remain plaintext (excluded from encryption).
# Tight validator allowlist only (build artifacts, binaries, *.pub keys,
# Cargo.lock, events jsonl) — e.g. ["Cargo.lock", "*.pub"].
plaintext_patterns = []

# Glob patterns for binary media selected for whole-file encryption.
# Off by default ([]): no shipped defaults, no behavior change.
# e.g. ["internal-dashboards/**"].
media_protected_patterns = []

# Hygiene globs (files that should NOT exist in repos). Omitted = the narrow
# machine-local defaults; the shipped example extends them with
# product-specific regeneratable paths.
hygiene_patterns = ["**/.pi*", "**/chrometrace.log", "**/.cache/"]
```

`~` and `~/...` in `repo_roots`, the deprecated `watch_roots` alias, and
`discover_roots` resolve against the current `HOME` before missing roots are
filtered out. Discovery recursively walks those roots, including nested
checkouts and `.git` pointer-file repositories, while skipping `.git` metadata
directories and symlinked `.git` markers.

## Safety Defaults

- `plaintext_patterns` is for files that must remain plaintext in git (lockfiles, public keys, etc).
- `plaintext_patterns` **must not include secret-ish patterns** (like `.env` or `secrets/**`).
  dracon-warden will refuse to run if the policy tries to disable encryption for those.

## Key Management

### Key Hierarchy

```
~/.dracon/identity.age          — Master x25519 private key
~/.dracon/master.age           — Sovereign master key
~/.dracon/keys/*.age           — Additional identities
~/.dracon/data/keys/machine_*.age — Machine-level secret keys
~/.dracon/data/keys/owner_*.pub  — Owner anchors or marked machine mesh recipients
```

Repository `.dracon/data/keys/` files are not trusted by filename alone:
public recipients participate only with an owner-authenticated proof bound
to the exact filename, recipient, and repository-key commitment. Legacy
pairs without a proof must be explicitly re-authorized by the operator.

### Key Generation

```bash
# Generate new age keypair
dracon-warden keygen

# Keypair saved to:
# - ~/.dracon/data/keys/machine_<hostname>.age (private)
# - ~/.dracon/data/keys/owner_<hostname>.pub (public, marked machine recipient)
```

Back the key up. Loss means permanent data loss.

### Team Keys

Team keys allow multiple users to access the same encrypted secrets:

1. Each user generates their own keypair
2. An operator with the repository key runs the team-member authorization API
3. The API writes the public recipient, encrypted delegation, and authenticated
   `.auth` proof; all three files must remain present
4. Secrets are encrypted to all verified team keys
5. Any authorized team member can decrypt secrets

A contributor may propose or push a `.pub` file, but cannot authorize a new
recipient merely by choosing an alias.

## How It Works

### Encryption Flow

1. User edits `.env` file (plaintext in working tree)
2. `git add` triggers `filter.clean`
3. dracon-warden scans for secrets
4. Secrets are encrypted with age encryption
5. Encrypted content stored as `[DRACON_SECRET:base64_age_ciphertext]`
6. Commit contains encrypted blobs

### Decryption Flow

1. `git checkout` triggers `filter.smudge`
2. dracon-warden detects encrypted markers
3. Secrets are decrypted with local private key
4. Plaintext written to working tree
5. App reads normal `.env` file

### Secret Detection

dracon-warden scans for:
- AWS access keys, secret keys, session tokens
- GCP API keys, OAuth tokens, service accounts
- Azure storage keys, shared access signatures
- GitHub tokens, SSH keys
- Slack webhooks, bot tokens
- Database connection strings
- Private keys (RSA, EC, ED25519)
- And many more patterns

## Recovery Tools

### scrub-markers

Fixes cases where marker tokens accidentally land in plaintext JSON:

```bash
# Scan for markers
dracon-warden scrub-markers

# Fix markers
dracon-warden scrub-markers --apply
```

### resmudge

Fixes ciphertext stuck in working tree:

```bash
# Dry run
dracon-warden resmudge

# Apply fixes
dracon-warden resmudge --apply
```

### repair

System-wide repair pass:

```bash
# Dry run
dracon-warden repair

# Apply fixes
dracon-warden repair --apply

# Strict mode (more checks)
dracon-warden repair --strict
```

## Security Considerations

### What's Encrypted
- Files matching `protected_patterns` in policy (empty list = legacy scan-everything)
- Files matching `media_protected_patterns` (empty list = option off; binaries whole-file encrypt)
- Files containing detected secrets

### What's NOT Encrypted
- Files matching `plaintext_patterns` in policy
- Lock files (Cargo.lock, package-lock.json)
- Public keys (*.pub)
- Configuration files without secrets

Credential directories named `secrets`, env files, credential JSON names such as
`creds.json` and `oauth-client.json`, and PEM/key files are ignored by default.
The clean filter encrypts the entire file when a matching file is staged,
including both fields of an OAuth token cache. Use `protected_patterns` to
explicitly track a credential path as ciphertext. Ignore rules take effect
for new paths. Existing tracked files require a separate migration.

### Key Storage
- Private keys stored in `~/.dracon/`
- Managed identity paths are ignored by default. The clean filter refuses raw age identities.
- Backup your keys! Loss means permanent data loss

## What Is in This Repo

- `src/` — utility source code (plus the embedded `src/security` crate)
- `tests/` — integration tests
- `Cargo.toml` — standalone build manifest with registry dependencies
- `README.md` — this utility's user guide
- `dracon-warden.example.toml` — example config
- `scripts/` — install-verification tooling
- `LICENSE`, `SECURITY.md`, `.gitignore`, `.github/` — repo metadata
- Architecture + invariants: [`docs/SOURCE_OF_TRUTH.md`](https://github.com/DraconDev/dracon-warden-secret-encrypt-age-git-filter/blob/main/docs/SOURCE_OF_TRUTH.md)
- Design notes: [`BLUEPRINT.md`](https://github.com/DraconDev/dracon-warden-secret-encrypt-age-git-filter/blob/main/BLUEPRINT.md)

## Relationship to the Monorepo

| Boundary | Decision |
|----------|----------|
| Source code | This repo (`main` branch) |
| Source of truth | This repo; mirrored to GitLab and Codeberg; nested checkout under `dracon-warden/` in the `dracon-utilities` parent |
| Workspace integration | Builds standalone, or as a `dracon-utilities` workspace member when nested under `dracon-warden/` |
| Shared libraries | Embedded `src/security` crate plus registry dependencies |
| Operational policy | `~/.dracon/utilities/` TOML files |

## Why This Name?

The descriptive name is a deliberate choice for Codeberg/Forgejo, where
descriptive repo names get upvotes and free attention because readers
immediately know what the project does. The full word list (no fillers, no
audience/UX claims) is documented in
[`docs/design/github-feature-repos.md`](https://github.com/DraconDev/dracon-utilities/blob/main/docs/design/github-feature-repos.md).

## Purpose

Encrypts secret-shaped content at rest in git while preserving normal plaintext files in the working tree. Uses age encryption and git smudge/clean filters, a pre-commit hook for plaintext-secret prevention, a pre-push secret scan, and a merge driver for encrypted files.

## Machine-Local Hygiene Defaults

When `hygiene_patterns` is omitted, Warden supplies the narrow machine-local
baseline used by the fleet: `**/.pi*`, `**/chrometrace.log`, and regeneratable
frontend caches (`**/.svelte-kit/`, `**/.vite/`, `**/.turbo/`, and `**/.cache/`).
These paths are ignored by the managed `.gitignore` block so harness state,
trace output, and build caches do not become repository content. An explicit
`hygiene_patterns = []` remains a supported operator override; Warden does not
add broad `*.log` matching by default.

## Runtime

- Binary: `dracon-warden`
- Service: No systemd service; enforced through global git hooks (`setup-hooks --global`).
- Example policy: `dracon-warden.example.toml` in this repo
  (`dracon-warden.example.toml` at the repo root; `dracon-warden/dracon-warden.example.toml` from a `dracon-utilities` checkout);
  the live config lives at `~/.dracon/utilities/warden/dracon-warden.toml`
- Key management: `dracon-warden keygen` writes the machine age keypair and
  never overwrites an existing key — back the key up; losing it means losing
  every secret it encrypted.
- Encryption scope: `protected_patterns` selects which globs get encrypted
  (empty keeps the legacy scan-everything posture); `plaintext_patterns` is a
  tight allowlisted escape hatch (see the example policy).
- Common commands: `dracon-warden status · dracon-warden once <repo> · dracon-warden keygen · dracon-warden setup-hooks --global · dracon-warden scrub-markers`;
  also `repair`, `resmudge`, `filter-clean`/`filter-smudge`, `merge` — full list at `dracon-warden --help`

## Maintenance

Changes are made here, on `main`. The GitLab/Codeberg mirrors follow
automatically, as does the nested checkout in the `dracon-utilities` parent.

## Version

```bash
dracon-warden --version
```

## License

MIT — see [LICENSE](LICENSE).

---

*Part of the [Dracon](https://dracon.uk) developer workspace.*
