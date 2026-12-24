# Changelog

All notable changes to `dracon-warden` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
## [0.113.22] - 2026-12-24

### Changed

- The clean filter is much faster on large text files containing non-ASCII characters. Unicode `\b` in the tier-1 patterns forced the regex engine onto its slow path (about 2 MB/s); a boundary-free prefilter now skips text that cannot match, and the original pattern still decides every match, so output is unchanged. The tier-1 scanner is also compiled once per process instead of once per file. Ships in `dracon-security` 0.4.3, which this release requires.

### Fixed

- The pre-push scanner no longer refuses code that only assigns an expression to a variable named `password` (see `release-notes-v0.113.21.md`). This was written for 0.113.20 and narrowed in 0.113.21; neither was published to crates.io, so this is the first published release with it.

## [0.113.19] - 2026-12-10

## [0.113.18] - 2026-12-01

### Fixed

- Credential vault paths are ignored for new files and encrypted whenever they reach Git, including OAuth token caches.
- Raw private age identities are refused by the clean filter.
- Added regression coverage for credential scope, whole-file round trips, and forced staging.

### Changed

- LLM conversation/session exports (`conversation-*`, `pi-session-*`, `trajectory-*`, transcript-only `rollout-*`) are now **ignored by default instead of tracked as ciphertext** (option A, 2026-11-07). A single 68 MiB repo-root `pi-session-*.html` was rewritten 516 times and auto-committed by the sync daemon, producing 34.5 GiB of history churn on ai-auto-video and making `git gc` unable to finish. The warden now emits the shipped dump patterns as hygiene ignores in the managed `.gitignore` block (always, even when the operator sets an explicit `hygiene_patterns` list) and no longer unions them into `effective_protected_patterns` (so no `!` negations re-track them). Encryption is kept: the same patterns ride `effective_encryption_patterns` (encryption-only scope) and the managed `.gitattributes` filter lines, so a dump that is already tracked or force-added is still whole-file age-encrypted. An operator who still wants a dump pattern persisted lists it explicitly in `protected_patterns` — the negation is written after the ignore lines, so it re-tracks that pattern only. `.gitignore` does not untrack already-tracked files; run `git rm --cached` (or the repo's slimming procedure) to stop an already-tracked dump from churning further.

### Fixed

- **The pre-push secret scan no longer reads prose that QUOTES an empty assignment as a credential.** The three quoted-assignment alternatives (`password=`, `secret=`, `api_key=`) let their value class swallow spaces and any text, so a match needed only a single alphanumeric somewhere after the quote — prose satisfied that easily. Observed on 2026-11-21 in `dracon-utilities/dracon-sync`: a committed agent session transcript QUOTED the earlier browser-extensions-shared incident, whose text carries an ad-block rule with an EMPTY `api_key=` value (`||challenge.seyra.online/challenge.js?api_key=`). The scanner glued the following sentence onto the empty assignment and closed the match on the apostrophe in "I'm", extracting `. I'` as a "credential" and refusing the push — so the repository could publish neither those transcripts nor any later commit. The Rust core scanner's `Generic API Key` pattern has always required a whitespace-free value of 20+ characters, so the hook was refusing content the core scanner considers clean; the two lanes disagreed. The hook's quoted-value class now excludes whitespace, matching the core scanner, while its shorter minimum length (which catches secrets the core scanner would miss) is kept. A quoted credential still blocks — only prose that spans whitespace is exempt. Applies to the checked-in `SECRET_RE` template and the test-only `HOOK_ASSIGNMENT_ALTERNATIVES` render together, pinned by `pre_push_hook_secret_re_matches_token_shape_source`. Regression test `pre_push_hook_ignores_prose_quoting_an_empty_assignment` proves both halves (prose passes, a real `password = "…"` in the same file still blocks). Incident record: `docs/design/pre-push-assignment-prose-2026-11-21.md`.
- **The pre-push secret scan no longer refuses a push that ADDS a git submodule.** A gitlink (index mode 160000) holds no file content: the path resolves to a commit object that lives in the SUBMODULE's repository, so `git cat-file blob` cannot read it ("expected blob, got commit", or "object not found" when the submodule's objects are not in this repository). The added-blob scan treated that read failure as a refusal and stopped the push with `warden: blob scan failed`, so every repository that converted a directory into a submodule became unpublishable — observed on dracon-platform on 2026-11-20 when `web/games/released/typing-games` was converted (the platform repo could not push 17 commits, including the game release, until this fix). The scan now probes the tree entry with `git ls-tree` (which reports the mode and type without needing the submodule object to be present) and skips gitlinks. No coverage is lost: a gitlink carries a commit SHA rather than content, and the submodule's own repository runs this same hook over its own content. Regression test: `pre_push_hook_allows_added_gitlink`.

- **The pre-push secret scan no longer refuses a shell command substitution as a plaintext secret.** `secret="$(grep -m1 '^LITESTREAM_SECRET_ACCESS_KEY=' "$NEW" | cut -d= -f2-)"` in dracon-platform's key-rotation script matched the `secret="…"` assignment rule and stranded 194 commits on 2026-11-14/15 (unblocked by hand with two content-bound receipts; see `dracon-platform/seo/evidence/warden-false-positive-2026-11-15/`). A value that is a command substitution reads the credential at run time, so it is now dropped like the existing `"${placeholder}"` exemption. Because the assignment match swallows everything in its span, the drop is refused when any run of 20+ token characters follows `$(`, so `secret="$(echo <provider token>)"` still blocks; a token after an inner quote is still reported on its own, and a literal beside a substitution still blocks.

- The security crate's tests no longer depend on the machine they run on. The encryption round trips took their identity from the operator's key search path, so on a runner without one the encryption had no recipient ("No master identity or public recipients found for encryption") and the tests failed; each now uses an in-memory age identity. The round-trip tests also use ONE security object, so the body is encrypted and decrypted with the same key — before, each call built a new object with a newly generated identity, and the round trip only passed where a stable identity happened to be loaded from the search path.
- The scan regression test for a foreign secret marker assembles its token at run time instead of holding a secret-shaped literal. The warden's clean filter encrypts such a literal in source, so committing the test rewrote its body into a `[DRACON_SECRET:...]` tag — 1016 bytes where the test asserts 40 — and the committed source failed its own assertion.
- The filter-clean regression test drives the security object directly with an in-memory identity instead of the process-global instance, whose identities come from the key search path.

## [0.113.17] - 2026-11-11

### Fixed (binary-lane evidence receipts)

- The pre-push hook's BINARY lane now honours the same content-bound evidence receipts as the text lane. `blob_secret_matches` returned the binary branch straight to its caller, so `reviewed_text_matches` was unreachable for any binary blob: an operator-verified false positive inside an image could not be accepted at all, and because history rewrite is forbidden no sanctioned route existed — the push blocked forever. Receipts still bind the COMPLETE stored blob SHA-256 to each individual match SHA-256, so one changed byte anywhere invalidates them and unreviewed matches still block. The first binary receipt covers `web/games/wip/fp-nocull/art-source/key-art/night-market-raw.png` (AI-generated key art; 20 bytes of compressed IDAT data happened to match `AKIA[A-Z0-9]{16}`) inside the unpushed `dracon-platform` commit `c8d7eaf390`, which was deleted again inside the same unpushed range and exists on no remote. Carries the behavioral test `pre_push_binary_scan_receipt_binds_blob_and_individual_match`, proven to fail pre-fix (acceptance, blob-change refusal, and adjacent-unreviewed-match refusal). Unblocked the `dracon-platform` 91-commit push-stuck.

## [0.113.16] - 2026-10-17

### Fixed (push-stuck recovery 2026-10-17)

- The global pre-push hook accepts operator-reviewed non-secret matches via content-bound receipts (`reviewed_text_matches`): each receipt binds a complete blob SHA-256 to an individual regex-match SHA-256 in the hook template, so any byte change invalidates it and unknown matches still block. Covers one synthetic `storage.test.mjs` fixture literal and three AWS-SDK property-read expressions in the bundled runner (source and deployed copies). Unblocked the `dracon-sync` (30 ahead) and daemon-home (21 ahead) push-stucks with no history rewrite, no path exemptions, and no regex relaxation. Review record: `docs/design/reviewed-hook-matches-2026-10-17.md`. Carries the behavioral test `pre_push_review_receipt_binds_blob_and_individual_match`, proven to fail pre-fix (acceptance, blob-change refusal, and adjacent-unreviewed-match refusal).

## [0.113.15] - 2026-10-03

### Fixed (workspace audit 2026-10-03, ROUND3)

- The pre-commit hook strips `#` comments before probing filter state (R3-M3): a repo whose only `filter=dracon` lines are commented out no longer reads as managed, and commented filters no longer satisfy the enforcement gate. Both directions carry behavioral tests proven to fail pre-fix.
- The registered merge driver quotes its `%O`/`%A`/`%B` placeholders (R3-L18): git substitutes temp paths then runs the string via the shell, so a space-containing repo path word-split the driver into a clap error with the merge stuck unmerged. The ensure loop rewrites the key on mismatch, so hardened repos migrate on the next pass.
- `git merge-file` exit codes above 1 propagate as hard errors instead of conflicts (R3-L19): only exit 1 means conflict markers; anything else leaves `%A` untouched with stages 1/2/3 in the index for `git checkout -m`, instead of overwriting the worktree file with possibly-empty stdout.
- The pre-push blob-novelty check enumerates remote objects once per push (R3-L21): lazy `remote_blob_is_published` helper replaces one O(history) `rev-list` per added file. Fail-closed is preserved — enumeration failure answers "not published" and the push blocks.

### Fixed (workspace audit 2026-10-02)

- Refreshed the standalone lockfile from the tested parent dependency versions and verified isolated `cargo metadata --locked --offline`, so a standalone clone retains the same reproducible dependency graph.
- Pre-push scanning checks every newly published commit, including merge-parent changes, instead of only endpoint trees (audit A1, 2026-10-02). Add/delete and modify/revert secrets remain blocked, including binary introductions; inherited binary matches and explicit plaintext exceptions remain supported.

### Added

- New opt-in `media_protected_patterns` policy key (off by default): glob patterns for binary media selected for whole-file age encryption — screenshots of internal systems, customer data on screen, and other captures whose pixels are sensitive even though no scanner can grep them. Motivated by the 2026 agent-screenshot leak reports: autonomous tooling commits captures faster than anyone reviews them. Omitted or `[]` disables the option entirely (no shipped defaults, no behavior change); unlike `protected_patterns` it never changes the scan-everything/scan-allowlist posture. Entries are emitted as filter lines after the binary carve-outs (so they win over the exemption) and route matches through the filter gate as sensitive locations; an oversize media file fails closed rather than passing through unencrypted, an exact `plaintext_patterns` overlap is rejected as a contradiction, and hygiene-ignored paths stay ignored. Documented in `dracon-warden.example.toml`.

- The pre-commit hook template checks explicitly configured storage repositories
  through their pinned Sync executable after user-hook chaining. Invalid bindings
  and guard failures block commits; existing encryption checks still apply.
  This requires the unreleased Sync guard commands and a hook refresh; it does
  not enable storage, install drivers or upload content.

- LLM conversation/session exports are now protected (persisted, but age-encrypted in git) by default (2026-09-30). Muse `conversation-*.txt` and Pi `pi-session-*.html` dumps were landing in repos as tracked plaintext — `git show HEAD:path` readable by anyone with the repo — because the operator's `protected_patterns` never listed them and the filter gate only applied Tier-1 token scanning to non-protected paths, leaving prose, pasted credentials under scanner floors, internal paths, and PII exposed. The warden now ships `conversation-*.txt/md/json/html` and `pi-session-*.html/txt/md/json` as default protected patterns (unioned with the operator list at runtime via `effective_protected_patterns`, so existing installations get them without a config edit; an empty operator list keeps legacy scan-everything), emits them as `filter=dracon diff=dracon merge=dracon` gitattributes lines plus `!` gitignore negations on the next `once` pass, and whole-file encrypts them in the clean filter (new `is_llm_conversation_dump` filename rule — structure and prose both hidden, and no ~16 s regex bill on multi-MB HTML dumps). The patterns and the filename rule are extension-scoped so `pi-session-retention-purge.service` and other same-prefix source stay plaintext. Per-file opt-out is the `.plaintext` sibling hatch. Note: files already committed stay plaintext in history until re-committed after hardening (`git add --renormalize`), and old blobs remain readable — rotate anything sensitive they contained.
- Coverage audit follow-up (2026-09-30): the same-day audit of every LLM tool on the box added `trajectory-*.json/txt/md/html` (`muse export` writes RAW transcripts as `trajectory-<ts>.json` in the CWD — the current Muse successor to `conversation-*.txt`) and transcript-only `rollout-*.jsonl/json` (Codex `rollout-<ts>-<uuid>.jsonl` session copies) to the shipped protected defaults and the whole-file filename rule (14 patterns total), and `**/.aider*` to the shipped hygiene defaults (aider writes chat/input history into the working dir; its own docs recommend ignoring it). `rollout-` deliberately excludes prose extensions so deploy rollout docs never match. The audit also confirmed: Google `AIza` keys are Tier-1 (inline-encrypted even in non-protected files on next touch); the largest observed dump is 57 MB, which fits the operator's 64 MiB `filter_max_bytes` but fails closed (refused, never plaintext) on a default 10 MiB install; and grandfathered tracked `.pi/`/`.pi-glla/` agent artifacts stay plaintext by design (hygiene says machine-local — untrack with `git rm --cached` rather than protecting them, which would un-ignore the whole directory). Operators who override `hygiene_patterns` explicitly must add `**/.aider*` themselves — explicit lists replace shipped hygiene defaults by design.

### Removed

- **`dracon-security` 0.4.0 is a BREAKING release: two unreachable public APIs are gone** (audit decision D3, 2026-09-27; semver break accepted). `WardenSecurity::decrypt_path` (with the private `decrypt_file` it was the sole caller of, and that function's two private helpers `contains_any_secret_tag` / `count_secret_tags`) and `TeamManager::revoke_recipient` are removed, along with the API doc line that advertised recipient revocation. Neither was reachable from the `dracon-warden` binary, the CLI, the example policy, the docs, or any test — the only callers in the workspace were each other's dead chain — so this changes no shipped behavior. `revoke_recipient` was also the only place that documented the master-identity revoke safety interlock, and `list_authorized_recipients` remains the supported way to enumerate who can decrypt a repo. For a 0.x crate the MINOR is the breaking axis, so the removal moves 0.3 -> 0.4 rather than a patch; the warden manifest's path dependency moves with it, and `docs/SOURCE_OF_TRUTH.md` needed no change (it references neither API). Migration for an external consumer: drop the call; for bulk in-place restoration of `[*_SECRET:…]` tags, use the smudge filter path (`git checkout` after re-hardening), which is the code path the binary actually runs and which the removed walk duplicated with a lossy `String` fallback.

### Fixed

- A large non-secret binary no longer makes `git add` fail outright (audit decision D2, 2026-09-27). The 2026-09-16 eager-source-encryption catch-all (`* filter=dracon`) routed EVERY file through the filter, and the filter refuses to clean anything over `filter_max_bytes` (10 MiB) rather than commit it unencrypted — so a single 20 MiB screenshot aborted the add with a message claiming the file "would be committed UNENCRYPTED", for a file that was never a secret. That is the worst failure mode a filter can have: the obvious operator response is to disable the filter, stripping the protection from everything else too. `build_gitattributes_block` now emits `-filter` carve-outs for known binary media/archive extensions, so a hardened repo never routes those files through the filter at any size, and the oversize clean refusal honours the same list inside the `filter-process` driver, so a `.gitattributes` that predates the carve-out does not reintroduce the hard failure either. The carve-out relaxes the SIZE guard only: an oversize text, source, or unknown-extension path still fails closed, and a path under `protected_patterns` is never exempt regardless of its extension, so an oversize `secrets/*.png` fails closed instead of passing through unencrypted and unscanned. New policy key `binary_filter_exempt_patterns` (documented in `dracon-warden.example.toml`): omitted (the default) uses the shipped defaults, an explicit list REPLACES them, and `[]` disables the carve-out. Note the documented trade-off: a file under one of these patterns is never scanned, so genuinely sensitive directories belong in `protected_patterns`, which is applied after the carve-outs and therefore still wins.
- The `filter-process` driver no longer deadlocks on an oversize passthrough (audit round 2, 2026-09-27). Git's long-running filter protocol has no flow control: it writes the whole request before reading any of the response, so the D2 passthrough could not be streamed back while the request was still arriving. Both sides then blocked in `write()` on a full 64 KiB pipe and `git add` hung forever — measured on git 2.51.2, a blob 1 KiB over `filter_max_bytes` completed while one 640 KiB over hung indefinitely, which is the very 20 MiB screenshot the carve-out exists for. The driver now consumes the whole request first and then writes the response, buffering the blob up to 4x `filter_max_bytes` (at most 256 MiB, the ceiling enforced in `passthrough_ceiling_bytes`); a blob past the ceiling keeps the stream in sync, fails that file with an explicit message, and is never relayed truncated. This also removes the same latent deadlock on the smudge side, where an oversize checkout blob used to stream its tail mid-request. Regression coverage drives the real binary over real pipes as a git-shaped client that writes the entire request before reading any response — an in-process `Cursor` cannot observe the deadlock.
- The oversize clean refusal now respects `protected_patterns` (audit round 1, 2026-09-27). The carve-out consulted only the extension list, so an oversize file under a protected directory (`secrets/big.png`) passed through unencrypted AND unscanned — a fail-open the pre-change code did not have, and one the `.gitattributes` ordering does not prevent: the protected line wins there, which means git does route the file through the filter, and the filter waved it through.

## [0.113.14] - 2026-09-19

### Added

- Persistent `git cat-file --batch` index session for the `filter-process` driver: one batch child serves the driver's whole lifetime instead of one `git cat-file` spawn per clean request (~10-50ms each). Per-file cost drops to two stats + a pipe round-trip (~0.2ms). On 1000-file firehose diffs this removes 15-50s of serialized spawn tax that kept blowing the sync daemon's 30s classification budget (ai-auto-writer: classification flapped at 28-72s, commits stalled to ~1/hr). Outcome-for-outcome with the one-shot path: `index.lock` present drops the batch and goes fresh (also more correct — no torn-index reads mid-add); index mtime moves respawn the snapshot; hangs (5s) kill and degrade to fresh; newline pathnames skip. One-shot filters keep the legacy spawn.

### Fixed

- Global pre-push wrapper no longer chains pre-marker legacy warden hooks (same false-managed block class as the pre-commit/pre-rebase skip in 0.113.13: the legacy local hook lacks the tag-push corroboration fix and re-scans history from the empty tree, flagging grandfathered fixtures — observed blocking the v0.113.13 tag push). Fleet-local legacy hooks are already replaced by 0.113.13 harden.
## [0.113.13] - 2026-09-19

### Added

- Long-running filter process driver (`dracon-warden filter-process`, `filter.dracon.process`): one warden process serves all blobs of a git command over the pkt-line process protocol instead of one process per file. Fixes multi-minute `git diff`/`git add` stalls on firehose repos (78s `git diff` on 4k files → ~2s). Handshake (two-phase, `delay` declined), clean fail-closed / smudge passthrough via the shared `filter_transform_bytes` path, per-request size cap, stderr-gated `DRACON_FILTER_DEBUG` tracing.
- Repo harden migrates `filter.dracon.clean/smudge` to `filter.dracon.process` (legacy keys unset only after the process key lands) and refreshes stale warden-owned hooks — including pre-marker legacy hooks — in both the repo-local dir (even under a global `core.hooksPath`, via the wrapper chain) and the global hooks dir once per pass. User hooks are never touched; a recorded foreign chain is preserved.

### Fixed

- Filter-process response now ends with the trailing empty key=value list the protocol requires; without it git stalls after the first file (both sides left reading).
- Pre-commit hook probe accepts `filter.dracon.process` (legacy `clean` still accepted during migration).
- Global pre-commit/pre-rebase wrappers no longer chain pre-marker legacy warden hooks: that generation's non-`--local` clean probe false-marked every repo as managed and blocked commits/rebases (broke 10 dracon-sync tests; would have blocked the fleet post-migration). Genuine user hooks still chain (H-10 guarantee intact).
- Serve-response unit test parses the packet stream sequentially instead of by fixed offset (handshake shape varies with the handshake path).
## [0.113.12] - 2026-09-17

### Fixed

- GitHub syntax review: use the maintained TruffleHog 36–255-character body range for all five gh-prefixed token families, add fine-grained PAT coverage, and reject partial/embedded matches. Synthetic tests cover complete replacement and invalid lengths; obsolete 30-character positives are now explicit negatives.
- F4 inventory: withdraw the unsupported Backblaze 100-character/base62 claim. Document the actual K005 heuristic separately from the official SDK's opaque credential input; compare all existing Tier-1 families against inspectable reference formats without claiming exhaustive provider coverage.
- Configured filter-size limits receive proportional, capped filter deadlines (default deadline unchanged), with bounds regression coverage.
- Release commits now use the repository's configured identity rather than overriding it.

## [0.113.11] - 2026-09-16
## [0.113.10] - 2026-09-16

### Fixed (completion-audit round 2, 2026-09-16)

- **Slack webhook boundary fix:** overlong bodies ending in base64-style
  `+` or `/` no longer partially encrypt — `has_token_boundaries` now
  treats `+` and `/` as body bytes. Negative tests pinned for 58-char
  bodies ending in `+`, `/`, and `A`; valid-length bodies ending in each
  alphabet byte still encrypt (tier_inventory overlong cases).
- **F4 inventory language made terminal:** the six remaining Tier-2 rows
  (Alibaba Access Key ID, NVIDIA, MiniMax, Modal, Together AI, Backblaze
  B2 Application Key) now record evidence-backed stay decisions
  (gitleaks/TruffleHog references, provider format reality) instead of
  deferred-validation wording.

### Fixed (completion-audit follow-up 2026-09-16)

- **Clean-filter output stability (post-checkout dirty-status fix):** the
  `* filter=dracon` catch-all plus randomized encryption meant a fresh
  clean of the smudged worktree copy produced different ciphertext than
  the indexed blob, so every encrypted file showed as modified right
  after a checkout. Clean now reuses the stage-0 index blob — only when
  authenticated decryption of the indexed ciphertext equals the incoming
  worktree bytes, the current policy would still encrypt to the same
  shape, and no additional secrets were newly detected. Randomized
  encryption is unchanged, no plaintext hashes or persistent caches are
  stored, and actual edits/new secrets/policy upgrades always re-encrypt.
  Regression: `tests/index_reuse.rs` + `scripts/verify-filter-lifecycle.py`
  (installed-binary Git lifecycle: 8 fixtures, byte-exact round-trips,
  EMPTY `git status --porcelain` after checkout).
- **F4 provider-format completion:** OpenRouter (`sk-or-v1-` + 64 hex),
  Groq (`gsk_` + 52 alnum), Resend (`re_` + 8 + 24 base58), and Slack
  webhook URLs (43–56-char body incl. `workflows`/`triggers` paths)
  promoted to Tier-1 with evidence from TruffleHog detectors and the
  gitleaks format reference; full adjacent-boundary checks reject overlong
  bodies. Inventory rows updated accordingly.
- **F5 residual literals:** last four `sk_live_…` fixture literals in
  `tests/{keys_json,creds_json}_full_encrypt.rs` split with runtime
  `concat!`; the exact no-literals verification command now returns zero
  matches.

## [0.113.9] - 2026-09-16

### Fixed (post-release audit follow-up 2026-09-16)

- **Tier-1 boundary + coverage overhaul (F2–F4):** tightened OpenAI `sk-`
  matching with token-boundary checks (innocent slugs like
  `task-configuration-reference-guide` no longer partially encrypt; explicit
  `sk-proj-`/`sk-svcacct-` + legacy alnum bodies still caught). Added
  unlabelled PKCS#8 + ENCRYPTED PKCS#8 envelopes to Tier-1. Promoted fully
  structured provider tokens (GCP/Google `AIza…` incl. trailing hyphen,
  `GOCSPX-`, `dop_v1_`, `shpat_`/`shpss_`, `sq0atp-`/`sq0csp-` exact-length,
  `hvs.`, `amzn.mws.`) with adjacent-boundary checks so partial prefix
  matches no longer re-encrypt surrounding bytes. Full per-family tier
  inventory with decisions lives in
  `src/security/token-tier-inventory.md`, pinned by a no-drift test
  (`tests/tier_inventory.rs`) that fails if a family is added/renamed
  without an inventory row or a tier flips silently.
- **F5 fixture convention enforced:** all 15 committed `.plaintext` hatch
  siblings removed; fixtures assemble secret-shaped strings at runtime
  (`concat!`/`format!`/`printf -v`), including the pre-push-hook-sensitive
  `scripts/verify-install.sh`. A 75-file stored-source pass through
  `filter-clean` returns byte-identical output (no live-format literals
  committed). Weak negative assertions in `plaintext_sibling_test.rs`
  (ciphertext-prefix checks) replaced with runtime-assembled secret checks.
  Square fixture corpus corrected from 30-char to the specified 22-char
  body (partial-prefix matches had masked the discrepancy).
- **F1 smudge fix (from source-only `07f5ba1`) now ships:** NUL-containing
  UTF-8 decrypts inline tags; invalid UTF-8 passes through losslessly
  (lossy U+FFFD corruption removed); whole-file binary payload handling
  unchanged and byte-exact.

### Fixed

- Align inline smudge with clean's UTF-8 classification: NUL-containing
  UTF-8 can decrypt inline tags, while invalid UTF-8 passes through without
  lossy conversion. Whole-file binary decryption still runs first.
  Two regression tests failed before the fix; both now pass, alongside
  a 32-case Unicode/NUL/CRLF round-trip property test.
- Post-release audit findings and remaining scanner limitations are recorded
  in `audit/eager-encryption-2026-09-16.md`. This fix is not in the published
  0.113.8 artifact.

## [0.113.8] - 2026-09-16

### Added (eager source encryption 2026-09-16)

- **Tier-1 structured tokens encrypt in EVERY text file:** the
  protected-patterns gate used to pass unprotected files (notably
  source: `.rs`, `.ts`, `.svelte`, ...) through blind, so a stray
  `sk_live_*` / `ghp_*` / `AKIA*` in source landed on the forge in
  plaintext (2026-09-15 showcase class). The scanner is now two-tier:
  Tier-1 (structured provider tokens — fixed prefix + rigid body:
  Stripe, GitHub, GitLab, Slack, Twilio, SendGrid, Mailchimp, NPM,
  OpenAI `sk-`, PEM blocks) runs on every non-hatched text file;
  Tier-2 (generic / keyword-anchored / low-floor) stays behind the
  protected gate (2026-06 gibuardien false-positive lesson).
  Selective inline encryption with byte-exact smudge round-trip;
  binary passes through untouched; the `.plaintext` hatch still wins.
- **`* filter=dracon` catch-all in hardened `.gitattributes`:** no
  source extension can be overlooked. Filter-only (no `diff=` /
  `merge=` drivers), with a smudge fast path that skips identity
  loading for tag-free blobs.
- **Test fixture convention:** no live-format secret strings are
  committed anywhere including tests — fixtures assemble tokens at
  runtime (`concat!` / `format!`) or use structurally-invalid
  placeholders. New `tier1_source_encrypt` suite (detection,
  ordinary-code ignores, Tier-1-leads-`get_patterns` no-drift pin,
  clean + byte-exact round-trip in source paths, binary passthrough).
## [0.113.7] - 2026-09-15

### Fixed (warden-showcase probe 2026-09-15)

- **`creds.json` gets whole-file encryption:** a credentials JSON whose
  secrets sit under every inline-scanner floor (short values, non-keyword
  key names, JSON colon form) passed through untouched even in a hardened
  repo. Files literally named `creds.json` now get whole-file age
  encryption like `credentials`, at any depth (`config/creds.json` +
  `**/creds.json` added to `protected_patterns`). New
  `creds_json_full_encrypt` test suite (encrypt, smudge round-trip,
  nested depth).

### Fixed (audit pass 2026-09-10)

- **Pointer-file checkouts install and chain hooks (F76):** local setup now
  writes to the resolved Git gitdir and preserves same-name foreign hooks,
  while generated wrappers resolve Git's common gitdir before chaining local
  hooks. Linked worktrees and nested submodules no longer lose their hook
  behavior because `.git` is a pointer file.

- **Owner public-key publication rejects symlink targets (F75):** repository
  output directories and existing target files are checked with symlink-aware
  metadata, and Unix reads/writes use `O_NOFOLLOW` to close check/open races.
  Publication fails closed without modifying external symlink targets.
- **Repair loops reject tracked symlinks (F74):** `resmudge` and
  environment-header backfill now read and write tracked files with
  no-follow semantics, rejecting symlinks before they can disclose or
  modify external targets. Regression coverage exercises the default apply
  mode of `repair <repo>` through both loops.
- **Hardening rejects symlinked dotfiles (F73):** `once` and `repair` no
  longer read repository-controlled `.gitignore` or `.gitattributes`
  symlinks, preventing external content from being preserved into generated
  files. Unix reads use no-follow semantics; other platforms reject existing
  inputs rather than risk following links. Regression coverage verifies that
  symlink targets are neither published nor modified.
- **Protected filter globs match Git attributes (F72):** the clean-filter
  gate now evaluates `protected_patterns` with Git-compatible path-component
  semantics, so generated `secrets/*` and `.ssh/*` rules protect direct
  children without accidentally crossing directory boundaries. Matcher,
  generated-attributes, and clean-filter regressions cover the parity.
- **Repository discovery is recursive (F71):** `once`, `repair`, `scrub-markers`,
  and `resmudge` now find nested repositories and linked-worktree-style
  `.git` pointer files under configured roots without descending into `.git`
  metadata directories or accepting symlinked `.git` markers.
- **Policy discovery expands home-relative roots (F70):** `~` and `~/...`
  entries in `repo_roots`, the deprecated `watch_roots`, and
  `discover_roots` are expanded before existence filtering, so the shipped
  example policy discovers repositories under the current HOME.
- **Merge driver no longer commits plaintext (F49)**: re-encryption used
  git's `%A` temp path, so the protected-patterns gate missed and merged
  secrets were written back unencrypted whenever
  `protected_patterns` was non-empty. The driver now re-encrypts via a
  path-independent clean; whole-file-vs-inline format is carried by the
  ancestor ciphertext, not the temp path.
- **`RepoKey` zeroized on drop (F50)**, matching `TeamKey`.
- **Resmudge cap skips warn loudly (F51)**: files over the 10 MiB
  streaming cap are named on stderr instead of silently skipped.

## [0.113.6] - 2026-09-01

## [0.113.5] - 2026-08-19

### Added

- **Machine-local hygiene now has shipped defaults**: omitted
  `hygiene_patterns` entries default to Pi harness state (`**/.pi*`),
  Chromium trace logs, and regeneratable frontend caches (`.svelte-kit`,
  `.vite`, `.turbo`, and `.cache`). The example policy documents the same
  baseline, while explicit lists remain available for operator overrides.

### Fixed

- **Tag pushes no longer rescan already-published history**: the pre-push
  secret scan now reuses the branch scan when a tag points at a commit being
  published on `main` in the same push, and skips the duplicate scan when the
  commit is already present on a remote-tracking branch. This prevents
  historical documentation placeholders from being misclassified as newly
  pushed secrets. Added a regression for the atomic branch-plus-tag release
  flow.

- **Hook hardening no longer seeds inactive local copies**: when Git dispatches
  hooks through a global or repository-local `core.hooksPath`, `harden_repo`
  leaves the shadowed `.git/hooks` directory untouched; global wrappers chain
  pre-existing foreign hooks explicitly. Hook-installation failures now
  propagate instead of being silently discarded, with regressions covering
  both shadowed-path skipping and error propagation.

- **Repository recipient files are now authorization-checked, not merely
  name-checked**: `gather_all_recipients` accepts canonical
  `owner_*.pub`/`master.pub` candidates only when they contain exactly one
  valid age recipient matching a local owner trust anchor. Machine/team
  recipients written by `whitelist_machine` and `add_team_member` retain
  support through versioned `.auth` envelopes: the exact public filename,
  recipient, and repository-key commitment are authenticated, and every V2
  envelope carries an owner Ed25519 signature bound to the age owner
  recipient. The DH ciphertext is transport-only; this prevents a delegated
  recipient from forging an owner proof or a forged canonical `repo.key.age`
  ciphertext from becoming an authorization oracle, and supports
  machine-only `ARCANE_MACHINE_KEY` discovery. A matching regular `.age`
  delegation is required. `authorize_recipient` now emits the
  same verified recipient-named `.pub`/`.age` pair instead of an unauthenticated
  age blob.
  A contributor can no longer add `owner_evil.pub` or an arbitrary delegated
  file and silently grant that key access to future encryptions. HOME key
  directories are permissive only when they do not physically overlap the
  repository key paths; repository-root and symlink overlap is fail-closed.
  Both `.dracon/data/keys` and legacy `.git/arcane/keys` are covered, with
  owner-signature verification restricted to explicit owner/master anchors;
  historical keygen machine files are marked and excluded from that signer
  set while remaining valid HOME encryption recipients. Regressions cover a
  delegated machine forging an authorization, canonical attackers, secret/oversized/multiline files,
  missing/tampered/replayed proofs, missing delegation files, direct-recipient
  migration, forged canonical repo-key authorization, arbitrary
  master-encrypted age blobs, machine-only discovery, and HOME overlap.

- **Team key creation is now private and race-safe**: `create_team` uses
  exclusive file creation with mode `0600` on Unix, matching invite
  acceptance, so the encrypted key is never created with default umask
  permissions or overwritten by a concurrent/repeated creation. Added
  permission and no-overwrite regression coverage.

- **Backups no longer overwrite rapid successive snapshots**: backup names
  now use nanosecond timestamps and exclusive file creation, retrying on the
  rare clock/concurrency collision. Added deterministic collision coverage
  plus an end-to-end rapid-backup retention/restore regression.

- **Private-key scanner patterns now match their actual formats**: DSA, EC,
  OpenSSH, and PGP private-key detectors no longer reuse the RSA armored-key
  expression. The PGP detector now matches `PGP PRIVATE KEY BLOCK` armor, and
  regression coverage verifies each format is reported under its specific
  finding name.

- **Legacy AES-CFB V1 decryption now fails closed**: `allow_v1_fallback`
  remains accepted for configuration compatibility, but the unauthenticated
  Git-Seal CFB decryptor is no longer callable. Wrong-key output can look like
  valid text, so legacy ciphertext must be recovered from a trusted plaintext
  source and re-encrypted with authenticated V2. Regression coverage includes
  a short printable wrong-key counterexample, a corrected 20-byte prefix case,
  and the ciphertext-free error path.

- **`.env` header versioning no longer parses body text**: `get_env_version`
  scanned the whole file for the first `"Version: "` substring and the
  header-strip gate used `contains("Dracon Warden")` — an unrelated
  version line or a comment merely mentioning Dracon Warden in a fresh
  `.env` yielded a wrong/duplicated header version (audit LOW,
  2026-08-10). The version is now parsed only from the warden-managed
  header block at the top of the file (marker line within the first few
  lines, version line immediately after the marker), and
  `is_env_version_managed` gates header-strip on the actual header
  marker instead of any Dracon Warden mention. Tests: bare body version
  lines ignored (get_env_version returns 0, fresh files start at v1),
  body version line after a managed header ignored (increment off the
  header), `is_env_version_managed` positive/negative/deep-marker cases,
  and end-to-end clean-path tests for both the fresh-with-comment and
  managed-with-body-version scenarios.

- **`.gitattributes` diff/merge drivers are now actually defined**: protected
  patterns get `filter=dracon diff=dracon merge=dracon`, but
  `ensure_repo_filter_config` only registered `filter.dracon.*` — git fell
  back to the text driver with a warning and encrypted-file diffs/merges ran
  on ciphertext. The config pass now also registers `diff.dracon.textconv`
  (`dracon-warden filter-smudge` — blobs decrypt for `git diff`/`git log
  -p`) and `merge.dracon.driver` (`dracon-warden merge %O %A %B`), plus a
  `merge.dracon.name`. New `merge` subcommand: decrypts all three inputs
  (whole-file tag, inline tags, or untagged passthrough), runs a 3-way text
  merge via `git merge-file`, re-encrypts the result into %A (index keeps
  the filter.dracon ciphertext invariant); on conflict the plaintext with
  conflict markers is left in %A for resolution (`git add` re-encrypts) and
  exit 1 is returned per the merge-driver contract. Tests: clean + conflict
  `text_merge`, untagged end-to-end driver behavior (exit codes, marker
  output), encrypted roundtrip proving ciphertext-in → plaintext merge →
  ciphertext-out, and config registration + idempotence.

- **Scanner snippets are now UTF-8 safe**: long multi-byte secret matches are
  truncated at the nearest valid character boundary instead of using a raw
  byte slice that could panic the scanner.

## [0.113.4] - 2026-08-09

- **Test-only helper gated `#[cfg(test)]`**: `clear_filter_managed_patterns` (and its security-crate import) are only used by tests; gating them removes the dead-code warning from the release build. No behavior change. crates.io max stable; tags + gh releases on all forges.

## [0.113.3] - 2026-08-09

- **Filter `protected_patterns` wired into the clean gate (junk-runner wedge fix)**: the clean filter's "default-deny" gate read `WardenSecurity.managed_patterns`, which the production constructor initializes EMPTY — and `path_is_protected` treats empty as "scan everything (legacy)". The config's `protected_patterns` were wired into `.gitignore`/`.gitattributes` generation and `scrub_markers` but NEVER into the filter process, so every file was fully secret-scanned: a 6.87 MB `pi-session-*.html` took 16.3 s of filter CPU, git's concurrent filters blew the 30 s `FILTER_TIMEOUT_SECS`, and `git add` exited 128 every cycle — junk-runner wedged (no commits, 11 commits ahead, Changes Piling Up alert). Fix: process-wide `set_managed_patterns()` override applied inside `WardenSecurity::get_or_init()`, wired by `run_filter` from the policy via `wire_managed_patterns_from_policy()`. The same file now filters in 12–13 ms (~1250×). 104 tests (+2), clippy clean. Requires `dracon-security v0.3.1` (published first — `cargo publish` resolves the registry twin of the `path` dep, the dracon-git lesson again). Design: `docs/design/warden-filter-protected-patterns-wiring-2026-08-09.md`.

## [0.113.2] — 2026-07-27 — pre-push hook `--not --remotes` (tag-push false-positive fix)

- **F0.1 follow-up — `--not --remotes` BAD_AUTHORS scan (CORRECTED
  2026-08-09, audit MEDIUM: the original entry below described a
  `--first-parent` implementation that never shipped)**: the pre-push
  hook's `git log --format='%ae%n%ce' "$RANGE"` walked every reachable
  commit in the range. For a **tag** push `remote_sha = 0`, so the old
  range computation covered the ENTIRE repo history reachable from the
  tag object — a test-identity commit reachable only on a
  non-first-parent side-merge (e.g. a `--no-ff` merge of a feature
  branch where a drop-test helper left a test@test author on the side)
  then blocked the tag push even though main's first-parent history is
  clean. Now the scan distinguishes (see `PRE_PUSH_HOOK` in
  `src/main.rs`):
  - existing-ref update (branch push, `remote_sha != 0`):
    `git rev-list "$local_sha" --not "$remote_sha"` — only the NEW
    commits being added to the branch tip;
  - new-ref push (tag or new branch, `remote_sha == 0`):
    `git rev-list "$local_sha" --not --remotes` — only commits
    reachable from the ref that are NOT already on ANY remote-tracking
    branch.
  Each candidate is then checked with `git log -1 --format='%ae%n%ce'`.
  Only NEWLY-PUBLISHED commits are scrutinized — a test identity
  landing on main is still blocked (F0.1 defense preserved for the new
  push itself), while an already-published side-merge commit (accepted
  by a prior scan) no longer false-positives on a later tag push.
  Regression test added:
  `pre_push_hook_test_identity_on_non_first_parent_merge_passes`.

## [0.112.33] - 2026-07-21 — H2 follow-up: pre-push test-identity author rejection

**Operator-visible change (from `AUDIT_FULL_2026-07-21.md`, F0.1 follow-up):**

- **Pre-push hook now rejects pushes containing commits authored by test identities** (`test@test`, `test@test.com`, `test@example.com`) in the PUSHED range. The F0.1 incident (2026-07-21) showed a test writing `user.email = test@test` into a LIVE repo's config, after which the daemon committed with the poisoned identity and the poisoned commit landed on all mirrors. Historical commits outside the pushed range are unaffected. Hook diagnostics now go to stderr. 2 behavioral tests (reject poisoned author, pass trusted author).

**Tests:** dracon-warden 83 (+2). `cargo clippy --workspace --locked -- -D warnings` clean. `cargo deny check` clean.

## [0.112.32] - 2026-07-21 — audit warden batch (H8/H9 HIGH + M29-M32 MEDIUM)

**Operator-visible changes (from `AUDIT_FULL_2026-07-21.md`):**

1. **`harden_repo` no longer wipes operator `.gitignore` / `.gitattributes` content** (H8/F4.1). The surgical `replace_managed_block` (previously `#[cfg(test)]`-only) is now used in production for both files: replace only the delimited managed block, preserve everything outside it, append if absent. Verified live: `dracon-warden once` on dracon-utilities preserved the operator's nested-repo section (a 2026-06-28 harden pass had wiped the previous one, commit `3a67685f`).
2. **Whole-file-encrypted BINARY secrets round-trip as bytes** (H9/F4.2). New `decrypt_whole_file_tag` in `dracon-security`: when the entire content is one secret tag (the format used for binary files in sensitive locations), decrypt to RAW BYTES in `seal_smudge` + `decrypt_file`. The previous `String::from_utf8_lossy` path corrupted non-UTF-8 payloads (DER keys, SQLite, .kdbx) with U+FFFD, and the corruption re-encrypted into history.
3. **`allow_v1_fallback` remains a compatibility field but cannot enable
   unauthenticated V1 AES-CFB decryption** (M29/F4.3 follow-up). Legacy
   ciphertext is refused rather than heuristically returned as plaintext;
   recover it from a trusted source and re-encrypt under authenticated V2.
4. **`setup-hooks --local` works** (M30/F4.4). Was `git config local core.hooksPath <dir>` (missing `--`) — always failed after the hook files were written.
5. **Filter-clean fails closed for oversized/refused inputs** (M31/F4.5). The >10 MiB and path guards previously passed the input through to git in the clean direction — the file was committed UNENCRYPTED with no warning. Now exit non-zero so git aborts the add.
6. **Pre-push hook scans filenames with spaces** (M32/F4.6). NUL-delimited iteration + `xargs -0` argument passing (the old `for f in $(git diff --name-only ...)` word-split on whitespace, silently skipping space-containing filenames).

**Architectural:**

- dracon-warden now depends on the LOCAL `src/security` crate BY PATH (`dracon-security-kit = { package = "dracon-security", version = "0.3.0", path = "src/security" }`) — previously it built the published crates.io v0.3.0, so fixes to the local source never reached the binary. The H9 fix required this.
- `dracon-warden/src/security` is now a full workspace member: `cargo test --workspace --locked` runs the security crate's ~109 tests.

**Tests:** all workspace suites green (dracon-warden 81 incl. 4 new: M29 gate wiring, M30 --local behavioral, M31 fail-closed predicate, M32 space-filename hook; dracon-security ~109 incl. 2 new: binary round-trip byte-identical, inline-tag path). `cargo clippy --workspace --locked -- -D warnings` clean (also fixed a pre-existing needless-borrow lint exposed by membership). `cargo deny check` clean.


## [0.113.1] — 2026-07-26 — full-audit remediation batch 2 (hook layer + smudge)

Remediation batch 2 of `AUDIT_FULL_2026-07-26.md` (3 HIGH + 1 MEDIUM).
Initial patches for H1/H2/H3 were contributed by an audit subagent;
all were reviewed, two repaired (the pre-commit managed-marker check
was defeated by the operator's GLOBAL `filter.dracon.clean` — now
`--local`; the M2 quote idiom), and every fix was verified
behaviorally against real scratch repos before deploy.

### Fixed

- **WARDEN-H1 — production filter-smudge still corrupted
  whole-file-encrypted binary secrets** (the 2026-07-21 H9 regression
  was only fixed in helpers the binary never calls):
  `DraconWarden::smudge`/`Warden::smudge` went straight to
  `String::from_utf8_lossy` → every invalid-UTF-8 byte of a decrypted
  binary became U+FFFD → corrupted worktree → next clean re-encrypted
  the corruption. Both entry points now delegate to a shared
  `smudge_with_security` that tries `decrypt_whole_file_tag` FIRST and
  returns raw bytes. New byte-identical round-trip test goes through
  the production entry-point path (the old test exercised the helper
  directly and passed while production stayed broken).
- **WARDEN-H2 — global pre-commit hook hard-blocked commits in EVERY
  non-hardened repo on the machine** (third-party clones, scratch
  repos): the hook exited 1 unless `.gitattributes` contained
  `filter=dracon`, and the global `core.hooksPath` shadowed all
  repo-local hooks fleet-wide. The hook now (a) chains to an existing
  repo-local `pre-commit` (anti-recursion via the warden header
  marker), and (b) no-ops unless the repo is warden-managed
  (repo-LOCAL `filter.dracon.clean` config, `filter=dracon` in
  `.gitattributes`, or a `.dracon/` dir). Managed-drift (some markers
  present, `.gitattributes` missing) still blocks.
- **WARDEN-H3 — pre-rebase `head -100` checked the NEWEST 100
  commits**: `git rev-list` is newest-first, so the cap dropped the
  OLDEST commits — precisely those most likely already published.
  Replaced with the boundary-commit check (remote containment is
  ancestor-closed: if the oldest commit of the range is on no remote,
  no newer one can be) — one `git branch -r --contains` instead of up
  to 100 subprocesses. Same edit fixes WARDEN-M17: the range tip is
  now `${2:-HEAD}` (the two-argument form `git rebase <upstream>
  <branch>` previously computed an empty `$1..HEAD` range and passed
  while published `$2` commits were rewritten).
- **WARDEN-M2 — pre-push secret scan missed single-quoted secrets**:
  `\x27` is not a hex escape in GNU grep ERE (the class became
  `["x27]`, matching literal x/2/7). Replaced with the shell
  `'\''` idiom; verified against GNU grep 3.12: a single-quoted
  `password =` or `api_key =` assignment now matches; values
  containing x/2/7 do not false-positive. E2E: a push adding an
  `api_key =` assignment with a live-looking single-quoted value
  (e.g. one matching `sk-live-123`) is refused.

### Verified behaviorally (scratch repos, real hooks as shell subprocesses)

- non-managed repo commits ✓; managed-drift blocked ✓; hardened repo
  commits ✓; repo-local hook chaining ✓
- published-commit rebase blocked ✓; unpublished-only rebase passes ✓;
  two-arg form blocked ✓; `DRACON_ALLOW_REWRITE=1` escape hatch ✓
- whole-file-encrypted binary round-trips byte-identically through the
  production smudge path ✓
- single-quoted secret push refused ✓


## [0.113.0] — 2026-07-25 — history-rewrite guard in the global hooks

**Hard, forge-invariant enforcement of the fleet's no-history-rewrite
policy** (2026-07-25 incident: hegemon filter-branch churn, virtual-pet
amend loop, pully rebase — agent loops rewrote already-pushed history
and raced dracon-sync's auto-push into permanent divergent-branch
CONCERNs). AGENTS.md policy files are soft; gitlab branch protection
covers only gitlab; GitHub free-tier private repos cannot be protected
server-side. These hooks are the layer that always applies.

- **pre-push**: refuses non-fast-forward ref updates (amend/rebase of
  a pushed commit can never be ff) and branch deletions. Amending
  UNPUSHED commits still pushes fine. The plaintext-secret scan and
  test-identity guard are unchanged.
- **pre-rebase** (new): refuses rebasing any commit already contained
  in a remote-tracking branch; rebasing unpushed work unaffected.
- **Escape hatch**: `DRACON_ALLOW_REWRITE=1` bypasses both guards.
- `setup-hooks` (global + local) installs all three hooks and removes
  stale `.pre-dracon` chaining artifacts from the brief dracon-sync
  per-repo hook experiment.
- `install_hooks_for_repo` also seeds `pre-rebase` (only-if-missing
  semantics preserved — foreign hooks are never overwritten).
- Tests: the three pre-push tests simulating a new branch now pass
  git's real new-ref sentinel (all-zeros) instead of the empty-tree
  SHA, which the ff-guard correctly rejects as a non-ancestor.




> **Note**: prior to 0.112.12, `dracon-warden` was developed inside the
> [`DraconDev/dracon-utilities`](https://github.com/DraconDev/dracon-utilities)
> monorepo. Releases 0.0.0–0.112.11 are recorded in
> [`dracon-utilities/CHANGELOG.md`](https://github.com/DraconDev/dracon-utilities/blob/main/CHANGELOG.md)
> under the `dracon-warden` heading. From 0.112.12 onward, this CHANGELOG
> is the canonical record.

## [0.112.12] - 2026-06-21

### Changed
- **Standalone repo**: `dracon-warden` is now a first-class standalone git
  repository at
  [`DraconDev/dracon-warden-secret-encrypt-age-git-filter`](https://github.com/DraconDev/dracon-warden-secret-encrypt-age-git-filter).
  Previously this code lived in
  [`DraconDev/dracon-utilities`](https://github.com/DraconDev/dracon-utilities)
  as a workspace member. Source-of-truth has moved to the standalone repo;
  future releases are cut from there via `scripts/release.sh`.
- **`scripts/release.sh`**: new per-repo release script. Same interface as
  the parent monorepo's `release.sh` (`<version> --yes [--dry-run] [--abort]`),
  scoped to the standalone repo's Cargo.toml, CHANGELOG, crates.io publish,
  and GitHub release. Each utility now releases independently on its own
  cadence.
- **Push-protected remotes**: the verbose repo name
  (`dracon-warden-secret-encrypt-age-git-filter`) is the public-facing
  identity. Local directory is `dracon-warden/` for ergonomics. The
  4-keyword description in the repo metadata ("secret, encrypt, age,
  git-filter") is the canonical public description.

### Verified
- `cargo info dracon-warden` confirms version 0.112.12 on crates.io
- `gh release view v0.112.12` (verbose repo) shows the github release
- Daemon's `dracon-sync repos` continues to see this repo and pushes to
  the 3 remotes (github + gitlab + codeberg) on its own cycle

[Unreleased]: https://github.com/DraconDev/dracon-warden-secret-encrypt-age-git-filter/compare/v0.112.12...HEAD
[0.112.12]: https://github.com/DraconDev/dracon-warden-secret-encrypt-age-git-filter/releases/tag/v0.112.12
