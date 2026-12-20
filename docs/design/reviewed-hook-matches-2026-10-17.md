# Content-bound review receipts for non-secret hook matches — 2026-10-17

## Authorization and scope

The operator explicitly authorized correcting these verified false positives
with regression tests, guarded pushes, and no blanket file/path exemptions.
The global pre-push hook had blocked dracon-sync (30 ahead) and daemon-home
(21 ahead). Both histories must remain forward-only.

Read-only dry-run pushes reproduced the refusals on storage.test.mjs and
bin/runner.bundle.mjs. Inspection found one deliberately synthetic fixture
and SDK object-property reads, not credentials. No live credential values
were printed or recorded.

## Reviewed receipts

Each entry binds an entire blob SHA-256 to an individual regex-match SHA-256.
The receipts are versioned in the hook template, not mutable repository
configuration or worktree hatch files. Paths below identify evidence only;
paths confer no permission. The hook logs each accepted receipt to stderr.

| Full blob SHA-256 | Individual match SHA-256 | Review |
|---|---|---|
| f8687f3a17de5d4b236770e5860aed778480e3885f63c4b8942eb1cecc77ca4a | 9e0bc72796a817546301febd8583d0a7929c3114bde9e9dcdf8ea562aa61fee7 | storage.test.mjs synthetic fixture, explicitly not a real credential |
| 04839542aab3443cb43c7949d92472124c794aaabf64084c617a83ab07092556 | 8bca1bb2c590d8da610b1f5991a27cf8f598a17ba3e913c52b06f1b968d8ce73 | source runner bundle, SDK property read |
| 04839542aab3443cb43c7949d92472124c794aaabf64084c617a83ab07092556 | ec8b975e7d58592b7739c81b1549fd472c8174fc03e2a6f88f5ded441eb7cf98 | source runner bundle, SDK property read |
| 04839542aab3443cb43c7949d92472124c794aaabf64084c617a83ab07092556 | 5a1e908a7dee00419725c2ed891fa753ec55b6b73a4d45d492ce9fad3c403ff0 | source runner bundle, SDK property read (two occurrences) |
| f1d0ff1fcb8b82d9bb3d835b07393f7cb94dca40c50dfba4136b847240b88612 | 8bca1bb2c590d8da610b1f5991a27cf8f598a17ba3e913c52b06f1b968d8ce73 | deployed runner bundle, same SDK expression |
| f1d0ff1fcb8b82d9bb3d835b07393f7cb94dca40c50dfba4136b847240b88612 | ec8b975e7d58592b7739c81b1549fd472c8174fc03e2a6f88f5ded441eb7cf98 | deployed runner bundle, same SDK expression |
| f1d0ff1fcb8b82d9bb3d835b07393f7cb94dca40c50dfba4136b847240b88612 | 5a1e908a7dee00419725c2ed891fa753ec55b6b73a4d45d492ce9fad3c403ff0 | deployed runner bundle, same SDK expression (two occurrences) |

Historical Git blob IDs: a9bd439dbf46c86cbd6c2083156cff29e5ed3c19,
487ca4f65acaae1c7c12a8bb435ff5a5172bd537,
e18506fd894f7ba2f62afe766ab56a1ba69179ec, respectively.

## Boundaries

No file, extension, directory, executable or whole-blob exemption. No regex
relaxation, secret-filter bypass, hooksPath override, plaintext sibling,
history rewrite or credential privilege change. Unknown matches still
block even in a blob with an approved match. Changing any byte invalidates
the receipt: a rebuilt bundle needs fresh review, deliberately. This bounded
review mechanism is preferable to guessing whether arbitrary JavaScript
expressions or arbitrary test literals are safe. It is not an automatic
credential classifier, nor permission to approve future candidates.

Binary PEM handling, provider-token rules, modified-text added-line scans,
local hook chaining and history guards are unchanged. The existing binary
parent-match residual remains. Hashing/tool failures refuse the scan.

## Tests

`pre_push_review_receipt_binds_blob_and_individual_match` uses a temporary
repository and a test-only rebound blob digest. It proves acceptance and
loud logging for the approved pair, refusal after any blob change, and
refusal of an additional unapproved match even when the blob is bound.
The production receipts remain the seven reviewed pairs above.

`cargo test -p dracon-warden --locked pre_push_`: 36 passed, zero failed.
Full qualification and live push outcomes are recorded separately after
deployment. A passing dry run alone does not establish remote convergence.

## db-gateway synthetic scanner fixture — 2026-10-20

The historical tests/secret_scan.rs blob introduced by 1c14b46c contains one
assignment match. Its value exactly equals the synthetic test value assembled
from fragments in the current scanner tests; it is not a deployed credential.
The current file has zero hook matches, but the hook correctly scans every
unpushed commit. Forward fixes therefore cannot clear this historical match.

The added receipt binds blob SHA-256
`fa6dd2617c93db078813c1114b1943cdabc1b3dfbb9dc4e93e6bace6ab46be0e`
to match SHA-256
`3213230dcff83ccd0e528cca269e406be83ab56c539411c3ba1a9d8df278a53f`.
The existing receipt regression checks changed blobs and additional matches
still refuse. No path exemption or history rewrite is involved.

## 2026-12-20 — warden's own release commits (documentation examples)

Context: the pre-push scanner refused the push of warden's own 6-commit
release range. The refusals were **documentation and fixture text**, not
credentials: intermediate commits in that range carried the scanner's own
examples of the shapes it refuses (helper comments describing the bare
assignment rule, sample values in the test fixtures, and a first draft of
`release-notes-v0.113.20.md`). The final content of `src/main.rs` and
`src/tests.rs` was rewritten to be self-safe — the range's blocker is only
the historical commits, which are unpublished, on no remote, and must stay
forward-only. Forward fixes cannot clear a historical match, exactly as in
the 2026-10-17 case.

The same release also removed a genuine false-positive CLASS (a bare
`password` assignment whose value is a code reference — a function call or
dotted member chain). That class fix lives in `secret_reference_matches` and
needs no receipt; it is covered by
`pre_push_hook_ignores_code_references_in_bare_password_assignment`, which
asserts both directions (code references allowed, bare/quoted literals still
refused).

Reviewed receipts added (each binds the whole scan output and one match):

| Full blob SHA-256 | Individual match SHA-256 | Review |
|---|---|---|
| c23fa8a4c594f783055ba5c37cbea6964431a04178dac68b313c7b9b669b6a6b | fa80b427d3c915191913213fc3cf363650800b061ac072d4cce2bc00c30a27b2 | hook-template comment describing the trailing-punctuation peel |
| 798d275a452414b18e9628c18c885a4722fa5bd5b01e8acae46b75c7999deff6 | cd327c3b69a3fc651101782114ff807cefdbee688716405e379ad1b351c66c54 | test comment: unterminated-quote example |
| 798d275a452414b18e9628c18c885a4722fa5bd5b01e8acae46b75c7999deff6 | f9ee9369e4ae3b00a4d6ab49b6e8f4f96e57d629da1860eb423d22ed0eabdd17 | test fixture fragment: letter-only sample |
| 798d275a452414b18e9628c18c885a4722fa5bd5b01e8acae46b75c7999deff6 | ffc59b9cb11daf249c4421a80ac83941a4917e2f02ba71e076ad41d582d26632 | test fixture fragment: short sample value |
| 9206b983a6f7594fc685032d8c2275f6fd836cad11f32fb481655ce258a64550 | 14b505160d873359334b9b7f27dc20dd4344a41bf206859d4dad4a39ba271382 | release note draft: markdown example of a refused shape |
| 9206b983a6f7594fc685032d8c2275f6fd836cad11f32fb481655ce258a64550 | 727f4432f50d9e3393bfc735720eefba44143329e5fb07ecdc677127c8f89d8d | release note draft: same |
| 9206b983a6f7594fc685032d8c2275f6fd836cad11f32fb481655ce258a64550 | 3d40811192a0deb5eda5867a853192a1625d327fac4e341b6ce8fa0b6b7ab9b9 | release note draft: same |
| 9206b983a6f7594fc685032d8c2275f6fd836cad11f32fb481655ce258a64550 | 26d48d1869f05ae1e95864b0088c47b935821554f0d04bfeac0f203904bf0a3d | release note draft: same |
| 9206b983a6f7594fc685032d8c2275f6fd836cad11f32fb481655ce258a64550 | b9292279995d373bc44aaa484ff4acde34ca9fec2bfbdca56cdea3df5b70a150 | release note draft: same |

Boundaries unchanged: no path/extension/directory exemption, no regex
relaxation for a real literal, no hooksPath override, no `--no-verify`, no
history rewrite. The hook logs every accepted receipt to stderr
(`warden: reviewed non-secret match blob=… match=…`).
