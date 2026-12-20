# dracon-warden v0.113.21

Correction release for v0.113.20. v0.113.21 keeps the intended fix and
narrows it: the v0.113.20 post-filter also dropped dotted and camelCase
values that carry no digits, which is wider than the incident required.

## What's Changed

### Fixed: the pre-push scanner refused code that only assigns to a variable named `password`

The scanner's unquoted-assignment lane matches `password` followed by `=`
and a value of six or more non-space characters. That lane cannot tell a
committed credential from an ordinary code expression, so a TypeScript
test fixture in `dracon-platform` was reported as a leaked secret on every
push attempt:

    const onepassword = passwordCandidates.find((c) => c.slug === 'onepassword');

The lane is not left-anchored, so it matches the variable-name suffix and
reports `password = passwordCandidates.find((c)`. (The variable is
`onepassword`, not `password`.) The line belongs to commit
`1fe4937592`, which sits inside the
publish range, so no content fix could clear it: the hook re-scans every
unpushed commit, and history here is forward-only.

`canonical_secret_matches` now drops a bare-assignment match whose value is
a code REFERENCE rather than a committed literal, in the same place — and
for the same reason — as the existing template-interpolation and
command-substitution drops. Exactly two shapes are dropped:

- a value carrying expression punctuation — `(`, `)`, `{`, `}`, `[`, `]`
  or `=>` — which is never part of a credential literal;
- a dotted chain whose final segment is an ALL_CAPS global, such as an
  environment variable or module constant.

Both are decided after the match is peeled of trailing punctuation, and
only the bare lane is judged: the JSON colon form, the quoted lanes, the
PEM header lane and every provider-token lane (`ghp_`, `sk-`, `AIza`,
`GOCSPX`, …) are untouched.

### Detection scope, stated precisely

These still block and are asserted to block:

- a bare dotted value whose final segment is not ALL_CAPS, including a
  dotted lowercase passphrase;
- a bare single identifier;
- digit-bearing literals, passphrase-style letter-only literals and
  `hunter2`-style literals;
- any quoted value, in both quote styles.

The intentional limit: a bare value that is an expression, or a dotted
all-caps global, is treated as code. v0.113.20 additionally dropped
dotted and camelCase values with no digits; v0.113.21 removes that
broader rule.

### A `SECRET_RE`-only fix was evaluated and rejected on evidence

Tightening the unquoted lane's value class cannot clear this fixture:
`grep -o` reports the longest match at a position, so hiding the opening
parenthesis from the value class still reports the truncated prefix, which
ends at `.find`. Requiring that
no excluded character follows the value (an anchored or lookahead form)
does clear the fixture, but it also stops matching a weak literal that a
semicolon terminates, and every literal a code line continues after a
semicolon or comma — a real recall loss. `process.env.ADMIN_PASSWORD` and
`passwordCandidates.find` are the same token class, which is why the
distinction has to be semantic.

## Tests

`pre_push_hook_ignores_code_references_in_bare_password_assignment` drives
the generated hook end to end and asserts both directions: the real
platform fixture line and an env-var reference are accepted, while a
dotted lowercase value, a single identifier, a digit literal, a
passphrase literal and a quoted dotted literal each block — the blocked
shapes one commit at a time, so a passing shape cannot mask a dropped one.

## Evidence

Same disposable commit through both scanners: the v0.113.19 hook refuses it,
the deployed v0.113.21 hook accepts it, and a fake-but-credential-shaped
fixture is still refused.
