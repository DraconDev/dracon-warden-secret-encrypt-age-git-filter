# dracon-warden v0.113.20 (2026-12-20)

Git filter encryption and repository hardening for secrets at rest.

## What's Changed

### Fixed: pre-push scanner refused code that merely assigned to a variable named `password`

`dracon-platform` could not publish **552 commits**. Every push was refused
by the pre-push hook, 136 times in six hours:

```
⚠️  Possible plaintext secrets detected in added file
    web/deals/src/lib/server/password-candidates.test.ts (binary-safe scan).
error: failed to push some refs to 'github.com:dracon-uk/dracon-platform.git'
```

The offending content was ordinary JavaScript in a test fixture:

```ts
const <name> = passwordCandidates.find((c) => c.slug === 'bitwarden');
```

(`<name>` was literally `password`.)


The bare-password alternative added in 2026-08-11 (`password\s*=\s*…`, the
one lane with no quote after `=`) matched the variable assignment and
reported the expression `passwordCandidates.find((c)` as a credential. The
commit that introduced the line was already inside the pushed range, and
history rewrite is forbidden, so **editing the fixture could never unblock
publication** — only the scanner rule could.

`canonical_secret_matches` now drops a bare-assignment match whose value is a
CODE REFERENCE rather than a committed literal, in the same place — and for
the same reason — as the existing template-interpolation and
command-substitution drops:

- a value carrying call/collection/arrow syntax (`(`, `)`, `{`, `}`, `[`,
  `]`, `=>`) is an expression, never a credential literal;
- a DOTTED member chain with no digit (`process.env.ADMIN_PASSWORD`)
  is a reference to a value resolved at run time;
- trailing statement punctuation (`,`, `;`, `:`, `)`, `]`, `}`, `>`) belongs
  to the line and is peeled before judging, so a bare digit-bearing literal
  written inside a list (trailing comma) still blocks.

**Detection is not weakened.** Only the unquoted lane is judged — a quoted
value (`password = "…"`, `secret = "…"`, `api_key = "…"`, and the JSON colon
forms) is passed through untouched. Bare literals still block with or without
digits: a bare `password` assignment of a digit-bearing value, a `hunter2`-style
value and a letter-only passphrase all still refuse a push, and provider-token
lanes are unchanged. The behaviour is covered in both
directions by `pre_push_hook_ignores_code_references_in_bare_password_assignment`.

**Action for existing installs**: re-run `dracon-warden setup-hooks` (or
install this release, which regenerates the managed global hooks). Until the
installed hook is regenerated, the old rule keeps refusing the push.

## Install

```bash
cargo install dracon-warden --version 0.113.20
```

**Full Changelog**: https://github.com/DraconDev/dracon-warden-secret-encrypt-age-git-filter/compare/dracon-warden-v0.113.19...dracon-warden-v0.113.20
