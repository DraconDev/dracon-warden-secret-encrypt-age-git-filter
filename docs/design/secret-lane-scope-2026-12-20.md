# Pre-push secret lane: scope of the bare-assignment drop (2026-12-20)

Status: agreed with the operator when the item was put as a decision after
the first completion audit (option "amend item 4 to describe the delivered
post-filter"). Release: dracon-warden v0.113.21.

## Amended acceptance wording

Verification-contract item 4 originally read that the installed hook's
`SECRET_RE` must itself exclude `(`, `)`, `;` and `,` from unquoted-assignment
values. That is not what the shipped fix does, and a `SECRET_RE`-only fix
cannot meet the contract's other clauses. The agreed wording is:

> The installed hook carries the fix: it matches the regenerated source, the
> exclusion runs immediately after the `SECRET_RE` match
> (`secret_reference_matches` in `canonical_secret_matches`) rather than inside
> the regex, and dracon-platform still has its chained `.githooks/pre-push`.
> The platform fixture line is accepted and every literal shape below still
> refuses.

## Why the regex cannot carry it

Measured against the real fixture line from
`dracon-platform:web/deals/src/lib/server/password-candidates.test.ts`
(variable `onepassword`; the lane is not left-anchored, so the visible match
is the `password`-suffix assignment followed by `passwordCandidates.find`
and an opening parenthesis):

1. **Char-class exclusion inside `SECRET_RE` does not clear it.** With the
   four characters removed from the value class, `grep -o` still reports the
   truncated prefix ending at `.find`, because the match simply stops before
   the excluded character. The scan continues to fail.
2. **A lookahead form clears it but loses a literal.** Requiring that no
   punctuation follows the value in the same token (the only regex shape that
   clears the fixture) also stops reporting a weak literal that a semicolon
   terminates, and any literal a code line continues after a semicolon or
   comma. That contradicts the goal clause forbidding weakened detection, and
   it would add a GNU-PCRE dependency to the hook, which uses ERE today.
3. **The two shapes are the same token class.** An env-var reference such as
   `process.env.ADMIN_PASSWORD` and the fixture's `passwordCandidates.find`
   differ only in their final segment, so any regex that accepts the first by
   prefix necessarily also reports the second.

## What the post-filter drops, exactly

Evaluated on the bare lane only, after peeling trailing punctuation:

- a value carrying expression punctuation — `(`, `)`, `{`, `}`, `[`, `]`,
  or `=>`;
- a dotted chain whose final segment is an ALL_CAPS global.

Nothing else is dropped. Still refused, and asserted in
`pre_push_hook_ignores_code_references_in_bare_password_assignment`: a bare
dotted value whose final segment is not ALL_CAPS, a single bare identifier,
digit-bearing literals, letter-only passphrase literals, weak literals that a
semicolon terminates, every quoted value, and every provider-token lane.

v0.113.20 also dropped dotted and camelCase values with no digits; the first
audit showed that rule let a dotted lowercase value through, so v0.113.21
removed it.

## Verification performed

Deployed-hook fixtures (disposable repos, never the live fleet repos):
platform fixture accepted; env-var reference accepted; dotted lowercase,
single identifier, digit literal, semicolon-terminated weak literal,
letter-only passphrase and an `AKIA`-shaped token each refused. The A/B
control is the v0.113.19 hook copy refusing the same platform fixture commit.
