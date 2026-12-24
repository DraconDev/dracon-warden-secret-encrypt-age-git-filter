# dracon-warden v0.113.22

First crates.io release since v0.113.19. It includes the changes described in
the v0.113.20 and v0.113.21 notes, which were never published there.

## What's Changed

### Faster: scanning large text files that contain non-ASCII characters

The tier-1 secret patterns use Unicode word boundaries (`\b`). The regex
engine cannot use its fast path for those on non-ASCII input, so a 33 MB JSON
file took about 14 seconds to scan (roughly 2 MB/s).

A prefilter with the boundaries removed now skips text that cannot match. The
original pattern still decides every match, so detection and output are
unchanged. The scanner is also compiled once per process rather than once per
file. The same 33 MB file now takes about half a second through the filter.

Old and new scanners gave identical output on 10,518 real files (388 MB).
Files covered by `protected_patterns` use the larger pattern set and are not
affected by this change.

The change is in `dracon-security` 0.4.3, which this release requires.

### Fixed: the pre-push scanner refused code that only assigns to a variable named `password`

See `release-notes-v0.113.21.md` for the exact detection scope.

## Install

```bash
cargo install dracon-warden --version 0.113.22
```
