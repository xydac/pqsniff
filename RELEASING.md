# Releasing

1. Bump the version in `Cargo.toml` and `CITATION.cff` (`version`, `date-released`), then `cargo build` to update `Cargo.lock`.
2. Add a `## X.Y.Z — YYYY-MM-DD` section at the top of `CHANGELOG.md`. Its text becomes the GitHub release notes.
3. Commit, then `git tag vX.Y.Z && git push && git push --tags`.

The `ci` workflow then tests, builds the static binaries, creates the GitHub release (changelog
section + download table, or GitHub's generated notes if the section is missing) and publishes to
crates.io through Trusted Publishing. A tag that doesn't match `Cargo.toml` stops the publish; a
version already on crates.io is skipped.
