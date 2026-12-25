# Contributing

Thanks for taking a look. Bug reports and small focused pull requests are welcome.

## Build and test

```bash
make              # list the targets
make build        # cargo build --release
make check        # fmt-check, clippy and the tests, as CI runs them
make e2e          # end-to-end tests against local mock whois and RDAP servers
make live         # a few lookups against real registries
make compare      # black-box diff against /usr/bin/whois (asks real servers)
```

You can also run the tools directly:

```bash
cargo test
cargo run -- --verbose example.com
```

The unit and e2e tests never leave the machine: parsers and referral logic
run against saved answers in `tests/fixtures`, and the e2e tests start local
whois and RDAP servers. The live and compare tests are `#[ignore]`d. Run them
now and then, not in a loop, so the registries are not asked more than needed.

## Code style

Run these before opening a pull request:

```bash
make fmt
make lint
```

Keep pull requests small and focused on one change. Update CHANGELOG.md when the
change is user-facing.

## Clean-room rule

This is a clean-room reimplementation. Do not copy or translate code or data
(such as server lists) from the original GPL whois client. Work from the RFCs,
IANA's published data, the man page and black-box comparison. The comparison
script runs both clients on the same queries and diffs the output; it never
reads the original's source.

## Bootstrap snapshot

`data/bootstrap` holds a copy of IANA's RDAP bootstrap files, built into the
binary. To update it before a release:

```bash
for f in dns ipv4 ipv6 asn; do
    curl -sSfo data/bootstrap/$f.json https://data.iana.org/rdap/$f.json
done
```

## Releases

1. Bump `version` in `Cargo.toml` and add a section to `CHANGELOG.md`.
2. Commit.
3. Tag `vX.Y.Z` (matching the Cargo.toml version) and push the tag.
4. Start the release: `gh workflow run release.yml --ref vX.Y.Z`

The release workflow builds the `.deb`, `.rpm` and a
static tarball and attaches them to a GitHub Release.

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
