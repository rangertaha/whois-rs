# Changelog

All notable changes to this project are kept here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added

- Lookups for domains (including IDN, sent in ASCII form), IPv4 and IPv6
  addresses and networks, AS numbers and handles.
- RDAP first, with the service found through IANA's bootstrap files, and
  port 43 whois when no RDAP service is known or the RDAP request fails.
  --rdap and --no-rdap pick one protocol.
- Registry to registrar referrals: RDAP related links, and whois referrals
  from IANA (refer:), thin registries (Registrar WHOIS Server:) and ARIN
  (ReferralServer:, including rwhois://). --no-recursion turns them off.
- Whois server selection: the TLD's server from whois.iana.org, cached per
  TLD, and the RIR for addresses and AS numbers from the bootstrap files.
- Query strings the way some servers want them: domain for Verisign, n + and
  a for ARIN, -T dn for DENIC, --show-handles for DK Hostmaster.
- The Debian whois command line: -h, -p, -I, -H, --verbose, --no-recursion
  and the RIPE query flags (-l -L -m -M -c -x -b -B -G -d -K -r -R -a -i -T
  -s -g -t -v -q), plus WHOIS_OPTIONS and WHOIS_SERVER.
- RDAP answers printed as whois-style text, or every answer as JSON with
  --json.
- -H hides registry terms of use, comment blocks about terms and RDAP
  notices.
- --timeout for each server, and exit status 0 (answer), 1 (no match), 2
  (network error or no server known) and 64 (usage error).
- A built-in snapshot of the bootstrap files, and --refresh to download
  current ones to the cache directory.
- .deb, .rpm and tarballs for x86_64 and aarch64, all with a static musl
  binary, a man page and bash, zsh and fish completions.
- Tests against saved answers and local mock whois and RDAP servers, and
  ignored live tests and a side-by-side comparison with /usr/bin/whois.

[Unreleased]: https://github.com/rangertaha/whois-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rangertaha/whois-rs/releases/tag/v0.1.0
