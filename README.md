# whois-rs

[![Build](https://github.com/rangertaha/whois-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/whois-rs/actions/workflows/release.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/whois-rs/coverage.json)](https://rangertaha.github.io/whois-rs/)
[![Release](https://img.shields.io/github/v/release/rangertaha/whois-rs)](https://github.com/rangertaha/whois-rs/releases/latest)
[![crates.io](https://img.shields.io/crates/v/whois-rs-cli.svg)](https://crates.io/crates/whois-rs-cli)
[![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/whois-rs/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org)
[![Dependencies](https://deps.rs/repo/github/rangertaha/whois-rs/status.svg)](https://deps.rs/repo/github/rangertaha/whois-rs)
[![Downloads](https://img.shields.io/github/downloads/rangertaha/whois-rs/total)](https://github.com/rangertaha/whois-rs/releases)
[![Stars](https://img.shields.io/github/stars/rangertaha/whois-rs)](https://github.com/rangertaha/whois-rs/stargazers)

A whois client for domains, IP addresses and AS numbers. It asks the
registry's RDAP service first, found through IANA's bootstrap files, and falls
back to port 43 whois when there is none or it fails. It takes the command
line of the Debian `whois` client (see [Compared with whois](#compared-with-whois)).

* Domains (IDN too), IPv4 and IPv6 addresses and networks, AS numbers and handles
* RDAP with whois fallback, or one of them with `--rdap` and `--no-rdap`
* Referrals from thin registries to registrars (RDAP related links, `Registrar WHOIS Server:`), from IANA (`refer:`) and between RIRs (`ReferralServer:`)
* The whois server for a TLD learned from whois.iana.org once and cached; the RIR for an address or AS number from the bootstrap files
* `-h`, `-p`, `-I`, `-H`, `--verbose`, `--no-recursion` and the RIPE query flags
* Plain text or `--json`
* A timeout for each server and exit codes that tell an answer, no match and a failure apart

![whois-rs looking up example.com](docs/images/example.png)

## Requirements

* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer (edition 2024)
* Outbound access to port 43 and HTTPS

## Installation

Download the `.deb`, `.rpm` or tarball for x86_64 or aarch64 from the
[Releases](https://github.com/rangertaha/whois-rs/releases) page. All of them
hold a static binary, so they install on any distribution release.

```bash
sudo dpkg -i whois-rs_0.1.0-1_amd64.deb      # or _arm64.deb
# or
sudo rpm -i whois-rs-0.1.0-1.x86_64.rpm      # or .aarch64.rpm
```

From crates.io:

```bash
cargo install whois-rs-cli    # installs the command `whois-rs`
```

From source:

```bash
git clone https://github.com/rangertaha/whois-rs
cd whois-rs
cargo build --release
```

## Usage

```
whois-rs [OPTIONS] [OBJECT]...
```

An address, with the RDAP answer from ARIN:

```
$ whois-rs -H 8.8.8.8
Net Range:               8.8.8.0 - 8.8.8.255
CIDR:                    8.8.8.0/24
Net Name:                GOGL
Handle:                  NET-8-8-8-0-2
Parent:                  NET-8-0-0-0-0
Type:                    DIRECT ALLOCATION
IP Version:              v4
Status:                  active
Last Changed:            2023-12-28T17:24:56-05:00
Registration:            2023-12-28T17:24:33-05:00
Whois Server:            whois.arin.net
...
```

The same over port 43, with the servers asked on stderr. For .com the
registry is thin, so its referral to the registrar is followed:

```
$ whois-rs --no-rdap --verbose example.com
Using server whois.verisign-grs.com.
Query string: "domain example.com"
Using server whois.iana.org.
Query string: "example.com"
   Domain Name: EXAMPLE.COM
   Registry Domain ID: 2336799_DOMAIN_COM-VRSN
   Registrar WHOIS Server: whois.iana.org
...
```

JSON, with the RDAP answer as the registry sent it:

```
$ whois-rs --json -H AS15169
{
  "query": "AS15169",
  "kind": "asn",
  "found": true,
  "answers": [
    {
      "protocol": "rdap",
      "server": "https://rdap.arin.net/registry/autnum/15169",
      "status": 200,
      "data": {
        "endAutnum": 15169,
...
```

Whois answers carry `"query"` (the string sent) and `"text"` instead of
`"status"` and `"data"`.

RIPE flags go to the RIR over whois, since RDAP has no way to ask for them:

```
$ whois-rs -r -T inetnum 193.0.6.139
```

A domain that is not registered:

```
$ whois-rs no-such-domain-for-whois-rs-tests.com
No match for "no-such-domain-for-whois-rs-tests.com".
$ echo $?
1
```

The exit status is 0 when an answer was printed, 1 when the registry has no
such object, 2 when a server could not be reached (or no server is known) and
64 for a usage error. `--timeout SECS` (default 15) applies to each server.

A snapshot of IANA's RDAP bootstrap files is built in. `--refresh` downloads
current ones to `$XDG_CACHE_HOME/whois-rs` (default `~/.cache/whois-rs`),
which are used from then on, and forgets the cached TLD whois servers:

```
$ whois-rs --refresh
Saved IANA's RDAP bootstrap files (DNS published 2026-12-02T20:00:03Z) to /home/user/.cache/whois-rs
```

## Compared with whois

This is a clean-room reimplementation, written from RFC 3912, the RDAP RFCs
(9082, 9083, 9224), IANA's published data and the whois man page, not from the
original source. Over port 43 (`--no-rdap`) the output matches
`/usr/bin/whois` (Debian whois 5.6.4) byte for byte in all 8 cases of
`scripts/compare.sh` (a thin-registry domain with and without recursion,
IPv4 and IPv6 at ARIN, an AS number, a RIPE address with and without RIPE
flags, and `-I`), apart from the "Last update of whois database" time and
the name of the RIPE backend that answered. `make compare` and the ignored
test `tests/compare.rs` run them side by side.

| whois | whois-rs |
|---|---|
| `-h HOST`, `--host` | same; asks that server only, without following referrals |
| `-p PORT`, `--port` | same; uses whois, not RDAP |
| `-I` | same |
| `-H` | same, and also hides `%` and `#` comment blocks about terms of use and RDAP notices |
| `--verbose` | same, on stderr, plus the RDAP URLs asked |
| `--no-recursion` | same, for RDAP related links too |
| RIPE flags `-a -b -B -c -d -g -G -i -K -l -L -m -M -q -r -R -s -t -T -v -x` | same: sent to RIPE-like servers, dropped for others; with `-h` sent anyway with a warning |
| `WHOIS_OPTIONS`, `WHOIS_SERVER` | same |
| `/etc/whois.conf` | not read |
| built-in TLD server list | whois.iana.org, asked once per TLD and cached |
| port 43 only | RDAP first, then whois |
| exit status 0 for no match, 1 for usage | 1 for no match, 64 for usage; 2 for network errors in both |

Other differences:

* RDAP answers are printed as `Key: value` text in whois-rs's own layout,
  since RDAP itself is JSON.
* Several words are sent as one query, joined by spaces, as whois does.
* No transcoding to the locale: answers that are not UTF-8 are read as
  Latin-1.

## Documentation

The docs site at https://rangertaha.github.io/whois-rs/ is published by the
Pages workflow when it is run by hand. `whois-rs --help` and the man page
in the packages list every option. See also
[CONTRIBUTING.md](CONTRIBUTING.md) and the [CHANGELOG](CHANGELOG.md).

## TODO

* Read `/etc/whois.conf`
* Fall back to the registrar's port 43 server when its RDAP service fails
* RDAP searches (`domains?name=`, `entities?fn=`) and entity lookups by handle
* Refresh the bootstrap cache on its own when it gets old
* Transcode answers from servers known to use other encodings
