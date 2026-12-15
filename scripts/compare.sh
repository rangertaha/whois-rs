#!/usr/bin/env bash
# Black-box comparison with the whois client installed as /usr/bin/whois.
# Runs both on the same queries over port 43 and diffs the output, leaving
# out the "Last update of whois database" line, which changes every second,
# and the name of the RIPE backend that served the query.
# Every case asks real servers, so there is a pause between runs.
set -u

RS="${RS_BIN:-./target/release/whois-rs}"
ORIG="${ORIG_BIN:-/usr/bin/whois}"
PAUSE="${PAUSE:-2}"

if [ ! -x "$ORIG" ]; then
    echo "original whois not found, skipping comparison"
    exit 0
fi
if [ ! -x "$RS" ]; then
    echo "build the release binary first: cargo build --release"
    exit 1
fi

pass=0
diffs=0

normalize() {
    grep -v -e 'Last update of whois database' -e 'This query was served by' | sed 's/[[:space:]]*$//'
}

run_case() {
    local label="$1"
    shift
    local a b
    a="$("$ORIG" "$@" 2>/dev/null | normalize)"
    sleep "$PAUSE"
    b="$("$RS" --no-rdap "$@" 2>/dev/null | normalize)"
    sleep "$PAUSE"
    if [ "$a" = "$b" ]; then
        echo "ok    $label"
        pass=$((pass + 1))
    else
        echo "DIFF  $label"
        diff <(printf '%s\n' "$a") <(printf '%s\n' "$b") | head -8
        diffs=$((diffs + 1))
    fi
}

run_case "domain, thin registry and referral" example.com
run_case "domain, no recursion" --no-recursion example.com
run_case "IPv4 address (ARIN)" 8.8.8.8
run_case "IPv6 address (ARIN)" 2001:4860:4860::8888
run_case "AS number (ARIN)" AS15169
run_case "IPv4 address (RIPE)" 193.0.6.139
run_case "RIPE flags" -r -T inetnum 193.0.6.139
run_case "-I via IANA" -I 193.0.6.139

echo
echo "matched: $pass  differing: $diffs"
echo
echo "Known intentional differences (not run above):"
echo "  - without --no-rdap, whois-rs asks RDAP first and prints its own layout"
echo "  - -H also hides comment blocks about terms of use (ARIN, RIPE headers)"
echo "  - exit status 1 for no match, 64 for usage errors"
