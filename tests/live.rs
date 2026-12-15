//! Lookups against the real registries. Ignored by default; run them now
//! and then, not in a loop:
//!
//!     cargo test --test live -- --ignored --test-threads 1

use std::thread;
use std::time::Duration;

use assert_cmd::Command;
use predicates::prelude::*;

fn whois_rs() -> Command {
    // A pause between tests, to go easy on the servers.
    thread::sleep(Duration::from_secs(2));
    let mut c = Command::cargo_bin("whois-rs").unwrap();
    c.env_remove("WHOIS_OPTIONS")
        .env_remove("WHOIS_SERVER")
        .timeout(Duration::from_secs(60));
    c
}

#[test]
#[ignore = "network"]
fn domain_over_rdap() {
    whois_rs()
        .args(["--rdap", "example.com"])
        .assert()
        .success()
        .stdout(predicate::str::contains("EXAMPLE.COM"))
        .stdout(predicate::str::contains("Registrar IANA ID:"));
}

#[test]
#[ignore = "network"]
fn address_over_rdap() {
    whois_rs()
        .args(["--rdap", "-H", "8.8.8.8"])
        .assert()
        .success()
        .stdout(predicate::str::contains("8.8.8.0 - 8.8.8.255"));
}

#[test]
#[ignore = "network"]
fn as_number_as_json() {
    let out = whois_rs()
        .args(["--json", "--rdap", "AS15169"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["kind"], "asn");
    assert_eq!(v["answers"][0]["data"]["name"], "GOOGLE");
}

#[test]
#[ignore = "network"]
fn domain_over_whois_follows_the_referral() {
    whois_rs()
        .args(["--no-rdap", "--verbose", "example.com"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Domain Name: EXAMPLE.COM"))
        .stderr(predicate::str::contains(
            "Using server whois.verisign-grs.com.",
        ))
        .stderr(predicate::str::contains("Using server whois.iana.org."));
}

#[test]
#[ignore = "network"]
fn missing_domain_exits_1() {
    whois_rs()
        .arg("no-such-domain-for-whois-rs-tests.com")
        .assert()
        .code(1)
        .stdout(predicate::str::contains("No match"));
}
