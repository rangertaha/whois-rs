//! Side by side with the whois client installed as /usr/bin/whois, over
//! port 43. Ignored by default, since it asks the real servers:
//!
//!     cargo test --test compare -- --ignored --test-threads 1

use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

const ORIGINAL: &str = "/usr/bin/whois";

/// Output without the lines that change from one second to the next.
fn normalize(out: &[u8]) -> String {
    String::from_utf8_lossy(out)
        .lines()
        .filter(|l| {
            !l.contains("Last update of whois database") && !l.contains("This query was served by")
        })
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

fn compare(args: &[&str]) {
    if !Path::new(ORIGINAL).exists() {
        eprintln!("{ORIGINAL} not found, skipping");
        return;
    }
    let ours = Command::new(assert_cmd::cargo::cargo_bin("whois-rs"))
        .arg("--no-rdap")
        .args(args)
        .env_remove("WHOIS_OPTIONS")
        .output()
        .unwrap();
    thread::sleep(Duration::from_secs(2));
    let theirs = Command::new(ORIGINAL).args(args).output().unwrap();
    thread::sleep(Duration::from_secs(2));
    assert!(ours.status.success(), "whois-rs {args:?} failed");
    assert_eq!(ours.status.code(), theirs.status.code(), "{args:?}");
    assert_eq!(
        normalize(&ours.stdout),
        normalize(&theirs.stdout),
        "{args:?}"
    );
}

#[test]
#[ignore = "network"]
fn same_answer_for_a_domain() {
    compare(&["example.com"]);
}

#[test]
#[ignore = "network"]
fn same_answer_for_an_address() {
    compare(&["8.8.8.8"]);
}

#[test]
#[ignore = "network"]
fn same_answer_for_an_as_number() {
    compare(&["AS15169"]);
}
