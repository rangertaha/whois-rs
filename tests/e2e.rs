//! The built binary against local whois and RDAP servers.

mod common;

use std::time::{Duration, Instant};

use assert_cmd::Command;
use common::{Cache, HttpMock, WhoisMock, fixture};
use predicates::prelude::*;
use serde_json::Value;

fn cmd(cache: &Cache) -> Command {
    let mut c = Command::cargo_bin("whois-rs").unwrap();
    c.env("XDG_CACHE_HOME", &cache.root)
        .env_remove("WHOIS_OPTIONS")
        .env_remove("WHOIS_SERVER")
        .timeout(Duration::from_secs(20));
    c
}

fn domain_json(name: &str) -> String {
    fixture("rdap/example.com.json").replace("EXAMPLE.COM", name)
}

#[test]
fn rdap_domain() {
    let http = HttpMock::start(&[("/domain/example.test", 200, &domain_json("EXAMPLE.TEST"))]);
    let cache = Cache::new("rdap-domain", Some(&http.base()), None);
    cmd(&cache)
        .arg("Example.Test")
        .assert()
        .success()
        .stdout(predicate::str::is_match(r"Domain Name: +EXAMPLE\.TEST\n").unwrap())
        .stdout(predicate::str::contains("Terms of Service"));
    cmd(&cache)
        .args(["-H", "example.test"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Terms of Service").not());
}

#[test]
fn rdap_no_match_exits_1() {
    let http = HttpMock::start(&[]);
    let cache = Cache::new("rdap-404", Some(&http.base()), None);
    cmd(&cache)
        .arg("nope.test")
        .assert()
        .code(1)
        .stdout("No match for \"nope.test\".\n");
}

#[test]
fn rdap_addresses_and_as_numbers() {
    let ip = fixture("rdap/8.8.8.8.json");
    let asn = fixture("rdap/as15169.json");
    let http = HttpMock::start(&[
        ("/ip/192.0.2.1", 200, &ip),
        ("/ip/192.0.2.0/24", 200, &ip),
        ("/autnum/64500", 200, &asn),
    ]);
    let cache = Cache::new("rdap-ip", Some(&http.base()), None);
    cmd(&cache)
        .arg("192.0.2.1")
        .assert()
        .success()
        .stdout(predicate::str::contains("Net Range:"));
    cmd(&cache)
        .arg("192.0.2.0/24")
        .assert()
        .success()
        .stdout(predicate::str::contains("CIDR:"));
    cmd(&cache)
        .arg("as64500")
        .assert()
        .success()
        .stdout(predicate::str::contains("AS Number:"));
    assert_eq!(
        http.paths(),
        ["/ip/192.0.2.1", "/ip/192.0.2.0/24", "/autnum/64500"]
    );
}

#[test]
fn json_output() {
    let http = HttpMock::start(&[("/domain/example.test", 200, &domain_json("EXAMPLE.TEST"))]);
    let cache = Cache::new("json", Some(&http.base()), None);
    let out = cmd(&cache)
        .args(["--json", "example.test"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["query"], "example.test");
    assert_eq!(v["kind"], "domain");
    assert_eq!(v["found"], true);
    assert_eq!(v["answers"][0]["protocol"], "rdap");
    assert_eq!(
        v["answers"][0]["server"],
        format!("{}domain/example.test", http.base())
    );
    assert_eq!(v["answers"][0]["data"]["ldhName"], "EXAMPLE.TEST");
}

#[test]
fn rdap_failure_falls_back_to_whois_and_follows_the_referral() {
    let registrar = WhoisMock::start(|q| format!("Registrar answer for {q}\n"));
    let rport = registrar.port;
    let registry = WhoisMock::start(move |q| {
        format!(
            "Domain Name: {q}\nRegistrar WHOIS Server: 127.0.0.1:{rport}\n\nTERMS OF USE: none.\n"
        )
    });
    let http = HttpMock::start(&[("/domain/example.test", 503, "")]);
    let cache = Cache::new("fallback", Some(&http.base()), Some(registry.port));
    cmd(&cache)
        .args(["--verbose", "example.test"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Domain Name: example.test"))
        .stdout(predicate::str::contains("TERMS OF USE"))
        .stdout(predicate::str::contains(
            "Registrar answer for example.test",
        ))
        .stderr(predicate::str::contains("RDAP failed"))
        .stderr(predicate::str::contains(format!(
            "Using server 127.0.0.1:{rport}."
        )));
    assert_eq!(registry.queries(), ["example.test"]);
    assert_eq!(registrar.queries(), ["example.test"]);

    cmd(&cache)
        .args(["--no-rdap", "--no-recursion", "-H", "example.test"])
        .assert()
        .success()
        .stdout(predicate::str::contains("TERMS OF USE").not())
        .stdout(predicate::str::contains("Registrar answer").not());
    assert_eq!(registrar.queries().len(), 1);
    assert_eq!(http.paths().len(), 1);
}

#[test]
fn whois_no_match_exits_1() {
    let registry = WhoisMock::start(|q| format!("No match for \"{}\".\n", q.to_uppercase()));
    let cache = Cache::new("whois-404", None, Some(registry.port));
    cmd(&cache)
        .arg("nope.test")
        .assert()
        .code(1)
        .stdout("No match for \"NOPE.TEST\".\n");
}

#[test]
fn host_and_port_with_ripe_flags() {
    let server =
        WhoisMock::start(|q| format!("you asked: {q}\nReferralServer: whois://127.0.0.1:1\n"));
    let cache = Cache::new("host", None, None);
    cmd(&cache)
        .args([
            "-h",
            "127.0.0.1",
            "-p",
            &server.port.to_string(),
            "-B",
            "-T",
            "inetnum",
            "192.0.2.1",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "you asked: -B -T inetnum 192.0.2.1",
        ))
        .stderr(predicate::str::contains(
            "RIPE flags used with a traditional server",
        ));
    // Words after -- are sent as they are, joined by spaces.
    cmd(&cache)
        .args([
            "-h",
            "127.0.0.1",
            "-p",
            &server.port.to_string(),
            "--",
            "-V",
            "x",
            "y",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("you asked: -V x y"));
    assert_eq!(server.queries().len(), 2);
}

#[test]
fn environment_options_and_server() {
    let server = WhoisMock::start(|q| format!("handle: {q}\n"));
    let cache = Cache::new("env", None, None);
    cmd(&cache)
        .env("WHOIS_SERVER", format!("127.0.0.1:{}", server.port))
        .env("WHOIS_OPTIONS", "--verbose")
        .arg("SOME-HANDLE")
        .assert()
        .success()
        .stdout("handle: SOME-HANDLE\n")
        .stderr(predicate::str::contains("Query string: \"SOME-HANDLE\""));
}

#[test]
fn rdap_only() {
    let cache = Cache::new("rdap-only", None, None);
    cmd(&cache)
        .args(["--rdap", "example.test"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "no RDAP service is known for example.test",
        ));
}

#[test]
fn unreachable_server_exits_2() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let cache = Cache::new("refused", None, None);
    cmd(&cache)
        .args(["-h", "127.0.0.1", "-p", &port.to_string(), "x"])
        .assert()
        .code(2)
        .stderr(predicate::str::starts_with(format!(
            "whois-rs: 127.0.0.1:{port}: "
        )));
}

#[test]
fn timeout() {
    let port = WhoisMock::silent(10);
    let cache = Cache::new("timeout", None, None);
    let start = Instant::now();
    cmd(&cache)
        .args([
            "--timeout",
            "1",
            "-h",
            "127.0.0.1",
            "-p",
            &port.to_string(),
            "x",
        ])
        .assert()
        .code(2);
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
fn usage_errors_exit_64() {
    let cache = Cache::new("usage", None, None);
    cmd(&cache)
        .assert()
        .code(64)
        .stderr(predicate::str::contains("no object"));
    cmd(&cache).arg("-Z").assert().code(64);
    cmd(&cache)
        .args(["--rdap", "--no-rdap", "x"])
        .assert()
        .code(64);
    cmd(&cache).args(["--timeout", "0", "x"]).assert().code(64);
}

#[test]
fn help_version_man_and_completions() {
    let cache = Cache::new("meta", None, None);
    cmd(&cache)
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("-h, --host <HOST>"))
        .stdout(predicate::str::contains("Exit status:"));
    cmd(&cache)
        .arg("--version")
        .assert()
        .success()
        .stdout(format!("whois-rs {}\n", env!("CARGO_PKG_VERSION")));
    cmd(&cache)
        .arg("--man")
        .assert()
        .success()
        .stdout(predicate::str::contains(".TH whois-rs 1"))
        .stdout(predicate::str::contains(".SH EXIT STATUS"))
        .stdout(predicate::str::contains("\\-\\-no\\-recursion"))
        .stdout(predicate::str::contains("completions").not());
    for shell in ["bash", "zsh", "fish"] {
        cmd(&cache)
            .args(["--completions", shell])
            .assert()
            .success()
            .stdout(predicate::str::contains("whois-rs"));
    }
    cmd(&cache).args(["--man", "x"]).assert().code(64);
}

#[test]
fn refresh_needs_a_cache_directory() {
    let cache = Cache::new("refresh", None, None);
    cmd(&cache)
        .env("XDG_CACHE_HOME", "")
        .env("HOME", "")
        .arg("--refresh")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("no cache directory"));
}

#[test]
fn closed_stdout_is_not_an_error() {
    let http = HttpMock::start(&[("/domain/example.test", 200, &domain_json("EXAMPLE.TEST"))]);
    let cache = Cache::new("pipe", Some(&http.base()), None);
    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("whois-rs"))
        .env("XDG_CACHE_HOME", &cache.root)
        .arg("example.test")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let status = child.wait().unwrap();
    assert!(status.code().is_some());
}
