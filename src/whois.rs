//! The port 43 side: connecting, query strings for particular servers,
//! referrals, legal disclaimers and "no match" answers.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::query::{Kind, Query};

/// The whois port.
pub const PORT: u16 = 43;
/// The rwhois port, used when an rwhois:// referral names none.
pub const RWHOIS_PORT: u16 = 4321;
/// IANA's whois server.
pub const IANA: &str = "whois.iana.org";
/// Answers are cut off after this many bytes.
pub const MAX_RESPONSE: usize = 4 << 20;

/// A whois server and port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Server {
    pub host: String,
    pub port: u16,
}

impl Server {
    pub fn new(host: &str, port: u16) -> Server {
        Server {
            host: host.to_ascii_lowercase(),
            port,
        }
    }

    /// Parses `host`, `host:port` or `[v6]:port`, defaulting to `port`.
    pub fn parse(s: &str, port: u16) -> Option<Server> {
        let s = s.trim().trim_end_matches('/');
        if s.is_empty() {
            return None;
        }
        if let Some(rest) = s.strip_prefix('[') {
            let (host, after) = rest.split_once(']')?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().ok()?,
                None => port,
            };
            return Some(Server::new(host, port));
        }
        match s.rsplit_once(':') {
            Some((host, p)) if !host.contains(':') => Some(Server::new(host, p.parse().ok()?)),
            _ => Some(Server::new(s, port)),
        }
    }
}

impl fmt::Display for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == PORT {
            write!(f, "{host}")
        } else {
            write!(f, "{host}:{}", self.port)
        }
    }
}

/// Sends a query to a whois server and reads the whole answer.
pub trait Connector {
    fn query(&self, server: &Server, query: &str, timeout: Duration) -> io::Result<Vec<u8>>;
}

/// The real thing, over TCP.
#[derive(Debug, Default, Clone, Copy)]
pub struct Tcp;

impl Connector for Tcp {
    fn query(&self, server: &Server, query: &str, timeout: Duration) -> io::Result<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no addresses");
        let addrs = (server.host.as_str(), server.port).to_socket_addrs()?;
        let mut stream = None;
        for addr in addrs {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match TcpStream::connect_timeout(&addr, left) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last = e,
            }
        }
        let mut stream = stream.ok_or(last)?;
        stream.set_write_timeout(Some(timeout))?;
        stream.write_all(format!("{query}\r\n").as_bytes())?;
        let mut out = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
            }
            stream.set_read_timeout(Some(left))?;
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if out.len() >= MAX_RESPONSE {
                        out.truncate(MAX_RESPONSE);
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }
}

/// UTF-8 if it is valid, otherwise Latin-1, which is what most servers that
/// do not send UTF-8 use. Line ends become `\n`.
pub fn decode(bytes: &[u8]) -> String {
    let text = match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    };
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Servers that take RIPE-style query flags.
pub fn is_ripe_like(host: &str) -> bool {
    matches!(
        host,
        "whois.ripe.net"
            | "whois.apnic.net"
            | "whois.afrinic.net"
            | "whois.radb.net"
            | "rr.ntt.net"
            | "whois.rogerstelecom.net"
            | "whois.nic.ir"
            | "whois.ra.net"
    )
}

/// Thin registries that answer more than domains unless asked for a domain.
fn is_verisign(host: &str) -> bool {
    matches!(
        host,
        "whois.verisign-grs.com" | "whois.crsnic.net" | "whois.nsiregistry.net"
    )
}

/// The query string to send to `host`, with the adjustments some servers
/// need. `flags` are RIPE query flags, sent only to servers that take them
/// unless `force_flags` is set (a server given with -h).
pub fn query_string(host: &str, q: &Query, flags: &[String], force_flags: bool) -> String {
    let text = q.text.as_str();
    let mut out = match (host, q.kind) {
        (h, Kind::Domain) if is_verisign(h) => format!("domain {text}"),
        ("whois.arin.net", Kind::Ipv4(_) | Kind::Ipv6(_)) => format!("n + {text}"),
        ("whois.arin.net", Kind::Cidr(ip, _)) => format!("n + {ip}"),
        ("whois.arin.net", Kind::Asn(n)) => format!("a {n}"),
        ("whois.denic.de", Kind::Domain) if flags.is_empty() => format!("-T dn {text}"),
        ("whois.dk-hostmaster.dk", Kind::Domain) if flags.is_empty() => {
            format!("--show-handles {text}")
        }
        ("whois.nic.ad.jp", Kind::Asn(n)) => format!("AS {n}"),
        _ => q.input.clone(),
    };
    // A domain typed in Unicode goes out in its ASCII form everywhere.
    if q.kind == Kind::Domain && out == q.input {
        out = text.to_string();
    }
    if matches!(host, "whois.nic.ad.jp" | "whois.jprs.jp") && !japanese_locale() {
        out.push_str("/e");
    }
    if !flags.is_empty() && (force_flags || is_ripe_like(host)) {
        out = format!("{} {out}", flags.join(" "));
    }
    out.trim().to_string()
}

fn japanese_locale() -> bool {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .find(|v| !v.is_empty())
        .is_some_and(|v| v.starts_with("ja"))
}

/// The `key: value` value of a line, if the key matches (case-insensitive).
fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let line = line.trim_start();
    let (k, v) = line.split_once(':')?;
    k.trim().eq_ignore_ascii_case(key).then(|| v.trim())
}

/// The server a whois answer refers to, if any: IANA's `refer:`, a thin
/// registry's `Registrar WHOIS Server:` or ARIN's `ReferralServer:`.
pub fn referral(text: &str) -> Option<Server> {
    for line in text.lines() {
        if let Some(v) = field(line, "refer") {
            return Server::parse(v, PORT);
        }
        if let Some(v) = field(line, "ReferralServer") {
            if let Some(rest) = v.strip_prefix("whois://") {
                return Server::parse(rest, PORT);
            }
            if let Some(rest) = v.strip_prefix("rwhois://") {
                return Server::parse(rest, RWHOIS_PORT);
            }
            continue;
        }
        for key in ["Registrar WHOIS Server", "Whois Server"] {
            if let Some(v) = field(line, key) {
                let v = v
                    .trim_start_matches("http://")
                    .trim_start_matches("https://")
                    .trim_start_matches("whois://");
                let host = v.split('/').next().unwrap_or("");
                if !host.is_empty() && !host.contains(' ') {
                    return Server::parse(host, PORT);
                }
            }
        }
    }
    None
}

/// The `whois:` server in IANA's record for a TLD.
pub fn iana_tld_server(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| field(l, "whois"))
        .filter(|v| !v.is_empty())
        .map(str::to_ascii_lowercase)
}

/// Lines that start the legal text at the end of many registry answers.
/// Everything from such a line on is dropped by -H.
const DISCLAIMER_STARTS: [&str; 9] = [
    "terms of use:",
    "notice: the expiration date displayed",
    "the data in this whois database is provided",
    "the whois information is provided",
    "by submitting a whois query, you agree",
    "access to .",
    "this whois information is provided",
    "the registrar of record identified in this output",
    "for more information on whois status codes",
];

/// Drops legal disclaimers: the terms of use at the end of registry and
/// registrar answers, and comment blocks (lines starting with `%` or `#`)
/// about terms of use.
pub fn hide_disclaimers(text: &str) -> String {
    let comment = |l: &str| {
        let t = l.trim_start();
        t.starts_with('%') || t.starts_with('#')
    };
    let lines: Vec<&str> = text.lines().collect();
    let end = lines
        .iter()
        .position(|l| {
            let l = l.trim().to_ascii_lowercase();
            !comment(&l) && DISCLAIMER_STARTS.iter().any(|s| l.starts_with(s))
        })
        .unwrap_or(lines.len());
    let lines = &lines[..end];

    let mut out: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if comment(lines[i]) {
            let start = i;
            while i < lines.len() && comment(lines[i]) {
                i += 1;
            }
            let block = lines[start..i].join("\n").to_ascii_lowercase();
            if !(block.contains("terms of use")
                || block.contains("terms and conditions")
                || block.contains("copyright"))
            {
                out.extend(&lines[start..i]);
            }
        } else {
            out.push(lines[i]);
            i += 1;
        }
    }
    // Squeeze the blank lines left behind.
    let mut squeezed: Vec<&str> = Vec::new();
    for l in out {
        if l.trim().is_empty() && squeezed.last().is_none_or(|p| p.trim().is_empty()) {
            continue;
        }
        squeezed.push(l);
    }
    while squeezed.last().is_some_and(|l| l.trim().is_empty()) {
        squeezed.pop();
    }
    let mut s = squeezed.join("\n");
    s.push('\n');
    s
}

/// Answers that say the object does not exist.
const NO_MATCH: [&str; 12] = [
    "no match",
    "not found",
    "no entries found",
    "no data found",
    "no matching record",
    "domain not found",
    "no object found",
    "object does not exist",
    "the queried object does not exist",
    "error:101: no entries found",
    "no information available",
    "status: free",
];

/// Whether an answer says there is no such object.
pub fn is_no_match(text: &str) -> bool {
    let body = text.lines().filter(|l| !l.trim().is_empty()).count();
    text.lines().any(|l| {
        let l = l
            .trim()
            .trim_start_matches(['%', '#', '>', ' '])
            .to_ascii_lowercase();
        NO_MATCH.iter().any(|m| l.starts_with(m))
    }) || body == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn server_parsing() {
        assert_eq!(
            Server::parse("whois.ripe.net", 43),
            Some(Server::new("whois.ripe.net", 43))
        );
        assert_eq!(
            Server::parse("Host.Example:4321", 43),
            Some(Server::new("host.example", 4321))
        );
        assert_eq!(
            Server::parse("[::1]:4343", 43),
            Some(Server::new("::1", 4343))
        );
        assert_eq!(Server::parse("[::1]", 43), Some(Server::new("::1", 43)));
        assert_eq!(Server::parse("::1", 43), Some(Server::new("::1", 43)));
        assert_eq!(Server::parse("host:x", 43), None);
        assert_eq!(Server::parse("[::1", 43), None);
        assert_eq!(Server::parse(" ", 43), None);
        assert_eq!(Server::new("a.b", 43).to_string(), "a.b");
        assert_eq!(Server::new("a.b", 4321).to_string(), "a.b:4321");
        assert_eq!(Server::new("::1", 43).to_string(), "[::1]");
    }

    #[test]
    fn query_strings() {
        let q = |s| Query::parse(s);
        let none: Vec<String> = vec![];
        assert_eq!(
            query_string("whois.verisign-grs.com", &q("example.com"), &none, false),
            "domain example.com"
        );
        assert_eq!(
            query_string("whois.arin.net", &q("8.8.8.8"), &none, false),
            "n + 8.8.8.8"
        );
        assert_eq!(
            query_string("whois.arin.net", &q("8.8.8.0/24"), &none, false),
            "n + 8.8.8.0"
        );
        assert_eq!(
            query_string("whois.arin.net", &q("AS15169"), &none, false),
            "a 15169"
        );
        assert_eq!(
            query_string("whois.arin.net", &q("GOGL"), &none, false),
            "GOGL"
        );
        assert_eq!(
            query_string("whois.denic.de", &q("example.de"), &none, false),
            "-T dn example.de"
        );
        assert_eq!(
            query_string("whois.dk-hostmaster.dk", &q("example.dk"), &none, false),
            "--show-handles example.dk"
        );
        assert_eq!(
            query_string("whois.iana.org", &q("bücher.de"), &none, false),
            "xn--bcher-kva.de"
        );
        assert_eq!(
            query_string("whois.ripe.net", &q("AS3333"), &none, false),
            "AS3333"
        );
    }

    #[test]
    fn ripe_flags_only_for_ripe_like_servers() {
        let flags = vec!["-B".to_string(), "-T".to_string(), "inetnum".to_string()];
        let q = Query::parse("193.0.6.139");
        assert_eq!(
            query_string("whois.ripe.net", &q, &flags, false),
            "-B -T inetnum 193.0.6.139"
        );
        assert_eq!(
            query_string("whois.arin.net", &q, &flags, false),
            "n + 193.0.6.139"
        );
        assert_eq!(
            query_string("127.0.0.1", &q, &flags, true),
            "-B -T inetnum 193.0.6.139"
        );
        let de = Query::parse("example.de");
        assert_eq!(
            query_string("whois.denic.de", &de, &flags, false),
            "example.de"
        );
        let tmpl = Query::parse("");
        assert_eq!(
            query_string(
                "whois.ripe.net",
                &tmpl,
                &["-q".into(), "version".into()],
                false
            ),
            "-q version"
        );
    }

    #[test]
    fn decoding() {
        assert_eq!(decode(b"a\r\nb\rc"), "a\nb\nc");
        assert_eq!(decode("é".as_bytes()), "é");
        assert_eq!(decode(b"caf\xe9"), "café");
    }

    #[test]
    fn referrals() {
        let iana = include_str!("../tests/fixtures/whois/iana-example.com.txt");
        assert_eq!(referral(iana), None);
        let iana_ip = include_str!("../tests/fixtures/whois/iana-193.0.6.139.txt");
        assert_eq!(referral(iana_ip), Some(Server::new("whois.ripe.net", 43)));
        let vrsn = include_str!("../tests/fixtures/whois/verisign-example.com.txt");
        assert_eq!(referral(vrsn), Some(Server::new("whois.iana.org", 43)));
        assert_eq!(
            referral("ReferralServer: whois://whois.ripe.net\n"),
            Some(Server::new("whois.ripe.net", 43))
        );
        assert_eq!(
            referral("ReferralServer: rwhois://rwhois.example.net:4321\n"),
            Some(Server::new("rwhois.example.net", 4321))
        );
        assert_eq!(
            referral("ReferralServer: rwhois://rwhois.example.net\n"),
            Some(Server::new("rwhois.example.net", 4321))
        );
        assert_eq!(referral("ReferralServer: https://x.example/\n"), None);
        assert_eq!(
            referral("Registrar WHOIS Server: http://whois.markmonitor.com/\n"),
            Some(Server::new("whois.markmonitor.com", 43))
        );
        assert_eq!(referral("   Registrar WHOIS Server: \n"), None);
        assert_eq!(
            referral("Whois Server: whois.example.net\n"),
            Some(Server::new("whois.example.net", 43))
        );
        assert_eq!(referral("nothing here\n"), None);
    }

    #[test]
    fn iana_tld_record() {
        let com = include_str!("../tests/fixtures/whois/iana-com.txt");
        assert_eq!(
            iana_tld_server(com).as_deref(),
            Some("whois.verisign-grs.com")
        );
        assert_eq!(iana_tld_server("whois:\n"), None);
    }

    #[test]
    fn hides_verisign_terms() {
        let vrsn = include_str!("../tests/fixtures/whois/verisign-example.com.txt");
        let hidden = hide_disclaimers(vrsn);
        assert!(hidden.contains("Domain Name: EXAMPLE.COM"));
        assert!(hidden.contains(">>> Last update of whois database"));
        assert!(!hidden.contains("TERMS OF USE"));
        assert!(!hidden.contains("NOTICE: The expiration date"));
        assert!(!hidden.contains("For more information on Whois status codes"));
        assert!(hidden.ends_with("<<<\n"));
    }

    #[test]
    fn hides_comment_block_terms() {
        let arin = include_str!("../tests/fixtures/whois/arin-8.8.8.8.txt");
        let hidden = hide_disclaimers(arin);
        assert!(!hidden.contains("Terms of Use"));
        assert!(hidden.starts_with("NetRange:"));
        assert!(hidden.contains("OrgAbuseEmail:"));
        let ripe = include_str!("../tests/fixtures/whois/ripe-193.0.6.139.txt");
        let hidden = hide_disclaimers(ripe);
        assert!(!hidden.contains("Terms and Conditions"));
        assert!(hidden.contains("% Information related to"));
        assert!(hidden.contains("netname:        RIPE-NCC"));
    }

    #[test]
    fn hides_a_leading_terms_block_only() {
        let denic = include_str!("../tests/fixtures/whois/denic-denic.de.txt");
        let hidden = hide_disclaimers(denic);
        assert!(hidden.starts_with("Domain: denic.de\n"), "{hidden}");
        assert!(hidden.contains("Status: connect"));
        assert!(!hidden.contains("Terms and Conditions"));
    }

    #[test]
    fn no_match() {
        assert!(is_no_match(
            "No match for \"NOPE.COM\".\n>>> Last update <<<\n"
        ));
        assert!(is_no_match("%ERROR:101: no entries found\n"));
        assert!(is_no_match(
            "% No entries found for the selected source(s).\n"
        ));
        assert!(is_no_match("\n\n"));
        assert!(!is_no_match(include_str!(
            "../tests/fixtures/whois/arin-8.8.8.8.txt"
        )));
        assert!(!is_no_match(include_str!(
            "../tests/fixtures/whois/verisign-example.com.txt"
        )));
    }

    #[test]
    fn tcp_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 256];
            let n = s.read(&mut buf).unwrap();
            let got = String::from_utf8_lossy(&buf[..n]).to_string();
            s.write_all(format!("you sent: {}", got.trim_end()).as_bytes())
                .unwrap();
            got
        });
        let out = Tcp
            .query(
                &Server::new("127.0.0.1", port),
                "hello",
                Duration::from_secs(5),
            )
            .unwrap();
        assert_eq!(out, b"you sent: hello");
        assert_eq!(h.join().unwrap(), "hello\r\n");
    }

    #[test]
    fn tcp_errors() {
        // Bind and drop to get a port nothing listens on.
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        assert!(
            Tcp.query(&Server::new("127.0.0.1", port), "x", Duration::from_secs(2))
                .is_err()
        );

        // A server that never answers runs into the timeout.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(600));
            drop(s);
        });
        let e = Tcp
            .query(
                &Server::new("127.0.0.1", port),
                "x",
                Duration::from_millis(200),
            )
            .unwrap_err();
        assert!(matches!(
            e.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        h.join().unwrap();
    }
}
