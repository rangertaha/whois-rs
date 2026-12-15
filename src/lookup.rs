//! Putting it together: pick a service for a query, ask it, follow
//! referrals, and collect the answers.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

use crate::bootstrap::Bootstrap;
use crate::query::{Kind, Query};
use crate::rdap::{self, HttpGet};
use crate::whois::{self, Connector, IANA, PORT, Server};

/// Which protocols to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// RDAP where the bootstrap files know a service, whois otherwise or
    /// when RDAP fails.
    #[default]
    Auto,
    /// RDAP only.
    Rdap,
    /// Port 43 whois only.
    Whois,
}

/// Settings for a lookup, mostly from the command line.
#[derive(Debug, Clone)]
pub struct Options {
    /// Ask this whois server only (-h).
    pub host: Option<String>,
    /// Port for the first whois server (-p).
    pub port: Option<u16>,
    /// Start at whois.iana.org (-I).
    pub iana: bool,
    /// Hide legal disclaimers and RDAP notices (-H).
    pub hide: bool,
    /// Follow referrals from registries to registrars.
    pub recursion: bool,
    pub mode: Mode,
    /// RIPE query flags, already split into words.
    pub flags: Vec<String>,
    pub timeout: Duration,
    /// Server for queries that are not a domain, address or AS number.
    pub default_server: String,
    /// Most servers asked in one whois chain.
    pub max_hops: usize,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            host: None,
            port: None,
            iana: false,
            hide: false,
            recursion: true,
            mode: Mode::Auto,
            flags: Vec::new(),
            timeout: Duration::from_secs(15),
            default_server: "whois.arin.net".to_string(),
            max_hops: 4,
        }
    }
}

/// One server's answer.
#[derive(Debug, Clone, Serialize)]
pub struct Answer {
    /// `rdap` or `whois`.
    pub protocol: &'static str,
    /// RDAP URL or whois `host[:port]`.
    pub server: String,
    /// The whois query string sent; absent for RDAP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// HTTP status, for RDAP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The RDAP answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    /// The whois answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// What gets printed in text mode.
    #[serde(skip)]
    pub rendered: String,
}

/// Everything found for a query.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub query: String,
    pub kind: &'static str,
    /// False when the registry says there is no such object.
    pub found: bool,
    pub answers: Vec<Answer>,
}

impl Report {
    /// The answers as text, one after the other. Whois answers are joined
    /// as they come, as whois does; RDAP answers get a blank line between.
    pub fn text(&self) -> String {
        let mut out = String::new();
        for (i, a) in self.answers.iter().enumerate() {
            if i > 0 && a.protocol == "rdap" {
                out.push('\n');
            }
            out.push_str(&a.rendered);
        }
        out
    }
}

/// Why a lookup failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A server could not be reached or gave a broken answer.
    Network(String),
    /// No server is known for the query.
    NoServer(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Network(m) | Error::NoServer(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

/// Whois servers of a few TLDs whose registries have not moved in years.
/// Others are asked of whois.iana.org once and cached.
fn known_tld_server(tld: &str) -> Option<&'static str> {
    Some(match tld {
        "com" | "net" => "whois.verisign-grs.com",
        "org" => "whois.publicinterestregistry.org",
        "edu" => "whois.educause.edu",
        "gov" => "whois.dotgov.gov",
        "int" | "arpa" => IANA,
        _ => return None,
    })
}

/// The RIR whois server that goes with an RIR's RDAP service.
pub fn rir_whois(rdap_base: &str) -> Option<&'static str> {
    let host = rdap_base
        .split("://")
        .nth(1)?
        .split('/')
        .next()?
        .to_ascii_lowercase();
    let rir = ["arin", "ripe", "apnic", "lacnic", "afrinic"]
        .into_iter()
        .find(|r| host.ends_with(&format!("{r}.net")))?;
    Some(match rir {
        "arin" => "whois.arin.net",
        "ripe" => "whois.ripe.net",
        "apnic" => "whois.apnic.net",
        "lacnic" => "whois.lacnic.net",
        _ => "whois.afrinic.net",
    })
}

/// TLD to whois server, learned from IANA and kept in a file, one
/// `tld server` pair per line.
#[derive(Debug, Default)]
pub struct TldCache {
    path: Option<PathBuf>,
    map: Option<HashMap<String, String>>,
}

impl TldCache {
    pub fn new(path: Option<PathBuf>) -> TldCache {
        TldCache { path, map: None }
    }

    fn map(&mut self) -> &mut HashMap<String, String> {
        let path = self.path.clone();
        self.map.get_or_insert_with(|| {
            path.and_then(|p| fs::read_to_string(p).ok())
                .unwrap_or_default()
                .lines()
                .filter_map(|l| {
                    let mut w = l.split_whitespace();
                    Some((w.next()?.to_string(), w.next()?.to_string()))
                })
                .collect()
        })
    }

    pub fn get(&mut self, tld: &str) -> Option<String> {
        self.map().get(tld).cloned()
    }

    pub fn put(&mut self, tld: &str, server: &str) {
        self.map().insert(tld.to_string(), server.to_string());
        let Some(path) = &self.path else { return };
        if let Some(dir) = path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{tld} {server}");
        }
    }
}

/// A lookup with its settings, data and the means to reach servers.
pub struct Lookup<'a> {
    pub opts: Options,
    pub bootstrap: &'a Bootstrap,
    pub tlds: TldCache,
    pub conn: &'a dyn Connector,
    pub http: &'a dyn HttpGet,
    /// Where --verbose notes go.
    pub log: &'a mut dyn Write,
}

impl Lookup<'_> {
    fn note(&mut self, msg: &str) {
        let _ = writeln!(self.log, "{msg}");
    }

    /// Looks up `input`.
    pub fn run(&mut self, input: &str) -> Result<Report, Error> {
        let q = Query::parse(input);
        if let Some(host) = self.opts.host.clone() {
            let port = self.opts.port.unwrap_or(PORT);
            let server = Server::parse(&host, port)
                .ok_or_else(|| Error::NoServer(format!("bad host: {host}")))?;
            if !self.opts.flags.is_empty() && !whois::is_ripe_like(&server.host) {
                eprintln!("Warning: RIPE flags used with a traditional server.");
            }
            return self.chain(&q, server, false, true);
        }
        if self.opts.iana {
            let server = Server::new(IANA, self.opts.port.unwrap_or(PORT));
            return self.chain(&q, server, true, false);
        }

        let whois_only = self.opts.mode == Mode::Whois
            || !self.opts.flags.is_empty()
            || self.opts.port.is_some();
        if !whois_only {
            match self.rdap_base(&q) {
                Some(base) => match self.rdap(&q, &base) {
                    Ok(report) => return Ok(report),
                    Err(e) if self.opts.mode == Mode::Rdap => return Err(e),
                    Err(e) => self.note(&format!("RDAP failed ({e}), falling back to whois.")),
                },
                None if self.opts.mode == Mode::Rdap => {
                    return Err(Error::NoServer(format!(
                        "no RDAP service is known for {}",
                        q.text
                    )));
                }
                None => self.note("No RDAP service known, using whois."),
            }
        }
        let mut server = self.whois_server(&q)?;
        if let Some(p) = self.opts.port {
            server.port = p;
        }
        let recursion = self.opts.recursion;
        self.chain(&q, server, recursion, false)
    }

    /// The RDAP base URL for a query, from the bootstrap files.
    pub fn rdap_base(&self, q: &Query) -> Option<String> {
        let base = match q.kind {
            Kind::Domain => self.bootstrap.domain(&q.text),
            Kind::Ipv4(_) | Kind::Ipv6(_) | Kind::Cidr(..) => {
                self.bootstrap.ip(q.kind.ip().expect("an address"))
            }
            Kind::Asn(n) => self.bootstrap.asn(n),
            Kind::Other => None,
        };
        base.map(str::to_string)
    }

    fn rdap(&mut self, q: &Query, base: &str) -> Result<Report, Error> {
        let url = rdap::object_url(base, q).expect("only called for known kinds");
        let first = self.fetch(&url)?;
        let mut report = Report {
            query: q.text.clone(),
            kind: q.kind.name(),
            found: first.status == Some(200),
            answers: Vec::new(),
        };
        let related = first
            .data
            .as_ref()
            .filter(|_| self.opts.recursion && q.kind == Kind::Domain && report.found)
            .and_then(|d| rdap::related(d, &url));
        report.answers.push(first);
        if let Some(link) = related {
            match self.fetch(&link) {
                Ok(a) if a.status == Some(200) => report.answers.push(a),
                Ok(a) => self.note(&format!(
                    "Registrar RDAP answered HTTP {}.",
                    a.status.unwrap_or(0)
                )),
                Err(e) => self.note(&format!("Registrar RDAP failed: {e}")),
            }
        }
        Ok(report)
    }

    /// One RDAP request. 200 and 404 are answers; anything else is an error.
    fn fetch(&mut self, url: &str) -> Result<Answer, Error> {
        self.note(&format!("Using RDAP URL {url}"));
        let resp = self
            .http
            .get(url, self.opts.timeout)
            .map_err(|e| Error::Network(format!("{url}: {e}")))?;
        match resp.status {
            200 => {
                let mut data: Value = serde_json::from_str(&resp.body)
                    .map_err(|e| Error::Network(format!("{url}: bad RDAP answer: {e}")))?;
                let rendered = rdap::render(&data, self.opts.hide);
                if self.opts.hide
                    && let Some(o) = data.as_object_mut()
                {
                    o.remove("notices");
                }
                Ok(Answer {
                    protocol: "rdap",
                    server: url.to_string(),
                    query: None,
                    status: Some(200),
                    data: Some(data),
                    text: None,
                    rendered,
                })
            }
            404 => {
                let data = serde_json::from_str(&resp.body).ok();
                let name = url.rsplit('/').next().unwrap_or(url);
                Ok(Answer {
                    protocol: "rdap",
                    server: url.to_string(),
                    query: None,
                    status: Some(404),
                    data,
                    text: None,
                    rendered: format!("No match for \"{name}\".\n"),
                })
            }
            n => Err(Error::Network(format!("{url}: HTTP {n}"))),
        }
    }

    /// The whois server to start at for a query.
    pub fn whois_server(&mut self, q: &Query) -> Result<Server, Error> {
        let host = match q.kind {
            Kind::Domain => {
                let tld = q.tld().unwrap_or_default().to_string();
                self.tld_server(&tld)?
            }
            Kind::Ipv4(_) | Kind::Ipv6(_) | Kind::Cidr(..) => {
                let ip: IpAddr = q.kind.ip().expect("an address");
                self.bootstrap
                    .ip(ip)
                    .and_then(rir_whois)
                    .unwrap_or("whois.arin.net")
                    .to_string()
            }
            Kind::Asn(n) => self
                .bootstrap
                .asn(n)
                .and_then(rir_whois)
                .unwrap_or("whois.arin.net")
                .to_string(),
            Kind::Other if q.input.is_empty() || !self.opts.flags.is_empty() => {
                "whois.ripe.net".to_string()
            }
            Kind::Other => self.opts.default_server.clone(),
        };
        Server::parse(&host, PORT).ok_or_else(|| Error::NoServer(format!("bad server: {host}")))
    }

    fn tld_server(&mut self, tld: &str) -> Result<String, Error> {
        if let Some(s) = known_tld_server(tld) {
            return Ok(s.to_string());
        }
        if let Some(s) = self.tlds.get(tld) {
            return Ok(s);
        }
        self.note(&format!("Asking {IANA} for the .{tld} whois server."));
        let bytes = self
            .conn
            .query(&Server::new(IANA, PORT), tld, self.opts.timeout)
            .map_err(|e| Error::Network(format!("{IANA}: {e}")))?;
        let text = whois::decode(&bytes);
        match whois::iana_tld_server(&text) {
            Some(server) => {
                self.tlds.put(tld, &server);
                Ok(server)
            }
            None => Err(Error::NoServer(format!(
                "no whois server is known for .{tld}"
            ))),
        }
    }

    /// Asks `server`, then the servers it refers to while `recursion` is on.
    fn chain(
        &mut self,
        q: &Query,
        mut server: Server,
        recursion: bool,
        force_flags: bool,
    ) -> Result<Report, Error> {
        let mut answers: Vec<Answer> = Vec::new();
        let mut seen = HashSet::new();
        let mut last_text = String::new();
        for hop in 0..self.opts.max_hops.max(1) {
            seen.insert(server.clone());
            let qs = whois::query_string(&server.host, q, &self.opts.flags, force_flags);
            self.note(&format!("Using server {server}."));
            self.note(&format!("Query string: \"{qs}\""));
            let bytes = match self.conn.query(&server, &qs, self.opts.timeout) {
                Ok(b) => b,
                Err(e) if hop == 0 => return Err(Error::Network(format!("{server}: {e}"))),
                Err(e) => {
                    self.note(&format!("{server}: {e}"));
                    break;
                }
            };
            let text = whois::decode(&bytes);
            let next = if recursion {
                whois::referral(&text)
            } else {
                None
            };
            let rendered = if self.opts.hide {
                whois::hide_disclaimers(&text)
            } else {
                text.clone()
            };
            answers.push(Answer {
                protocol: "whois",
                server: server.to_string(),
                query: Some(qs),
                status: None,
                data: None,
                text: Some(rendered.clone()),
                rendered,
            });
            last_text = text;
            match next {
                Some(n) if !seen.contains(&n) => server = n,
                _ => break,
            }
        }
        Ok(Report {
            query: q.text.clone(),
            kind: q.kind.name(),
            found: !whois::is_no_match(&last_text),
            answers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rdap::Response;
    use std::cell::RefCell;
    use std::io;

    /// Canned whois answers by (host, query), recording what was asked.
    #[derive(Default)]
    struct FakeWhois {
        answers: HashMap<(String, String), String>,
        asked: RefCell<Vec<String>>,
    }

    impl FakeWhois {
        fn with(mut self, host: &str, query: &str, answer: &str) -> Self {
            self.answers
                .insert((host.to_string(), query.to_string()), answer.to_string());
            self
        }
    }

    impl Connector for FakeWhois {
        fn query(&self, s: &Server, q: &str, _: Duration) -> io::Result<Vec<u8>> {
            self.asked.borrow_mut().push(format!("{s} {q}"));
            self.answers
                .get(&(s.to_string(), q.to_string()))
                .map(|a| a.as_bytes().to_vec())
                .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
        }
    }

    /// Canned HTTP answers by URL.
    #[derive(Default)]
    struct FakeHttp {
        pages: HashMap<String, (u16, String)>,
        asked: RefCell<Vec<String>>,
    }

    impl FakeHttp {
        fn with(mut self, url: &str, status: u16, body: &str) -> Self {
            self.pages
                .insert(url.to_string(), (status, body.to_string()));
            self
        }
    }

    impl HttpGet for FakeHttp {
        fn get(&self, url: &str, _: Duration) -> Result<Response, String> {
            self.asked.borrow_mut().push(url.to_string());
            self.pages
                .get(url)
                .map(|(status, body)| Response {
                    status: *status,
                    body: body.clone(),
                })
                .ok_or_else(|| "connection refused".to_string())
        }
    }

    fn fixture(path: &str) -> String {
        fs::read_to_string(format!(
            "{}/tests/fixtures/{path}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    fn run(
        opts: Options,
        w: &FakeWhois,
        h: &FakeHttp,
        input: &str,
    ) -> (Result<Report, Error>, String) {
        let boot = Bootstrap::snapshot();
        let mut log = Vec::new();
        let r = {
            let mut l = Lookup {
                opts,
                bootstrap: &boot,
                tlds: TldCache::default(),
                conn: w,
                http: h,
                log: &mut log,
            };
            l.run(input)
        };
        (r, String::from_utf8(log).unwrap())
    }

    const VRSN: &str = "https://rdap.verisign.com/com/v1/domain/";

    #[test]
    fn rdap_domain_follows_the_registrar_link() {
        let h = FakeHttp::default()
            .with(
                &format!("{VRSN}google.com"),
                200,
                &fixture("rdap/google.com.json"),
            )
            .with(
                "https://rdap.markmonitor.com/rdap/domain/GOOGLE.COM",
                200,
                &fixture("rdap/google.com-registrar.json"),
            );
        let (r, log) = run(Options::default(), &FakeWhois::default(), &h, "google.com");
        let r = r.unwrap();
        assert!(r.found);
        assert_eq!(r.kind, "domain");
        assert_eq!(r.answers.len(), 2);
        assert_eq!(
            r.answers[1].server,
            "https://rdap.markmonitor.com/rdap/domain/GOOGLE.COM"
        );
        assert!(r.text().contains("Markmonitor Inc."));
        assert!(log.contains("Using RDAP URL"));

        let opts = Options {
            recursion: false,
            ..Options::default()
        };
        let (r, _) = run(opts, &FakeWhois::default(), &h, "google.com");
        assert_eq!(r.unwrap().answers.len(), 1);
    }

    #[test]
    fn registrar_rdap_failure_keeps_the_registry_answer() {
        let h = FakeHttp::default()
            .with(
                &format!("{VRSN}google.com"),
                200,
                &fixture("rdap/google.com.json"),
            )
            .with(
                "https://rdap.markmonitor.com/rdap/domain/GOOGLE.COM",
                503,
                "",
            );
        let (r, log) = run(Options::default(), &FakeWhois::default(), &h, "google.com");
        assert_eq!(r.unwrap().answers.len(), 1);
        assert!(log.contains("HTTP 503"));

        let h = FakeHttp::default().with(
            &format!("{VRSN}google.com"),
            200,
            &fixture("rdap/google.com.json"),
        );
        let (r, log) = run(Options::default(), &FakeWhois::default(), &h, "google.com");
        assert_eq!(r.unwrap().answers.len(), 1);
        assert!(log.contains("Registrar RDAP failed"));
    }

    #[test]
    fn rdap_404_is_no_match() {
        let h = FakeHttp::default().with(&format!("{VRSN}nope.com"), 404, "");
        let (r, _) = run(Options::default(), &FakeWhois::default(), &h, "nope.com");
        let r = r.unwrap();
        assert!(!r.found);
        assert_eq!(r.text(), "No match for \"nope.com\".\n");
    }

    #[test]
    fn hide_drops_rdap_notices() {
        let h = FakeHttp::default().with(
            &format!("{VRSN}example.com"),
            200,
            &fixture("rdap/example.com.json"),
        );
        let opts = Options {
            hide: true,
            ..Options::default()
        };
        let (r, _) = run(opts, &FakeWhois::default(), &h, "example.com");
        let r = r.unwrap();
        assert!(!r.text().contains("Terms of Service"));
        assert!(r.answers[0].data.as_ref().unwrap().get("notices").is_none());
    }

    #[test]
    fn rdap_failure_falls_back_to_whois_with_referral() {
        let w = FakeWhois::default()
            .with(
                "whois.verisign-grs.com",
                "domain example.com",
                &fixture("whois/verisign-example.com.txt"),
            )
            .with(
                "whois.iana.org",
                "example.com",
                &fixture("whois/iana-example.com.txt"),
            );
        let h = FakeHttp::default().with(&format!("{VRSN}example.com"), 500, "");
        let (r, log) = run(Options::default(), &w, &h, "example.com");
        let r = r.unwrap();
        assert!(r.found);
        assert_eq!(r.answers.len(), 2);
        assert_eq!(r.answers[0].query.as_deref(), Some("domain example.com"));
        assert_eq!(r.answers[1].server, "whois.iana.org");
        assert!(log.contains("RDAP failed"));
        assert!(log.contains("Using server whois.verisign-grs.com."));
        assert!(r.text().contains("TERMS OF USE"));

        let opts = Options {
            hide: true,
            recursion: false,
            ..Options::default()
        };
        let (r, _) = run(opts, &w, &h, "example.com");
        let r = r.unwrap();
        assert_eq!(r.answers.len(), 1);
        assert!(!r.text().contains("TERMS OF USE"));
    }

    #[test]
    fn bad_rdap_json_falls_back() {
        let w = FakeWhois::default().with(
            "whois.verisign-grs.com",
            "domain example.com",
            "Domain Name: EXAMPLE.COM\n",
        );
        let h = FakeHttp::default().with(&format!("{VRSN}example.com"), 200, "{not json");
        let (r, log) = run(Options::default(), &w, &h, "example.com");
        assert!(r.unwrap().found);
        assert!(log.contains("bad RDAP answer"));
    }

    #[test]
    fn rdap_only_does_not_fall_back() {
        let h = FakeHttp::default();
        let opts = Options {
            mode: Mode::Rdap,
            ..Options::default()
        };
        let (r, _) = run(opts.clone(), &FakeWhois::default(), &h, "example.com");
        assert!(matches!(r, Err(Error::Network(_))));
        let (r, _) = run(opts, &FakeWhois::default(), &h, "SOME-HANDLE");
        assert!(matches!(r, Err(Error::NoServer(_))));
    }

    #[test]
    fn whois_only_skips_rdap() {
        let w = FakeWhois::default().with(
            "whois.arin.net",
            "n + 8.8.8.8",
            &fixture("whois/arin-8.8.8.8.txt"),
        );
        let h = FakeHttp::default();
        let opts = Options {
            mode: Mode::Whois,
            ..Options::default()
        };
        let (r, _) = run(opts, &w, &h, "8.8.8.8");
        assert!(r.unwrap().text().contains("NetRange:"));
        assert!(h.asked.borrow().is_empty());
    }

    #[test]
    fn rdap_for_addresses_and_as_numbers() {
        let h = FakeHttp::default()
            .with(
                "https://rdap.arin.net/registry/ip/8.8.8.8",
                200,
                &fixture("rdap/8.8.8.8.json"),
            )
            .with(
                "https://rdap.arin.net/registry/autnum/15169",
                200,
                &fixture("rdap/as15169.json"),
            );
        let (r, _) = run(Options::default(), &FakeWhois::default(), &h, "8.8.8.8");
        let r = r.unwrap();
        assert_eq!(r.kind, "ipv4");
        assert!(r.text().contains("8.8.8.0/24"));
        let (r, _) = run(Options::default(), &FakeWhois::default(), &h, "AS15169");
        assert!(r.unwrap().text().contains("AS15169"));
    }

    #[test]
    fn ripe_flags_go_to_the_rir_over_whois() {
        let w = FakeWhois::default().with(
            "whois.ripe.net",
            "-r -T inetnum 193.0.6.139",
            &fixture("whois/ripe-193.0.6.139.txt"),
        );
        let opts = Options {
            flags: vec!["-r".into(), "-T".into(), "inetnum".into()],
            ..Options::default()
        };
        let (r, _) = run(opts, &w, &FakeHttp::default(), "193.0.6.139");
        assert!(r.unwrap().text().contains("RIPE-NCC"));
    }

    #[test]
    fn server_queries_without_an_object_go_to_ripe() {
        let w = FakeWhois::default().with("whois.ripe.net", "-q version", "% whois-server-1.0\n");
        let opts = Options {
            flags: vec!["-q".into(), "version".into()],
            ..Options::default()
        };
        let (r, _) = run(opts, &w, &FakeHttp::default(), "");
        assert!(r.unwrap().found);
    }

    #[test]
    fn handles_go_to_the_default_server() {
        let w = FakeWhois::default().with("whois.example.net", "HANDLE-1", "handle: HANDLE-1\n");
        let opts = Options {
            default_server: "whois.example.net".into(),
            ..Options::default()
        };
        let (r, log) = run(opts, &w, &FakeHttp::default(), "HANDLE-1");
        assert!(r.unwrap().found);
        assert!(log.contains("No RDAP service known"));
    }

    #[test]
    fn host_option_asks_only_that_server() {
        let w = FakeWhois::default().with(
            "127.0.0.1:4343",
            "-B x.example",
            "ReferralServer: whois://other.example\nok\n",
        );
        let opts = Options {
            host: Some("127.0.0.1".into()),
            port: Some(4343),
            flags: vec!["-B".into()],
            ..Options::default()
        };
        let (r, _) = run(opts, &w, &FakeHttp::default(), "x.example");
        assert_eq!(r.unwrap().answers.len(), 1);
        assert_eq!(w.asked.borrow().len(), 1);

        let opts = Options {
            host: Some("[::1".into()),
            ..Options::default()
        };
        let (r, _) = run(opts, &w, &FakeHttp::default(), "x");
        assert!(matches!(r, Err(Error::NoServer(_))));
    }

    #[test]
    fn iana_option_follows_refer() {
        let w = FakeWhois::default()
            .with(
                "whois.iana.org",
                "193.0.6.139",
                &fixture("whois/iana-193.0.6.139.txt"),
            )
            .with(
                "whois.ripe.net",
                "193.0.6.139",
                &fixture("whois/ripe-193.0.6.139.txt"),
            );
        let opts = Options {
            iana: true,
            ..Options::default()
        };
        let (r, _) = run(opts, &w, &FakeHttp::default(), "193.0.6.139");
        let r = r.unwrap();
        assert_eq!(r.answers.len(), 2);
        assert_eq!(r.answers[1].server, "whois.ripe.net");
    }

    #[test]
    fn tld_servers_come_from_iana_once() {
        let iana = "domain: TEST\n\nwhois:        whois.nic.test\n";
        let w = FakeWhois::default()
            .with("whois.iana.org", "test", iana)
            .with("whois.nic.test", "a.test", "Domain Name: a.test\n")
            .with("whois.nic.test", "b.test", "No match for b.test\n");
        let boot = Bootstrap::snapshot();
        let dir = std::env::temp_dir().join(format!("whois-rs-tld-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cache = dir.join("tld-whois.txt");
        let mut log = Vec::new();
        let h = FakeHttp::default();
        let mut l = Lookup {
            opts: Options::default(),
            bootstrap: &boot,
            tlds: TldCache::new(Some(cache.clone())),
            conn: &w,
            http: &h,
            log: &mut log,
        };
        assert!(l.run("a.test").unwrap().found);
        assert!(!l.run("b.test").unwrap().found);
        let asked = w
            .asked
            .borrow()
            .iter()
            .filter(|a| a.starts_with("whois.iana.org"))
            .count();
        assert_eq!(asked, 1);
        assert_eq!(fs::read_to_string(&cache).unwrap(), "test whois.nic.test\n");
        // A new cache object reads the file back.
        assert_eq!(
            TldCache::new(Some(cache)).get("test").as_deref(),
            Some("whois.nic.test")
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unknown_tld_is_an_error() {
        let w = FakeWhois::default().with("whois.iana.org", "zz", "% no such domain\n");
        let opts = Options {
            mode: Mode::Whois,
            ..Options::default()
        };
        let (r, _) = run(opts.clone(), &w, &FakeHttp::default(), "a.zz");
        assert_eq!(
            r.unwrap_err(),
            Error::NoServer("no whois server is known for .zz".into())
        );
        let (r, _) = run(opts, &FakeWhois::default(), &FakeHttp::default(), "a.zz");
        assert!(matches!(r, Err(Error::Network(_))));
    }

    #[test]
    fn unreachable_first_server_is_an_error_later_ones_are_not() {
        let opts = Options {
            mode: Mode::Whois,
            ..Options::default()
        };
        let (r, _) = run(
            opts.clone(),
            &FakeWhois::default(),
            &FakeHttp::default(),
            "example.com",
        );
        let e = r.unwrap_err();
        assert!(e.to_string().starts_with("whois.verisign-grs.com: "), "{e}");

        let w = FakeWhois::default().with(
            "whois.verisign-grs.com",
            "domain example.com",
            "Registrar WHOIS Server: whois.registrar.example\n",
        );
        let (r, log) = run(opts, &w, &FakeHttp::default(), "example.com");
        assert_eq!(r.unwrap().answers.len(), 1);
        assert!(log.contains("whois.registrar.example: refused"));
    }

    #[test]
    fn referral_loops_stop() {
        let w = FakeWhois::default()
            .with(
                "whois.arin.net",
                "n + 8.8.8.8",
                "ReferralServer: whois://a.example\n",
            )
            .with(
                "a.example",
                "8.8.8.8",
                "ReferralServer: whois://whois.arin.net\n",
            );
        let opts = Options {
            mode: Mode::Whois,
            ..Options::default()
        };
        let (r, _) = run(opts, &w, &FakeHttp::default(), "8.8.8.8");
        assert_eq!(r.unwrap().answers.len(), 2);
    }

    #[test]
    fn port_option_applies_to_the_first_server() {
        let w = FakeWhois::default().with("whois.arin.net:4343", "a 15169", "ASNumber: 15169\n");
        let opts = Options {
            port: Some(4343),
            ..Options::default()
        };
        let (r, _) = run(opts, &w, &FakeHttp::default(), "AS15169");
        assert!(r.unwrap().found);
    }

    #[test]
    fn rir_servers() {
        assert_eq!(
            rir_whois("https://rdap.db.ripe.net/"),
            Some("whois.ripe.net")
        );
        assert_eq!(
            rir_whois("https://rdap.arin.net/registry/"),
            Some("whois.arin.net")
        );
        assert_eq!(
            rir_whois("https://rdap.apnic.net/"),
            Some("whois.apnic.net")
        );
        assert_eq!(
            rir_whois("https://rdap.lacnic.net/rdap/"),
            Some("whois.lacnic.net")
        );
        assert_eq!(
            rir_whois("https://rdap.afrinic.net/rdap/"),
            Some("whois.afrinic.net")
        );
        assert_eq!(rir_whois("https://rdap.example/"), None);
        assert_eq!(rir_whois("nonsense"), None);
    }

    #[test]
    fn json_shape() {
        let h = FakeHttp::default().with(
            &format!("{VRSN}example.com"),
            200,
            &fixture("rdap/example.com.json"),
        );
        let (r, _) = run(Options::default(), &FakeWhois::default(), &h, "example.com");
        let v = serde_json::to_value(r.unwrap()).unwrap();
        assert_eq!(v["query"], "example.com");
        assert_eq!(v["kind"], "domain");
        assert_eq!(v["found"], true);
        assert_eq!(v["answers"][0]["protocol"], "rdap");
        assert_eq!(v["answers"][0]["status"], 200);
        assert_eq!(v["answers"][0]["data"]["ldhName"], "EXAMPLE.COM");
        assert!(v["answers"][0].get("rendered").is_none());
        assert_eq!(Error::Network("x".into()).to_string(), "x");
    }
}
