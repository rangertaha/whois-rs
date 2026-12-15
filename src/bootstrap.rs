//! IANA's RDAP bootstrap files (RFC 9224): which RDAP service answers for a
//! TLD, an address range or an AS number range.
//!
//! A snapshot of the four files ships inside the binary. `--refresh` saves
//! fresh copies to the cache directory, and those are used from then on.

use std::fs;
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

/// Where IANA publishes the bootstrap files.
pub const IANA_BASE: &str = "https://data.iana.org/rdap/";

/// The four registries, by file name.
pub const FILES: [&str; 4] = ["dns.json", "ipv4.json", "ipv6.json", "asn.json"];

const SNAPSHOT: [&str; 4] = [
    include_str!("../data/bootstrap/dns.json"),
    include_str!("../data/bootstrap/ipv4.json"),
    include_str!("../data/bootstrap/ipv6.json"),
    include_str!("../data/bootstrap/asn.json"),
];

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    publication: String,
    services: Vec<(Vec<String>, Vec<String>)>,
}

/// An IPv4 or IPv6 prefix, held as a 128-bit number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Prefix {
    v6: bool,
    net: u128,
    len: u8,
}

impl Prefix {
    fn parse(s: &str) -> Option<Prefix> {
        let (addr, len) = s.split_once('/')?;
        let ip: IpAddr = addr.parse().ok()?;
        let len: u8 = len.parse().ok()?;
        let (v6, bits) = to_bits(ip);
        let max = if v6 { 128 } else { 32 };
        (len <= max).then(|| Prefix {
            v6,
            net: mask(bits, len, max),
            len,
        })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let (v6, bits) = to_bits(ip);
        let max = if v6 { 128 } else { 32 };
        v6 == self.v6 && mask(bits, self.len, max) == self.net
    }
}

fn to_bits(ip: IpAddr) -> (bool, u128) {
    match ip {
        IpAddr::V4(a) => (false, u128::from(u32::from(a))),
        IpAddr::V6(a) => (true, u128::from(a)),
    }
}

fn mask(bits: u128, len: u8, max: u8) -> u128 {
    if len == 0 {
        return 0;
    }
    let shift = u32::from(max - len);
    (bits >> shift) << shift
}

/// The parsed bootstrap registries.
#[derive(Debug, Clone, Default)]
pub struct Bootstrap {
    dns: Vec<(String, String)>,
    ip: Vec<(Prefix, String)>,
    asn: Vec<(u32, u32, String)>,
    /// Publication dates of dns, ipv4, ipv6 and asn, as IANA gives them.
    pub published: [String; 4],
}

/// The HTTPS URL of a service if it has one, otherwise the first.
fn pick(urls: &[String]) -> Option<String> {
    urls.iter()
        .find(|u| u.starts_with("https://"))
        .or_else(|| urls.first())
        .map(|u| {
            if u.ends_with('/') {
                u.clone()
            } else {
                format!("{u}/")
            }
        })
}

impl Bootstrap {
    /// The snapshot built into the binary.
    pub fn snapshot() -> Bootstrap {
        Bootstrap::from_json(SNAPSHOT).expect("the built-in bootstrap snapshot parses")
    }

    /// Parses the four files, in the order of [`FILES`].
    pub fn from_json(files: [&str; 4]) -> Result<Bootstrap> {
        let mut b = Bootstrap::default();
        for (i, text) in files.iter().enumerate() {
            let file: File = serde_json::from_str(text)
                .with_context(|| format!("parsing bootstrap file {}", FILES[i]))?;
            b.published[i] = file.publication;
            for (keys, urls) in file.services {
                let Some(url) = pick(&urls) else { continue };
                for key in keys {
                    match i {
                        0 => b.dns.push((key.to_ascii_lowercase(), url.clone())),
                        1 | 2 => {
                            if let Some(p) = Prefix::parse(&key) {
                                b.ip.push((p, url.clone()));
                            }
                        }
                        _ => {
                            let (lo, hi) = key.split_once('-').unwrap_or((&key, &key));
                            if let (Ok(lo), Ok(hi)) = (lo.parse(), hi.parse()) {
                                b.asn.push((lo, hi, url.clone()));
                            }
                        }
                    }
                }
            }
        }
        Ok(b)
    }

    /// The files saved in `dir` by [`save`], or the snapshot when they are
    /// missing or do not parse.
    pub fn load(dir: Option<&Path>) -> Bootstrap {
        dir.and_then(|d| {
            let texts: Vec<String> = FILES
                .iter()
                .map(|f| fs::read_to_string(d.join(f)))
                .collect::<Result<_, _>>()
                .ok()?;
            Bootstrap::from_json([&texts[0], &texts[1], &texts[2], &texts[3]]).ok()
        })
        .unwrap_or_else(Bootstrap::snapshot)
    }

    /// RDAP base URL for a domain: the longest matching suffix of labels.
    pub fn domain(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        let mut best: Option<(&str, usize)> = None;
        for (suffix, url) in &self.dns {
            let matches = name == *suffix || name.ends_with(&format!(".{suffix}"));
            if matches && best.is_none_or(|(_, n)| suffix.len() > n) {
                best = Some((url, suffix.len()));
            }
        }
        best.map(|(u, _)| u)
    }

    /// RDAP base URL for an address: the longest matching prefix.
    pub fn ip(&self, ip: IpAddr) -> Option<&str> {
        self.ip
            .iter()
            .filter(|(p, _)| p.contains(ip))
            .max_by_key(|(p, _)| p.len)
            .map(|(_, u)| u.as_str())
    }

    /// RDAP base URL for an AS number.
    pub fn asn(&self, n: u32) -> Option<&str> {
        self.asn
            .iter()
            .find(|(lo, hi, _)| (*lo..=*hi).contains(&n))
            .map(|(_, _, u)| u.as_str())
    }
}

/// Checks the four downloaded files and writes them to `dir`.
pub fn save(dir: &Path, files: [&str; 4]) -> Result<()> {
    let parsed = Bootstrap::from_json(files)?;
    if parsed.dns.is_empty() || parsed.ip.is_empty() || parsed.asn.is_empty() {
        bail!("downloaded bootstrap files are empty");
    }
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    for (name, text) in FILES.iter().zip(files) {
        let path = dir.join(name);
        let tmp = dir.join(format!("{name}.tmp"));
        fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
        fs::rename(&tmp, &path).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn snapshot_answers_the_common_cases() {
        let b = Bootstrap::snapshot();
        assert_eq!(
            b.domain("example.com"),
            Some("https://rdap.verisign.com/com/v1/")
        );
        assert_eq!(
            b.domain("EXAMPLE.ORG"),
            Some("https://rdap.publicinterestregistry.org/rdap/")
        );
        assert!(b.ip(ip("8.8.8.8")).unwrap().contains("arin"));
        assert!(b.ip(ip("193.0.6.139")).unwrap().contains("ripe"));
        assert!(b.ip(ip("2001:4860:4860::8888")).unwrap().contains("arin"));
        assert!(b.asn(15169).unwrap().contains("arin"));
        assert!(b.asn(3333).unwrap().contains("ripe"));
        assert_eq!(b.asn(0), None);
        assert!(b.published[0].starts_with("20"));
    }

    #[test]
    fn longest_domain_suffix_wins() {
        let dns = r#"{"services":[[["uk"],["https://uk.example/"]],[["co.uk"],["http://a.example","https://co.example"]]]}"#;
        let empty = r#"{"services":[]}"#;
        let b = Bootstrap::from_json([dns, empty, empty, empty]).unwrap();
        assert_eq!(b.domain("x.co.uk"), Some("https://co.example/"));
        assert_eq!(b.domain("x.org.uk"), Some("https://uk.example/"));
        assert_eq!(b.domain("uk"), Some("https://uk.example/"));
        assert_eq!(b.domain("xuk"), None);
    }

    #[test]
    fn longest_prefix_wins() {
        let v4 = r#"{"services":[[["10.0.0.0/8"],["https://a/"]],[["10.1.0.0/16","bad"],["https://b/"]],[["0.0.0.0/0"],["https://all/"]]]}"#;
        let v6 = r#"{"services":[[["2001:db8::/32"],["https://six/"]],[["x"],[]]]}"#;
        let asn = r#"{"services":[[["1-10","20","x-y"],["https://as/"]]]}"#;
        let empty = r#"{"services":[]}"#;
        let b = Bootstrap::from_json([empty, v4, v6, asn]).unwrap();
        assert_eq!(b.ip(ip("10.1.2.3")), Some("https://b/"));
        assert_eq!(b.ip(ip("10.2.2.3")), Some("https://a/"));
        assert_eq!(b.ip(ip("11.0.0.1")), Some("https://all/"));
        assert_eq!(b.ip(ip("2001:db8::1")), Some("https://six/"));
        assert_eq!(b.ip(ip("2001:db9::1")), None);
        assert_eq!(b.asn(5), Some("https://as/"));
        assert_eq!(b.asn(20), Some("https://as/"));
        assert_eq!(b.asn(15), None);
    }

    #[test]
    fn prefixes() {
        assert!(Prefix::parse("1.2.3.4/33").is_none());
        assert!(Prefix::parse("1.2.3.4").is_none());
        let p = Prefix::parse("192.0.2.77/24").unwrap();
        assert!(p.contains(ip("192.0.2.1")));
        assert!(!p.contains(ip("192.0.3.1")));
        assert!(!p.contains(ip("::1")));
    }

    #[test]
    fn bad_json_is_an_error() {
        let empty = r#"{"services":[]}"#;
        assert!(Bootstrap::from_json(["{", empty, empty, empty]).is_err());
    }

    #[test]
    fn save_and_load() {
        let dir = std::env::temp_dir().join(format!("whois-rs-boot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        // Missing files fall back to the snapshot.
        assert!(Bootstrap::load(Some(&dir)).domain("example.com").is_some());
        assert!(Bootstrap::load(None).domain("example.com").is_some());

        let dns = r#"{"publication":"2030-01-01T00:00:00Z","services":[[["test"],["https://rdap.test/"]]]}"#;
        let v4 = r#"{"services":[[["192.0.2.0/24"],["https://v4.test/"]]]}"#;
        let v6 = r#"{"services":[]}"#;
        let asn = r#"{"services":[[["64496-64511"],["https://as.test/"]]]}"#;
        save(&dir, [dns, v4, v6, asn]).unwrap();
        let b = Bootstrap::load(Some(&dir));
        assert_eq!(b.published[0], "2030-01-01T00:00:00Z");
        assert_eq!(b.domain("a.test"), Some("https://rdap.test/"));
        assert_eq!(b.domain("example.com"), None);

        let empty = r#"{"services":[]}"#;
        assert!(save(&dir, [empty, empty, empty, empty]).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
