//! What kind of object a query is, and its normalized form.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The kind of object being looked up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A domain name, already in ASCII (punycode) form.
    Domain,
    /// An IPv4 address.
    Ipv4(Ipv4Addr),
    /// An IPv6 address.
    Ipv6(Ipv6Addr),
    /// An IPv4 or IPv6 network in CIDR notation.
    Cidr(IpAddr, u8),
    /// An autonomous system number.
    Asn(u32),
    /// Anything else: a handle, a name, a query with spaces.
    Other,
}

impl Kind {
    /// Short name used in JSON output.
    pub fn name(&self) -> &'static str {
        match self {
            Kind::Domain => "domain",
            Kind::Ipv4(_) => "ipv4",
            Kind::Ipv6(_) => "ipv6",
            Kind::Cidr(..) => "cidr",
            Kind::Asn(_) => "asn",
            Kind::Other => "other",
        }
    }

    /// The address part of an IP address or network.
    pub fn ip(&self) -> Option<IpAddr> {
        match *self {
            Kind::Ipv4(a) => Some(IpAddr::V4(a)),
            Kind::Ipv6(a) => Some(IpAddr::V6(a)),
            Kind::Cidr(a, _) => Some(a),
            _ => None,
        }
    }
}

/// A classified query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The query as typed by the user.
    pub input: String,
    /// The normalized query: ASCII form for domains, `AS<n>` for AS numbers.
    pub text: String,
    pub kind: Kind,
}

impl Query {
    /// Works out what `input` is. Never fails: unknown input is [`Kind::Other`].
    pub fn parse(input: &str) -> Query {
        let trimmed = input.trim();
        let (text, kind) = classify(trimmed);
        Query {
            input: trimmed.to_string(),
            text,
            kind,
        }
    }

    /// The top-level domain of a domain query, lowercase.
    pub fn tld(&self) -> Option<&str> {
        match self.kind {
            Kind::Domain => self.text.rsplit('.').next().filter(|t| !t.is_empty()),
            _ => None,
        }
    }
}

fn classify(s: &str) -> (String, Kind) {
    if s.is_empty() || s.chars().any(char::is_whitespace) {
        return (s.to_string(), Kind::Other);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(a) => (a.to_string(), Kind::Ipv4(a)),
            IpAddr::V6(a) => (a.to_string(), Kind::Ipv6(a)),
        };
    }
    if let Some((addr, len)) = s.split_once('/')
        && let (Ok(ip), Ok(len)) = (addr.parse::<IpAddr>(), len.parse::<u8>())
    {
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if len <= max {
            return (format!("{ip}/{len}"), Kind::Cidr(ip, len));
        }
    }
    if let Some(n) = parse_asn(s) {
        return (format!("AS{n}"), Kind::Asn(n));
    }
    if let Some(domain) = parse_domain(s) {
        return (domain, Kind::Domain);
    }
    (s.to_string(), Kind::Other)
}

/// `AS15169`, `as15169` or `ASN15169`.
fn parse_asn(s: &str) -> Option<u32> {
    let upper = s.to_ascii_uppercase();
    let digits = upper
        .strip_prefix("ASN")
        .or_else(|| upper.strip_prefix("AS"))?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// A name with at least one dot whose labels are valid after IDNA mapping.
/// Returns the lowercase ASCII form without a trailing dot.
fn parse_domain(s: &str) -> Option<String> {
    let s = s.strip_suffix('.').unwrap_or(s);
    if !s.contains('.') || s.starts_with('.') || s.contains("..") {
        return None;
    }
    let ascii = idna::domain_to_ascii(s).ok()?;
    let valid = ascii.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    let tld_ok = ascii
        .rsplit('.')
        .next()
        .is_some_and(|t| !t.bytes().all(|b| b.is_ascii_digit()));
    (valid && tld_ok && ascii.len() <= 253).then_some(ascii)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(s: &str) -> Kind {
        Query::parse(s).kind
    }

    #[test]
    fn domains() {
        let q = Query::parse("Example.COM.");
        assert_eq!(q.kind, Kind::Domain);
        assert_eq!(q.text, "example.com");
        assert_eq!(q.tld(), Some("com"));
        assert_eq!(kind("www.example.co.uk"), Kind::Domain);
        assert_eq!(kind("xn--bcher-kva.de"), Kind::Domain);
    }

    #[test]
    fn idn_domains_become_punycode() {
        let q = Query::parse("bücher.de");
        assert_eq!(q.kind, Kind::Domain);
        assert_eq!(q.text, "xn--bcher-kva.de");
        assert_eq!(q.input, "bücher.de");
    }

    #[test]
    fn not_domains() {
        assert_eq!(kind("localhost"), Kind::Other);
        assert_eq!(kind("-bad.com"), Kind::Other);
        assert_eq!(kind("a..b"), Kind::Other);
        assert_eq!(kind(".com"), Kind::Other);
        assert_eq!(kind("1.2.3"), Kind::Other);
        assert_eq!(kind("domain example.com"), Kind::Other);
        assert_eq!(kind("a_b!.com"), Kind::Other);
        assert_eq!(kind(""), Kind::Other);
        assert_eq!(Query::parse("x.com").tld(), Some("com"));
        assert_eq!(Query::parse("8.8.8.8").tld(), None);
    }

    #[test]
    fn addresses() {
        assert_eq!(kind("8.8.8.8"), Kind::Ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        let q = Query::parse("2001:DB8::1");
        assert_eq!(q.text, "2001:db8::1");
        assert!(matches!(q.kind, Kind::Ipv6(_)));
        assert_eq!(q.kind.ip(), Some("2001:db8::1".parse().unwrap()));
        assert_eq!(Kind::Asn(1).ip(), None);
    }

    #[test]
    fn networks() {
        let q = Query::parse("192.0.2.0/24");
        assert_eq!(q.kind, Kind::Cidr("192.0.2.0".parse().unwrap(), 24));
        assert_eq!(q.kind.name(), "cidr");
        assert!(matches!(kind("2001:db8::/32"), Kind::Cidr(_, 32)));
        assert_eq!(kind("192.0.2.0/33"), Kind::Other);
        assert_eq!(kind("192.0.2.0/x"), Kind::Other);
    }

    #[test]
    fn as_numbers() {
        let q = Query::parse("as15169");
        assert_eq!(q.kind, Kind::Asn(15169));
        assert_eq!(q.text, "AS15169");
        assert_eq!(kind("ASN3333"), Kind::Asn(3333));
        assert_eq!(kind("AS"), Kind::Other);
        assert_eq!(kind("ASX1"), Kind::Other);
        assert_eq!(kind("AS99999999999"), Kind::Other);
        assert_eq!(kind("GOGL"), Kind::Other);
    }

    #[test]
    fn kind_names() {
        for (s, n) in [
            ("a.com", "domain"),
            ("1.1.1.1", "ipv4"),
            ("::1", "ipv6"),
            ("AS1", "asn"),
            ("HANDLE-ARIN", "other"),
        ] {
            assert_eq!(kind(s).name(), n);
        }
    }
}
