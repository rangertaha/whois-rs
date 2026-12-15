//! RDAP (RFC 9082, 9083): request URLs, the HTTP client, registrar links
//! and rendering a response as whois-style text.

use std::time::Duration;

use serde_json::Value;

use crate::query::{Kind, Query};

/// An HTTP response: status code and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: String,
}

/// Fetches a URL with GET.
pub trait HttpGet {
    fn get(&self, url: &str, timeout: Duration) -> Result<Response, String>;
}

/// Answers bigger than this are refused.
const MAX_BODY: u64 = 8 << 20;

/// The real client, over HTTPS (rustls) or plain HTTP.
#[derive(Debug, Default, Clone, Copy)]
pub struct Http;

impl HttpGet for Http {
    fn get(&self, url: &str, timeout: Duration) -> Result<Response, String> {
        // ring builds for static musl binaries with just a C compiler.
        // Its provider is deprecated only for lacking post-quantum key
        // exchange, which RDAP servers do not need.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .user_agent(concat!("whois-rs/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        let mut resp = agent
            .get(url)
            .header("Accept", "application/rdap+json, application/json")
            .call()
            .map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_to_string()
            .map_err(|e| e.to_string())?;
        Ok(Response { status, body })
    }
}

/// The RDAP URL for a query under the service at `base`.
pub fn object_url(base: &str, q: &Query) -> Option<String> {
    let base = base.trim_end_matches('/');
    let path = match q.kind {
        Kind::Domain => format!("domain/{}", q.text),
        Kind::Ipv4(_) | Kind::Ipv6(_) => format!("ip/{}", q.text),
        Kind::Cidr(ip, len) => format!("ip/{ip}/{len}"),
        Kind::Asn(n) => format!("autnum/{n}"),
        Kind::Other => return None,
    };
    Some(format!("{base}/{path}"))
}

/// The registrar's own RDAP URL in a registry answer: a `related` link to
/// an RDAP document that is not the same URL.
pub fn related(v: &Value, current: &str) -> Option<String> {
    let links = v.get("links")?.as_array()?;
    links.iter().find_map(|l| {
        let rel = l.get("rel")?.as_str()?;
        let href = l.get("href")?.as_str()?;
        let ty = l.get("type").and_then(Value::as_str).unwrap_or("");
        let rdap = ty.contains("rdap") || ty.is_empty() && href.contains("/domain/");
        let same = href
            .trim_end_matches('/')
            .eq_ignore_ascii_case(current.trim_end_matches('/'));
        (rel == "related" && rdap && !same && href.starts_with("http")).then(|| href.to_string())
    })
}

/// The `port43` whois server named in an answer.
pub fn port43(v: &Value) -> Option<String> {
    v.get("port43")?
        .as_str()
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

/// One line of output.
enum Row {
    Field(String, String),
    Text(String),
    Blank,
}

/// `key: value` lines, printed with the values lined up, and plain text.
#[derive(Default)]
struct Lines {
    rows: Vec<Row>,
}

impl Lines {
    fn add(&mut self, key: impl Into<String>, value: impl AsRef<str>) {
        let value = value.as_ref().trim();
        if !value.is_empty() {
            self.rows.push(Row::Field(key.into(), value.to_string()));
        }
    }

    fn text(&mut self, line: impl Into<String>) {
        self.rows.push(Row::Text(line.into()));
    }

    fn blank(&mut self) {
        if !matches!(self.rows.last(), None | Some(Row::Blank)) {
            self.rows.push(Row::Blank);
        }
    }

    fn finish(mut self) -> String {
        while matches!(self.rows.last(), Some(Row::Blank)) {
            self.rows.pop();
        }
        let width = self
            .rows
            .iter()
            .filter_map(|r| match r {
                Row::Field(k, _) => Some(k.len() + 1),
                _ => None,
            })
            .max()
            .unwrap_or(0)
            .min(24);
        let mut out = String::new();
        for row in self.rows {
            match row {
                Row::Field(k, v) => {
                    let key = format!("{k}:");
                    for line in v.lines() {
                        out.push_str(format!("{key:<width$} {line}").trim_end());
                        out.push('\n');
                    }
                }
                Row::Text(t) => {
                    out.push_str(t.trim_end());
                    out.push('\n');
                }
                Row::Blank => out.push('\n'),
            }
        }
        out
    }
}

fn s<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn arr<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// `last changed` becomes `Last Changed`, `rdap` becomes `RDAP`.
fn title(s: &str) -> String {
    s.split([' ', '_'])
        .filter(|w| !w.is_empty())
        .map(|w| match w.to_ascii_lowercase().as_str() {
            "rdap" => "RDAP".to_string(),
            "of" => "of".to_string(),
            "noc" => "NOC".to_string(),
            _ => {
                let mut c = w.chars();
                c.next()
                    .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
                    .unwrap_or_default()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Renders an RDAP answer as whois-style text. With `hide_notices`, the
/// notices (terms of service and the like) are left out.
pub fn render(v: &Value, hide_notices: bool) -> String {
    let mut out = Lines::default();
    if v.get("errorCode").is_some() {
        out.add(
            "Error",
            v.get("errorCode").map(Value::to_string).unwrap_or_default(),
        );
        out.add("Title", s(v, "title").unwrap_or(""));
        for d in arr(v, "description") {
            out.add("Description", d.as_str().unwrap_or(""));
        }
        return out.finish();
    }
    match s(v, "objectClassName").unwrap_or("") {
        "domain" => domain(&mut out, v),
        "ip network" => network(&mut out, v),
        "autnum" => autnum(&mut out, v),
        "entity" => entity(&mut out, v, ""),
        "nameserver" => nameserver(&mut out, v),
        other => {
            out.add("Object", other);
            out.add("Handle", s(v, "handle").unwrap_or(""));
        }
    }
    common(&mut out, v);
    for e in arr(v, "entities") {
        out.blank();
        entity(&mut out, e, "");
    }
    if let Some(d) = arr(v, "events").iter().find_map(|e| {
        (s(e, "eventAction") == Some("last update of RDAP database"))
            .then(|| s(e, "eventDate"))
            .flatten()
    }) {
        out.blank();
        out.text(format!(">>> Last update of RDAP database: {d} <<<"));
    }
    if !hide_notices {
        for n in arr(v, "notices") {
            out.blank();
            notice(&mut out, n);
        }
    }
    out.finish()
}

fn domain(out: &mut Lines, v: &Value) {
    out.add("Domain Name", s(v, "ldhName").unwrap_or(""));
    if let Some(u) = s(v, "unicodeName")
        && !s(v, "ldhName").is_some_and(|l| l.eq_ignore_ascii_case(u))
    {
        out.add("Unicode Name", u);
    }
    out.add("Handle", s(v, "handle").unwrap_or(""));
    for st in arr(v, "status") {
        out.add("Status", st.as_str().unwrap_or(""));
    }
    events(out, v);
    for ns in arr(v, "nameservers") {
        out.add("Name Server", s(ns, "ldhName").unwrap_or(""));
    }
    if let Some(dns) = v.get("secureDNS") {
        let signed = dns.get("delegationSigned").and_then(Value::as_bool);
        out.add(
            "DNSSEC",
            match signed {
                Some(true) => "signed",
                Some(false) => "unsigned",
                None => "",
            },
        );
        for ds in arr(dns, "dsData") {
            let f = |k| {
                ds.get(k)
                    .map(|x| x.to_string().trim_matches('"').to_string())
                    .unwrap_or_default()
            };
            out.add(
                "DS Data",
                format!(
                    "{} {} {} {}",
                    f("keyTag"),
                    f("algorithm"),
                    f("digestType"),
                    f("digest")
                ),
            );
        }
    }
}

fn network(out: &mut Lines, v: &Value) {
    let range = format!(
        "{} - {}",
        s(v, "startAddress").unwrap_or("?"),
        s(v, "endAddress").unwrap_or("?")
    );
    out.add("Net Range", range);
    for c in arr(v, "cidr0_cidrs") {
        let prefix = s(c, "v4prefix").or_else(|| s(c, "v6prefix")).unwrap_or("");
        if let Some(len) = c.get("length").and_then(Value::as_u64) {
            out.add("CIDR", format!("{prefix}/{len}"));
        }
    }
    out.add("Net Name", s(v, "name").unwrap_or(""));
    out.add("Handle", s(v, "handle").unwrap_or(""));
    out.add("Parent", s(v, "parentHandle").unwrap_or(""));
    out.add("Type", s(v, "type").unwrap_or(""));
    out.add("IP Version", s(v, "ipVersion").unwrap_or(""));
    out.add("Country", s(v, "country").unwrap_or(""));
    for st in arr(v, "status") {
        out.add("Status", st.as_str().unwrap_or(""));
    }
    for a in arr(v, "arin_originas0_originautnums") {
        out.add("Origin AS", format!("AS{a}"));
    }
    events(out, v);
}

fn autnum(out: &mut Lines, v: &Value) {
    let start = v.get("startAutnum").and_then(Value::as_u64);
    let end = v.get("endAutnum").and_then(Value::as_u64);
    match (start, end) {
        (Some(a), Some(b)) if a != b => out.add("AS Range", format!("AS{a} - AS{b}")),
        (Some(a), _) => out.add("AS Number", format!("AS{a}")),
        _ => {}
    }
    out.add("AS Name", s(v, "name").unwrap_or(""));
    out.add("Handle", s(v, "handle").unwrap_or(""));
    out.add("Type", s(v, "type").unwrap_or(""));
    out.add("Country", s(v, "country").unwrap_or(""));
    for st in arr(v, "status") {
        out.add("Status", st.as_str().unwrap_or(""));
    }
    events(out, v);
}

fn nameserver(out: &mut Lines, v: &Value) {
    out.add("Name Server", s(v, "ldhName").unwrap_or(""));
    out.add("Handle", s(v, "handle").unwrap_or(""));
    if let Some(ips) = v.get("ipAddresses") {
        for a in arr(ips, "v4").iter().chain(arr(ips, "v6")) {
            out.add("IP Address", a.as_str().unwrap_or(""));
        }
    }
    for st in arr(v, "status") {
        out.add("Status", st.as_str().unwrap_or(""));
    }
    events(out, v);
}

/// Remarks and the whois server, shared by all object classes.
fn common(out: &mut Lines, v: &Value) {
    for r in arr(v, "remarks") {
        remark(out, "Comment", r);
    }
    out.add("Whois Server", port43(v).unwrap_or_default());
}

fn events(out: &mut Lines, v: &Value) {
    for e in arr(v, "events") {
        if let (Some(a), Some(d)) = (s(e, "eventAction"), s(e, "eventDate"))
            && a != "last update of RDAP database"
        {
            out.add(title(a), d);
        }
    }
}

/// A notice as a paragraph: title, then text and links indented.
fn notice(out: &mut Lines, n: &Value) {
    if let Some(t) = s(n, "title") {
        out.text(t);
    }
    for d in arr(n, "description") {
        out.text(format!("  {}", d.as_str().unwrap_or("")));
    }
    for l in arr(n, "links") {
        out.text(format!("  {}", s(l, "href").unwrap_or("")));
    }
}

fn remark(out: &mut Lines, key: &str, r: &Value) {
    out.add(key, s(r, "title").unwrap_or(""));
    for d in arr(r, "description") {
        out.add(key, d.as_str().unwrap_or(""));
    }
    for l in arr(r, "links") {
        out.add(key, s(l, "href").unwrap_or(""));
    }
}

/// One contact, with lines named after its roles (`Registrar Name`,
/// `Abuse Email`), followed by its own contacts.
fn entity(out: &mut Lines, e: &Value, parent: &str) {
    let roles: Vec<String> = arr(e, "roles")
        .iter()
        .filter_map(Value::as_str)
        .map(|r| match r {
            "administrative" => "Admin".to_string(),
            "technical" => "Tech".to_string(),
            other => title(other),
        })
        .collect();
    let role = if roles.is_empty() {
        "Contact".to_string()
    } else {
        roles.join("/")
    };
    // A registrar's contacts keep the prefix, as in `Registrar Abuse Email`.
    let p = if parent == "Registrar" {
        format!("{parent} {role}")
    } else {
        role
    };
    out.add(format!("{p} Handle"), s(e, "handle").unwrap_or(""));
    for id in arr(e, "publicIds") {
        let ty = s(id, "type").unwrap_or("ID");
        let ty = if ty.eq_ignore_ascii_case("IANA Registrar ID") {
            "IANA ID"
        } else {
            ty
        };
        out.add(format!("{p} {ty}"), s(id, "identifier").unwrap_or(""));
    }
    vcard(out, e, &p);
    for r in arr(e, "remarks") {
        remark(out, &format!("{p} Comment"), r);
    }
    for sub in arr(e, "entities") {
        out.blank();
        entity(out, sub, &p);
    }
}

fn vcard(out: &mut Lines, e: &Value, p: &str) {
    let Some(props) = e
        .get("vcardArray")
        .and_then(|a| a.get(1))
        .and_then(Value::as_array)
    else {
        return;
    };
    for prop in props {
        let Some(name) = prop.get(0).and_then(Value::as_str) else {
            continue;
        };
        let params = prop.get(1).cloned().unwrap_or(Value::Null);
        let value = prop.get(3).cloned().unwrap_or(Value::Null);
        let text = |v: &Value| match v {
            Value::String(s) => s.clone(),
            Value::Array(a) => a
                .iter()
                .map(|x| match x {
                    Value::String(s) => s.clone(),
                    Value::Array(inner) => inner
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", "),
                    _ => String::new(),
                })
                .filter(|x| !x.is_empty())
                .collect::<Vec<_>>()
                .join(", "),
            _ => String::new(),
        };
        match name {
            "fn" => out.add(format!("{p} Name"), text(&value)),
            "org" => out.add(format!("{p} Organization"), text(&value)),
            "email" => out.add(format!("{p} Email"), text(&value)),
            "contact-uri" => out.add(format!("{p} Contact"), text(&value)),
            "url" => out.add(format!("{p} URL"), text(&value)),
            "tel" => {
                let fax = params
                    .get("type")
                    .is_some_and(|t| t.to_string().contains("fax"));
                let num = text(&value);
                let num = num.strip_prefix("tel:").unwrap_or(&num).to_string();
                out.add(format!("{p} {}", if fax { "Fax" } else { "Phone" }), num);
            }
            "adr" => {
                let label = params.get("label").and_then(Value::as_str);
                match label {
                    Some(l) => out.add(format!("{p} Address"), l),
                    None => out.add(format!("{p} Address"), text(&value)),
                }
                if let Some(cc) = params.get("cc").and_then(Value::as_str) {
                    out.add(format!("{p} Country"), cc);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Value {
        let path = format!("{}/tests/fixtures/rdap/{name}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn urls() {
        let b = "https://rdap.example/v1/";
        assert_eq!(
            object_url(b, &Query::parse("Example.com")).unwrap(),
            "https://rdap.example/v1/domain/example.com"
        );
        assert_eq!(
            object_url(b, &Query::parse("8.8.8.8")).unwrap(),
            "https://rdap.example/v1/ip/8.8.8.8"
        );
        assert_eq!(
            object_url(b, &Query::parse("2001:db8::/32")).unwrap(),
            "https://rdap.example/v1/ip/2001:db8::/32"
        );
        assert_eq!(
            object_url(b, &Query::parse("as15169")).unwrap(),
            "https://rdap.example/v1/autnum/15169"
        );
        assert_eq!(object_url(b, &Query::parse("GOGL")), None);
    }

    #[test]
    fn registrar_link() {
        let g = fixture("google.com.json");
        let url = "https://rdap.verisign.com/com/v1/domain/google.com";
        assert_eq!(
            related(&g, url).as_deref(),
            Some("https://rdap.markmonitor.com/rdap/domain/GOOGLE.COM")
        );
        assert_eq!(related(&fixture("example.com.json"), url), None);
        let same: Value = serde_json::json!({"links":[{"rel":"related","href":"https://a/domain/x","type":"application/rdap+json"}]});
        assert_eq!(related(&same, "https://a/domain/x/"), None);
        let html: Value = serde_json::json!({"links":[{"rel":"related","href":"https://a/x","type":"text/html"}]});
        assert_eq!(related(&html, "https://b"), None);
    }

    #[test]
    fn renders_a_domain() {
        let text = render(&fixture("example.com.json"), false);
        assert!(text.starts_with("Domain Name:"), "{text}");
        assert!(text.contains("EXAMPLE.COM"));
        assert!(text.contains("Status:"));
        assert!(text.contains("client delete prohibited"));
        assert!(text.contains("Registration:"));
        assert!(text.contains("1995-08-14T04:00:00Z"));
        assert!(text.contains("Name Server:"));
        assert!(text.contains("DNSSEC:"));
        assert!(text.contains("2371 13 2 C988EC42"));
        assert!(text.contains("Registrar IANA ID:"));
        assert!(text.contains("RESERVED-Internet Assigned Numbers Authority"));
        assert!(text.contains("\nTerms of Service\n  Service subject to Terms of Use.\n"));
        assert!(text.contains(">>> Last update of RDAP database: 2026-12-15T12:52:30Z <<<\n"));
        assert!(!text.contains("Last Update of RDAP Database:"));
        let hidden = render(&fixture("example.com.json"), true);
        assert!(!hidden.contains("Terms of Service"));
        assert!(hidden.ends_with("<<<\n"));
    }

    #[test]
    fn renders_registrar_contacts() {
        let text = render(&fixture("google.com-registrar.json"), false);
        assert!(text.contains("Registrant Organization:"));
        assert!(text.contains("REDACTED FOR PRIVACY"));
        assert!(text.contains("Registrar Abuse Phone:"));
        assert!(text.contains("+1.2086851750"));
        assert!(text.contains("Registrant Country:"));
        assert!(text.contains("Registrar Expiration:"));
        assert!(text.contains("DNSSEC:"));
        assert!(text.contains("unsigned"));
    }

    #[test]
    fn renders_a_network() {
        let text = render(&fixture("8.8.8.8.json"), true);
        assert!(text.starts_with("Net Range:"));
        assert!(text.contains("8.8.8.0 - 8.8.8.255"));
        assert!(text.contains("CIDR:"));
        assert!(text.contains("8.8.8.0/24"));
        assert!(text.contains("GOGL"));
        assert!(text.contains("network-abuse@google.com"));
        assert!(text.contains("Whois Server:"));
        assert!(text.contains("Abuse Address:"));
        assert!(text.contains("Mountain View"));
    }

    #[test]
    fn renders_an_autnum() {
        let text = render(&fixture("as15169.json"), true);
        assert!(text.starts_with("AS Number:"), "{text}");
        assert!(text.contains("AS15169"));
        assert!(text.contains("GOOGLE"));
    }

    #[test]
    fn renders_other_classes() {
        let ns = serde_json::json!({
            "objectClassName": "nameserver", "ldhName": "ns1.example", "handle": "NS1",
            "ipAddresses": {"v4": ["192.0.2.1"], "v6": ["2001:db8::1"]}, "status": ["active"],
            "remarks": [{"title": "Note", "description": ["one", "two"], "links": [{"href": "https://x/"}]}]
        });
        let text = render(&ns, false);
        assert!(text.contains("IP Address:  192.0.2.1"), "{text}");
        assert!(text.contains("Comment:     Note"));
        assert!(text.contains("Comment:     https://x/"));

        let ent = serde_json::json!({
            "objectClassName": "entity", "handle": "H-1",
            "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Ops"],
                ["tel", {"type": "fax"}, "uri", "tel:+1-555"], ["url", {}, "uri", "https://ops"],
                ["adr", {}, "text", ["", "", "1 Main St", "Town", "", "", ""]], ["x-other", {}, "text", "y"], [1]]]
        });
        let text = render(&ent, false);
        assert!(text.contains("Contact Handle:"), "{text}");
        assert!(text.contains("Contact Fax:"));
        assert!(text.contains("+1-555"));
        assert!(text.contains("1 Main St, Town"));
        assert!(text.contains("Contact URL:"));

        let unknown = serde_json::json!({"objectClassName": "thing", "handle": "T"});
        assert!(render(&unknown, false).contains("Object: thing"));

        let range =
            serde_json::json!({"objectClassName": "autnum", "startAutnum": 1, "endAutnum": 5});
        assert!(render(&range, false).contains("AS1 - AS5"));

        let idn = serde_json::json!({"objectClassName": "domain", "ldhName": "xn--bcher-kva.de", "unicodeName": "bücher.de"});
        assert!(render(&idn, false).contains("Unicode Name: bücher.de"));
    }

    #[test]
    fn renders_errors() {
        let e = serde_json::json!({"errorCode": 404, "title": "Not Found", "description": ["No such domain"]});
        let text = render(&e, false);
        assert!(text.contains("Error:       404"), "{text}");
        assert!(text.contains("No such domain"));
    }

    #[test]
    fn titles() {
        assert_eq!(
            title("last update of rdap database"),
            "Last Update of RDAP Database"
        );
        assert_eq!(title("noc"), "NOC");
        assert_eq!(title("registrar_expiration"), "Registrar Expiration");
    }
}
