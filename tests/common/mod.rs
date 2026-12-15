//! Local stand-ins for whois and RDAP servers, and a cache directory that
//! points whois-rs at them.

#![allow(dead_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// A whois server on 127.0.0.1 that answers each query with `answer(query)`
/// and records the queries it got.
pub struct WhoisMock {
    pub port: u16,
    pub queries: Arc<Mutex<Vec<String>>>,
}

impl WhoisMock {
    pub fn start(answer: impl Fn(&str) -> String + Send + 'static) -> WhoisMock {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let queries = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&queries);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let mut line = String::new();
                if BufReader::new(&s).read_line(&mut line).is_err() {
                    continue;
                }
                let q = line.trim_end_matches(['\r', '\n']).to_string();
                seen.lock().unwrap().push(q.clone());
                let _ = s.write_all(answer(&q).as_bytes());
            }
        });
        WhoisMock { port, queries }
    }

    /// A server that accepts and then says nothing for `secs`.
    pub fn silent(secs: u64) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for s in listener.incoming() {
                thread::sleep(Duration::from_secs(secs));
                drop(s);
            }
        });
        port
    }

    pub fn queries(&self) -> Vec<String> {
        self.queries.lock().unwrap().clone()
    }
}

/// A tiny HTTP server on 127.0.0.1: path to (status, body).
pub struct HttpMock {
    pub port: u16,
    pub paths: Arc<Mutex<Vec<String>>>,
}

impl HttpMock {
    pub fn start(routes: &[(&str, u16, &str)]) -> HttpMock {
        let routes: HashMap<String, (u16, String)> = routes
            .iter()
            .map(|(p, s, b)| (p.to_string(), (*s, b.to_string())))
            .collect();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let paths = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&paths);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let mut reader = BufReader::new(s.try_clone().unwrap());
                let mut request = String::new();
                if reader.read_line(&mut request).is_err() {
                    continue;
                }
                // Skip the headers.
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                }
                let path = request.split_whitespace().nth(1).unwrap_or("").to_string();
                seen.lock().unwrap().push(path.clone());
                let (status, body) = routes.get(&path).cloned().unwrap_or((404, String::new()));
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/rdap+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(reply.as_bytes());
                let _ = s.flush();
                let mut rest = [0u8; 1];
                let _ = s.set_read_timeout(Some(Duration::from_millis(10)));
                let _ = s.read(&mut rest);
            }
        });
        HttpMock { port, paths }
    }

    pub fn base(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }

    pub fn paths(&self) -> Vec<String> {
        self.paths.lock().unwrap().clone()
    }
}

/// An XDG cache directory holding bootstrap files that send `.test`,
/// 192.0.2.0/24 and AS64496-64511 to `rdap` (if given), and a TLD cache
/// that sends `.test` to `whois_port`.
pub struct Cache {
    pub root: PathBuf,
}

impl Cache {
    pub fn new(name: &str, rdap: Option<&str>, whois_port: Option<u16>) -> Cache {
        let root = std::env::temp_dir().join(format!("whois-rs-e2e-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join("whois-rs");
        fs::create_dir_all(&dir).unwrap();
        let services = |key: &str| match rdap {
            Some(url) => format!(r#"{{"services":[[["{key}"],["{url}"]]]}}"#),
            None => r#"{"services":[]}"#.to_string(),
        };
        fs::write(dir.join("dns.json"), services("test")).unwrap();
        fs::write(dir.join("ipv4.json"), services("192.0.2.0/24")).unwrap();
        fs::write(dir.join("ipv6.json"), services("2001:db8::/32")).unwrap();
        fs::write(dir.join("asn.json"), services("64496-64511")).unwrap();
        if let Some(p) = whois_port {
            fs::write(dir.join("tld-whois.txt"), format!("test 127.0.0.1:{p}\n")).unwrap();
        }
        Cache { root }
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub fn fixture(path: &str) -> String {
    fs::read_to_string(format!(
        "{}/tests/fixtures/{path}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}
