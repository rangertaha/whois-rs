mod cli;

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

use clap::{CommandFactory, Parser};

use cli::{Args, Cli};
use whois_rs::bootstrap::{self, FILES, IANA_BASE};
use whois_rs::rdap::{Http, HttpGet};
use whois_rs::whois::Tcp;
use whois_rs::{Bootstrap, Lookup, Mode, Options, TldCache};

const BIN: &str = "whois-rs";

/// Exit status when the registry has no such object.
const NO_MATCH: i32 = 1;
/// Exit status when a server could not be reached or none is known.
const FAILED: i32 = 2;
/// Exit status for a usage error (sysexits' EX_USAGE).
const USAGE: i32 = 64;

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let args = match Args::try_parse_from(argv()) {
        Ok(a) => a,
        Err(e) => {
            let code = if e.use_stderr() { USAGE } else { 0 };
            let _ = e.print();
            return code;
        }
    };
    if args.man {
        return finish(man_page().and_then(|p| print(&p)));
    }
    if let Some(shell) = args.completions {
        // Generated into memory: writing straight to stdout panics on errors.
        let mut script = Vec::new();
        clap_complete::generate(shell, &mut Cli::command(), BIN, &mut script);
        return finish(print(&script));
    }
    let cli = args.cli;
    let timeout = Duration::from_secs(cli.timeout);
    let cache = cache_dir();

    if cli.refresh {
        match refresh(cache.as_ref(), timeout) {
            Ok(msg) => eprintln!("{msg}"),
            Err(e) => {
                eprintln!("{BIN}: {e}");
                return FAILED;
            }
        }
        if cli.objects.is_empty() && cli.ripe.words().is_empty() {
            return 0;
        }
    }

    let input = cli.objects.join(" ");
    if input.trim().is_empty() && !cli.ripe.needs_no_object() {
        eprintln!("{BIN}: no object to look up\nTry '{BIN} --help' for more information.");
        return USAGE;
    }

    let opts = Options {
        host: cli.host.clone(),
        port: cli.port,
        iana: cli.iana,
        hide: cli.hide,
        recursion: !cli.no_recursion,
        mode: if cli.rdap {
            Mode::Rdap
        } else if cli.no_rdap {
            Mode::Whois
        } else {
            Mode::Auto
        },
        flags: cli.ripe.words(),
        timeout,
        default_server: env::var("WHOIS_SERVER")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "whois.arin.net".to_string()),
        ..Options::default()
    };
    let boot = Bootstrap::load(cache.as_deref());
    let mut log: Box<dyn Write> = if cli.verbose {
        Box::new(io::stderr())
    } else {
        Box::new(io::sink())
    };
    let mut lookup = Lookup {
        opts,
        bootstrap: &boot,
        tlds: TldCache::new(cache.map(|d| d.join("tld-whois.txt"))),
        conn: &Tcp,
        http: &Http,
        log: &mut log,
    };
    match lookup.run(&input) {
        Ok(report) => {
            let out = if cli.json {
                serde_json::to_string_pretty(&report).expect("a report serializes") + "\n"
            } else {
                report.text()
            };
            match print(out.as_bytes()) {
                Ok(()) if report.found => 0,
                Ok(()) => NO_MATCH,
                Err(e) => {
                    eprintln!("{BIN}: {e}");
                    FAILED
                }
            }
        }
        Err(e) => {
            eprintln!("{BIN}: {e}");
            FAILED
        }
    }
}

/// The command line with WHOIS_OPTIONS put in front of the arguments.
fn argv() -> Vec<OsString> {
    let mut args: Vec<OsString> = env::args_os().collect();
    if let Ok(extra) = env::var("WHOIS_OPTIONS") {
        let at = 1.min(args.len());
        args.splice(at..at, extra.split_whitespace().map(OsString::from));
    }
    args
}

/// $XDG_CACHE_HOME/whois-rs, or ~/.cache/whois-rs.
fn cache_dir() -> Option<PathBuf> {
    let base = env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".cache"))
        })?;
    Some(base.join(BIN))
}

/// Downloads the bootstrap files into the cache and drops cached TLD
/// servers.
fn refresh(cache: Option<&PathBuf>, timeout: Duration) -> Result<String, String> {
    let dir = cache.ok_or("no cache directory: set XDG_CACHE_HOME or HOME")?;
    let mut texts = Vec::new();
    for f in FILES {
        let url = format!("{IANA_BASE}{f}");
        let resp = Http.get(&url, timeout).map_err(|e| format!("{url}: {e}"))?;
        if resp.status != 200 {
            return Err(format!("{url}: HTTP {}", resp.status));
        }
        texts.push(resp.body);
    }
    bootstrap::save(dir, [&texts[0], &texts[1], &texts[2], &texts[3]])
        .map_err(|e| format!("{e:#}"))?;
    let _ = fs::remove_file(dir.join("tld-whois.txt"));
    let b = Bootstrap::load(Some(dir));
    Ok(format!(
        "Saved IANA's RDAP bootstrap files (DNS published {}) to {}",
        b.published[0],
        dir.display()
    ))
}

fn man_page() -> io::Result<Vec<u8>> {
    let man = clap_mangen::Man::new(Cli::command());
    let mut page = Vec::new();
    man.render_title(&mut page)?;
    man.render_name_section(&mut page)?;
    man.render_synopsis_section(&mut page)?;
    man.render_description_section(&mut page)?;
    man.render_options_section(&mut page)?;
    for (title, text) in [
        ("COMPATIBILITY", cli::COMPATIBILITY),
        ("EXIT STATUS", cli::EXIT_STATUS),
        ("ENVIRONMENT", cli::ENVIRONMENT),
    ] {
        // Escape backslashes, dashes (so options copy as typed), and dots
        // that would start a request.
        let text = text
            .replace('\\', "\\e")
            .replace('-', "\\-")
            .replace("\n.", "\n\\&.");
        page.extend_from_slice(format!(".SH {title}\n.PP\n{text}\n").as_bytes());
    }
    page.extend_from_slice(
        b".SH SEE ALSO\n.PP\nwhois(1), RFC 3912, RFC 9082, RFC 9083, RFC 9224\n",
    );
    man.render_version_section(&mut page)?;
    Ok(page)
}

fn print(bytes: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        r => r,
    }
}

fn finish(r: io::Result<()>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{BIN}: {e}");
            FAILED
        }
    }
}
