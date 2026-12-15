//! Command line options.

use clap::{ArgAction, Args as ClapArgs, Parser};

// The text after the options in --help, and sections of the man page.
macro_rules! compatibility {
    () => {
        "whois-rs takes the command line of the Debian whois client: -h, -p, -I, -H, \
--verbose, --no-recursion and the RIPE query flags. Without -h, -p, -I or RIPE \
flags it asks the registry's RDAP service first, found through IANA's bootstrap \
files, and falls back to port 43 whois when there is none or it fails."
    };
}
macro_rules! exit_status {
    () => {
        "Exit status: 0 when an answer was printed, 1 when the registry has no such \
object, 2 when a server could not be reached or no server is known, 64 for a \
usage error."
    };
}
macro_rules! environment {
    () => {
        "Environment: WHOIS_OPTIONS holds options read before the command line. \
WHOIS_SERVER is the server for queries that are not a domain, an address or an \
AS number (default whois.arin.net). Cached data lives in \
$XDG_CACHE_HOME/whois-rs (default ~/.cache/whois-rs)."
    };
}

pub const COMPATIBILITY: &str = compatibility!();
pub const EXIT_STATUS: &str = exit_status!();
pub const ENVIRONMENT: &str = environment!();
const AFTER_HELP: &str = concat!(
    compatibility!(),
    "\n\n",
    exit_status!(),
    "\n\n",
    environment!()
);

/// RIPE query flags, passed to RIPE-like servers.
#[derive(ClapArgs, Debug, Default, Clone)]
#[command(next_help_heading = "RIPE query flags (sent to whois.ripe.net and RIPE-like servers)")]
pub struct Ripe {
    /// Find the one level less specific match.
    #[arg(short = 'l')]
    pub one_less: bool,
    /// Find all levels of less specific matches.
    #[arg(short = 'L')]
    pub all_less: bool,
    /// Find all one level more specific matches.
    #[arg(short = 'm')]
    pub one_more: bool,
    /// Find all levels of more specific matches.
    #[arg(short = 'M')]
    pub all_more: bool,
    /// Find the smallest match containing a mnt-irt attribute.
    #[arg(short = 'c')]
    pub irt: bool,
    /// Exact match only.
    #[arg(short = 'x')]
    pub exact: bool,
    /// Brief IP address ranges with abuse contact.
    #[arg(short = 'b')]
    pub brief: bool,
    /// Turn off object filtering (show email addresses).
    #[arg(short = 'B')]
    pub no_filtering: bool,
    /// Turn off grouping of associated objects.
    #[arg(short = 'G')]
    pub no_grouping: bool,
    /// Return DNS reverse delegation objects too.
    #[arg(short = 'd')]
    pub reverse_dns: bool,
    /// Only primary keys are returned.
    #[arg(short = 'K')]
    pub primary_keys: bool,
    /// Turn off recursive look-ups for contact information.
    #[arg(short = 'r')]
    pub no_contacts: bool,
    /// Show the local copy of the domain object even if it has a referral.
    #[arg(short = 'R')]
    pub local_copy: bool,
    /// Also search all the mirrored databases.
    #[arg(short = 'a')]
    pub all_sources: bool,
    /// Inverse look-up for the given attributes.
    #[arg(short = 'i', value_name = "ATTR[,ATTR]...")]
    pub inverse: Option<String>,
    /// Only look for objects of TYPE.
    #[arg(short = 'T', value_name = "TYPE[,TYPE]...")]
    pub types: Option<String>,
    /// Search the database mirrored from SOURCE.
    #[arg(short = 's', value_name = "SOURCE[,SOURCE]...")]
    pub sources: Option<String>,
    /// Find updates from SOURCE from serial FIRST to LAST.
    #[arg(short = 'g', value_name = "SOURCE:FIRST-LAST")]
    pub updates: Option<String>,
    /// Request the template for objects of TYPE.
    #[arg(short = 't', value_name = "TYPE")]
    pub template: Option<String>,
    /// Request the verbose template for objects of TYPE.
    #[arg(short = 'v', value_name = "TYPE")]
    pub verbose_template: Option<String>,
    /// Query server info: version, sources or types.
    #[arg(short = 'q', value_name = "version|sources|types")]
    pub server_info: Option<String>,
}

impl Ripe {
    /// The flags as words, in a fixed order.
    pub fn words(&self) -> Vec<String> {
        let mut w: Vec<String> = [
            (self.one_less, "-l"),
            (self.all_less, "-L"),
            (self.one_more, "-m"),
            (self.all_more, "-M"),
            (self.irt, "-c"),
            (self.exact, "-x"),
            (self.brief, "-b"),
            (self.no_filtering, "-B"),
            (self.no_grouping, "-G"),
            (self.reverse_dns, "-d"),
            (self.primary_keys, "-K"),
            (self.no_contacts, "-r"),
            (self.local_copy, "-R"),
            (self.all_sources, "-a"),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .map(|(_, f)| f.to_string())
        .collect();
        for (v, f) in [
            (&self.inverse, "-i"),
            (&self.types, "-T"),
            (&self.sources, "-s"),
            (&self.updates, "-g"),
            (&self.template, "-t"),
            (&self.verbose_template, "-v"),
            (&self.server_info, "-q"),
        ] {
            if let Some(v) = v {
                w.push(f.to_string());
                w.push(v.clone());
            }
        }
        w
    }

    /// Flags that ask about the server, not about an object.
    pub fn needs_no_object(&self) -> bool {
        self.updates.is_some()
            || self.template.is_some()
            || self.verbose_template.is_some()
            || self.server_info.is_some()
    }
}

/// The documented options. The man page and completions come from this.
#[derive(Parser, Debug)]
#[command(
    name = "whois-rs",
    version,
    about = "Look up domains, IP addresses and AS numbers with RDAP and whois.",
    after_help = AFTER_HELP,
    disable_help_flag = true,
    disable_version_flag = true
)]
pub struct Cli {
    /// Connect to whois server HOST.
    #[arg(short = 'h', long, value_name = "HOST")]
    pub host: Option<String>,

    /// Connect to PORT (whois only).
    #[arg(short = 'p', long, value_name = "PORT")]
    pub port: Option<u16>,

    /// Query whois.iana.org and follow its referral.
    #[arg(short = 'I')]
    pub iana: bool,

    /// Hide legal disclaimers and RDAP notices.
    #[arg(short = 'H')]
    pub hide: bool,

    /// Explain what is being done, on stderr.
    #[arg(long)]
    pub verbose: bool,

    /// Do not follow referrals from registries to registrars.
    #[arg(long)]
    pub no_recursion: bool,

    /// Print the answers as JSON.
    #[arg(long)]
    pub json: bool,

    /// Use RDAP only, never port 43 whois.
    #[arg(long, conflicts_with_all = ["no_rdap", "host", "port", "iana"])]
    pub rdap: bool,

    /// Use port 43 whois only, never RDAP.
    #[arg(long)]
    pub no_rdap: bool,

    /// Seconds to wait for each server.
    #[arg(long, value_name = "SECS", default_value_t = 15,
          value_parser = clap::value_parser!(u64).range(1..=600))]
    pub timeout: u64,

    /// Download IANA's RDAP bootstrap files to the cache and forget cached
    /// TLD whois servers.
    #[arg(long)]
    pub refresh: bool,

    /// Print help.
    #[arg(long, action = ArgAction::Help)]
    pub help: Option<bool>,

    /// Print version.
    #[arg(long, action = ArgAction::Version)]
    pub version: Option<bool>,

    /// Domain, IP address or network, AS number (AS15169) or handle. Several
    /// words are sent as one query, as whois does.
    #[arg(value_name = "OBJECT")]
    pub objects: Vec<String>,

    #[command(flatten)]
    pub ripe: Ripe,
}

/// What the binary parses: the documented options plus hidden packaging
/// flags, which stay out of the man page and completions.
#[derive(Parser, Debug)]
#[command(
    name = "whois-rs",
    version,
    about = "Look up domains, IP addresses and AS numbers with RDAP and whois.",
    after_help = AFTER_HELP,
    disable_help_flag = true,
    disable_version_flag = true
)]
pub struct Args {
    #[command(flatten)]
    pub cli: Cli,

    /// Print the man page and exit.
    #[arg(long, hide = true, exclusive = true)]
    pub man: bool,

    /// Print shell completions for SHELL and exit.
    #[arg(long, hide = true, exclusive = true, value_name = "SHELL")]
    pub completions: Option<clap_complete::Shell>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Args {
        Args::try_parse_from(std::iter::once("whois-rs").chain(args.iter().copied())).unwrap()
    }

    #[test]
    fn command_is_valid() {
        Args::command().debug_assert();
        Cli::command().debug_assert();
    }

    #[test]
    fn whois_style_short_options() {
        let a = parse(&["-h", "whois.ripe.net", "-p", "4343", "-H", "-I", "x"]);
        assert_eq!(a.cli.host.as_deref(), Some("whois.ripe.net"));
        assert_eq!(a.cli.port, Some(4343));
        assert!(a.cli.hide && a.cli.iana);
        assert_eq!(a.cli.objects, ["x"]);
    }

    #[test]
    fn ripe_flags_in_order() {
        let a = parse(&[
            "-BrG", "-T", "inetnum", "-i", "mnt-by", "-s", "RIPE", "-x", "x",
        ]);
        assert_eq!(
            a.cli.ripe.words(),
            [
                "-x", "-B", "-G", "-r", "-i", "mnt-by", "-T", "inetnum", "-s", "RIPE"
            ]
        );
        assert!(!a.cli.ripe.needs_no_object());
        let a = parse(&[
            "-lLmMcbdKRa",
            "-g",
            "RIPE:1-2",
            "-t",
            "person",
            "-v",
            "role",
            "-q",
            "version",
        ]);
        assert_eq!(a.cli.ripe.words().len(), 10 + 8);
        assert!(a.cli.ripe.needs_no_object());
    }

    #[test]
    fn rdap_conflicts() {
        assert!(Args::try_parse_from(["whois-rs", "--rdap", "--no-rdap", "x"]).is_err());
        assert!(Args::try_parse_from(["whois-rs", "--rdap", "-h", "a", "x"]).is_err());
        assert!(Args::try_parse_from(["whois-rs", "--timeout", "0", "x"]).is_err());
    }

    #[test]
    fn objects_after_double_dash() {
        let a = parse(&["-h", "x", "--", "-B", "query"]);
        assert_eq!(a.cli.objects, ["-B", "query"]);
    }
}
