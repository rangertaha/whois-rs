//! A whois client: RDAP first where IANA's bootstrap files know a service,
//! port 43 whois otherwise, following referrals from registries to
//! registrars and between RIRs.

pub mod bootstrap;
pub mod lookup;
pub mod query;
pub mod rdap;
pub mod whois;

pub use bootstrap::Bootstrap;
pub use lookup::{Answer, Error, Lookup, Mode, Options, Report, TldCache};
pub use query::{Kind, Query};
