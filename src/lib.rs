//! A whois client: RDAP first where IANA's bootstrap files know a service,
//! port 43 whois otherwise, following referrals from registries to
//! registrars and between RIRs.

pub mod bootstrap;
pub mod query;
pub mod whois;

pub use bootstrap::Bootstrap;
pub use query::{Kind, Query};
