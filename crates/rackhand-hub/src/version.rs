//! Which versions of probes, operators and CLIs a hub accepts (design 5.2, 13): its own minor version and one
//! minor older, any patch. Anything else, or a version that doesn't parse, is refused with `0x12`.

use std::sync::Arc;

use rackhand_release::binary::Version;

/// Whether a client of the version given (empty when it sent none) is taken (D213).
pub type Rule = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// The rule a hub of version `hub` applies to the CLI's contracts: [`accepts`].
pub fn rule(hub: &str) -> Rule {
    let hub = hub.to_string();
    Arc::new(move |client: &str| accepts(&hub, client))
}

/// Whether a hub of version `hub` accepts a client that reports `client`.
pub fn accepts(hub: &str, client: &str) -> bool {
    let (Some(hub), Some(client)) = (Version::parse(hub), Version::parse(client)) else { return false };
    client.0 == hub.0 && (client.1 == hub.1 || client.1.checked_add(1) == Some(hub.1))
}

#[cfg(test)]
mod tests;
