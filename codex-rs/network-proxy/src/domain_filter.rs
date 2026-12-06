use crate::domain_matcher::DomainPatternSet;
use crate::domain_matcher::GlobalWildcard;
use anyhow::Result;

/// An additional hostname check for one executor-local proxy. Each destination
/// must pass both this filter and the proxy's ordinary policy.
pub struct NetworkProxyDomainFilter {
    pub(crate) allowed_domains: Option<DomainPatternSet>,
    pub(crate) denied_domains: DomainPatternSet,
}

impl NetworkProxyDomainFilter {
    /// An omitted allowlist adds no restriction. An empty allowlist denies every host.
    pub fn compile(allowed: Option<&[String]>, denied: &[String]) -> Result<Option<Self>> {
        if allowed.is_none() && denied.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            allowed_domains: allowed
                .map(|patterns| {
                    DomainPatternSet::new(
                        patterns,
                        GlobalWildcard::Allow,
                        Some("sandbox permission ceiling network.domains.allow_only"),
                    )
                })
                .transpose()?,
            denied_domains: DomainPatternSet::new(
                denied,
                GlobalWildcard::Reject,
                Some("sandbox permission ceiling network.domains.deny"),
            )?,
        }))
    }
}
