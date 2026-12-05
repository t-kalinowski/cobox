use crate::domain_matcher::DomainPatternSet;
use crate::policy::compile_allowlist;
use crate::policy::compile_denylist;
use anyhow::Context;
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
                .map(compile_allowlist)
                .transpose()
                .context("invalid domain allowlist in the sandbox permission ceiling")?,
            denied_domains: compile_denylist(denied)
                .context("invalid domain denylist in the sandbox permission ceiling")?,
        }))
    }
}
