//! Network-domain wildcards over UTF-8 bytes, independent of filesystem semantics.
//! Construction validates and normalizes patterns and expands domain prefixes.
//! Callers normalize candidate hosts before matching. No IDNA conversion is performed.
//! Byte matching preserves the historical globset wildcard semantics.

use anyhow::Result;
use anyhow::anyhow;
use anyhow::ensure;
use std::collections::HashSet;
use std::net::IpAddr;
use std::net::Ipv6Addr;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum GlobalWildcard {
    Allow,
    Reject,
}

#[derive(Clone)]
pub struct DomainPatternSet {
    patterns: Arc<[Vec<u8>]>,
}

impl DomainPatternSet {
    pub(crate) fn new(
        patterns: &[String],
        global_wildcard: GlobalWildcard,
        private_field: Option<&str>,
    ) -> Result<Self> {
        let mut compiled = Vec::new();
        let mut seen = HashSet::new();
        for (index, pattern) in patterns.iter().enumerate() {
            // For a private field, identify the entry without including its
            // value in the error or its source chain.
            let invalid = |reason: &str, detail: std::fmt::Arguments<'_>| match private_field {
                Some(field) => anyhow!("{field}[{index}]: {reason}"),
                None => anyhow!("{reason}{detail}"),
            };
            let invalid_pattern = |reason| invalid(reason, format_args!(": {pattern}"));
            if global_wildcard == GlobalWildcard::Reject
                && is_global_wildcard_domain_pattern(pattern)
            {
                return Err(invalid(
                    "unsupported global wildcard domain pattern",
                    format_args!(
                        " \"*\"; use exact hosts or scoped wildcards like *.example.com or **.example.com"
                    ),
                ));
            }
            let raw = pattern.trim();
            ensure!(
                !raw.contains(['{', '}', '\\', '/']) && !raw.chars().any(char::is_whitespace),
                invalid_pattern("unsupported domain pattern syntax")
            );
            let host = raw
                .strip_prefix("**.")
                .or_else(|| raw.strip_prefix("*."))
                .unwrap_or(raw);
            ensure!(
                !host.contains("**"),
                invalid_pattern("unsupported repeated wildcard")
            );
            if host.contains(['[', ']']) {
                let literal = host.strip_prefix('[').and_then(|s| s.split_once(']'));
                ensure!(
                    literal.is_some_and(|(ip, suffix)| {
                        let normalized = normalize_dns_host_or_ip_literal(ip);
                        let unscoped = normalized.split('%').next().unwrap_or_default();
                        !ip.contains(['[', ']'])
                            && (normalized == "*" || unscoped.parse::<Ipv6Addr>().is_ok())
                            && !suffix.contains(['[', ']'])
                            && (suffix.chars().all(|c| c == '.') || suffix.starts_with(':'))
                    }),
                    invalid_pattern("brackets are only supported for IPv6 literals or [*]")
                );
            }
            let pattern = normalize_pattern(pattern);
            // Supported domain patterns:
            // - "example.com": match the exact host
            // - "*.example.com": match any subdomain (not the apex)
            // - "**.example.com": match the apex and any subdomain
            // - "api?.example.com": match exactly one byte after "api"
            // - "*": match every host when explicitly enabled for allowlist compilation
            for candidate in expand_domain_pattern(&pattern) {
                if !seen.insert(candidate.clone()) {
                    continue;
                }
                ensure!(
                    !candidate.is_empty(),
                    invalid("domain pattern is empty", format_args!(""))
                );
                compiled.push(candidate.into_bytes());
            }
        }
        Ok(Self {
            patterns: compiled.into(),
        })
    }

    pub fn is_match(&self, host: impl AsRef<str>) -> bool {
        let host = host.as_ref();
        // DNS names are case-insensitive; an interface identifier is not.
        let fold_until = unscoped_ip_literal(host).map_or(host.len(), str::len);
        self.patterns
            .iter()
            .any(|pattern| matches(pattern, host.as_bytes(), fold_until))
    }
}

/// Normalize host fragments for policy matching (trim whitespace, strip ports/brackets, lowercase).
pub fn normalize_host(host: &str) -> String {
    let host = host.trim();
    if host.starts_with('[')
        && let Some(end) = host.find(']')
    {
        let literal = &host[1..end];
        // URI literals encode the zone delimiter. The normalized host is
        // unbracketed, so subsequent comparisons preserve a zone such as "250".
        if let Some((ip, scope)) = literal.split_once("%25")
            && let Ok(ip) = ip.parse::<Ipv6Addr>()
        {
            return format!("{ip}%{scope}");
        }
        return normalize_dns_host_or_ip_literal(literal);
    }

    // The proxy stack should typically hand us a host without a port, but be
    // defensive and strip `:port` when there is exactly one `:`.
    if host.bytes().filter(|b| *b == b':').count() == 1 {
        let host = host.split(':').next().unwrap_or_default();
        return normalize_dns_host_or_ip_literal(host);
    }

    // Avoid mangling unbracketed IPv6 literals, but strip trailing dots so fully qualified domain
    // names are treated the same as their dotless variants.
    normalize_dns_host_or_ip_literal(host)
}

fn normalize_dns_host_or_ip_literal(host: &str) -> String {
    if let Some((address, scope)) = host.split_once('%') {
        if let Ok(ip) = address.parse::<IpAddr>() {
            return format!("{ip}%{scope}");
        }
        if address.contains(['*', '?']) {
            return format!("{}%{scope}", address.to_ascii_lowercase());
        }
    }
    let host = host.trim_end_matches('.');
    match host.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => host.to_ascii_lowercase(),
    }
}

pub(crate) fn unscoped_ip_literal(host: &str) -> Option<&str> {
    let (ip, _) = host.split_once('%')?;
    ip.parse::<IpAddr>().ok()?;
    Some(ip)
}

/// Canonical identity of a destination pattern, preserving wildcard prefixes and IPv6 zones.
pub(crate) fn normalize_pattern(pattern: &str) -> String {
    let pattern = pattern.trim();
    if pattern == "*" {
        return "*".to_string();
    }

    let (prefix, remainder) = if let Some(domain) = pattern.strip_prefix("**.") {
        ("**.", domain)
    } else if let Some(domain) = pattern.strip_prefix("*.") {
        ("*.", domain)
    } else {
        ("", pattern)
    };

    let remainder = normalize_host(remainder);
    if prefix.is_empty() {
        remainder
    } else {
        format!("{prefix}{remainder}")
    }
}

pub(crate) fn is_global_wildcard_domain_pattern(pattern: &str) -> bool {
    let normalized = normalize_pattern(pattern);
    expand_domain_pattern(&normalized)
        .iter()
        .any(|candidate| candidate == "*")
}

fn expand_domain_pattern(pattern: &str) -> Vec<String> {
    let pattern = pattern.trim();
    let Some(domain) = pattern
        .strip_prefix("**.")
        .or_else(|| pattern.strip_prefix("*."))
    else {
        return vec![pattern.to_string()];
    };
    let domain = domain.trim();
    if domain.is_empty() {
        return vec![String::new()];
    }
    if pattern.starts_with("**.") {
        vec![domain.to_string(), format!("?*.{domain}")]
    } else {
        vec![format!("?*.{domain}")]
    }
}

// Only the latest star needs retrying: it can absorb any extension that an earlier star could.
// Its retry position advances monotonically, bounding work by O(pattern length * host length).
fn matches(pattern: &[u8], host: &[u8], fold_until: usize) -> bool {
    let (mut p, mut h) = (0, 0);
    let mut star = None;
    while h < host.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p + 1, h));
                p += 1;
            }
            Some(c)
                if *c == b'?'
                    || *c == host[h]
                    || (h < fold_until && c.eq_ignore_ascii_case(&host[h])) =>
            {
                p += 1;
                h += 1;
            }
            _ => match &mut star {
                Some((resume, consumed)) => {
                    *consumed += 1;
                    p = *resume;
                    h = *consumed;
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|c| *c == b'*')
}

#[cfg(test)]
#[path = "domain_matcher_tests.rs"]
mod tests;
