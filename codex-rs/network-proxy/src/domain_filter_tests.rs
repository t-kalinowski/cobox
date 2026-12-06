use super::*;
use crate::NetworkProxy;
use crate::RemoteNetworkProxyConfig;
use crate::RemoteNetworkProxyLaunchConfig;
use pretty_assertions::assert_eq;

fn filtered_state(
    ordinary: &[&str],
    allowed: Option<&[&str]>,
    denied: &[&str],
) -> Result<NetworkProxyState> {
    let mut config = NetworkProxyConfig {
        enabled: true,
        allow_local_binding: Some(true),
        allow_upstream_proxy: false,
        ..NetworkProxyConfig::default()
    };
    let patterns = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
    config.set_allowed_domains(patterns(ordinary));
    NetworkProxyState::from_remote_launch_config_with_domain_filter(
        RemoteNetworkProxyLaunchConfig::new(RemoteNetworkProxyConfig::from_effective_config(
            &config,
        )?),
        crate::Platform::native(),
        NetworkProxyDomainFilter::compile(allowed.map(patterns).as_deref(), &patterns(denied))?,
    )
}

#[tokio::test]
async fn ipv6_wildcard_prefixes_match_equivalent_destination_spellings() -> Result<()> {
    let state = filtered_state(&["*"], Some(&["2001:0db8:*"]), &["2001:0db8:0001:*"])?;
    for host in ["2001:db8::17", "[2001:0DB8:0:0:0:0:0:17]"] {
        assert_eq!(
            state.host_blocked(host, 443).await?,
            HostBlockDecision::Allowed
        );
    }
    assert_eq!(
        state.host_blocked("2001:db8:1::17", 443).await?,
        HostBlockDecision::Blocked(HostBlockReason::Denied)
    );
    let zero_prefix = filtered_state(&["*"], Some(&["2001:0db8:0000:*"]), &[])?;
    assert_eq!(
        zero_prefix.host_blocked("2001:db8::17", 443).await?,
        HostBlockDecision::Allowed
    );
    assert_eq!(
        zero_prefix.host_blocked("2001:db8:1::17", 443).await?,
        HostBlockDecision::Blocked(HostBlockReason::Denied)
    );
    Ok(())
}

#[tokio::test]
async fn executor_domain_filter_intersects_hostnames_and_honors_denials() -> Result<()> {
    let state = filtered_state(
        &["api?.posit.co"],
        Some(&["*1.posit.co"]),
        &["api11.posit.co"],
    )?;
    for (host, expected) in [
        ("API1.POSIT.CO.", HostBlockDecision::Allowed),
        (
            "api2.posit.co",
            HostBlockDecision::Blocked(HostBlockReason::Denied),
        ),
        (
            "api11.posit.co",
            HostBlockDecision::Blocked(HostBlockReason::Denied),
        ),
        (
            "other1.posit.co",
            HostBlockDecision::Blocked(HostBlockReason::NotAllowed),
        ),
    ] {
        assert_eq!(state.host_blocked(host, 443).await?, expected, "{host}");
    }
    let denied = filtered_state(&["*"], None, &["secret.example"])?;
    assert_eq!(
        denied.host_blocked("secret.example", 443).await?,
        HostBlockDecision::Blocked(HostBlockReason::Denied)
    );
    let empty = filtered_state(&["*"], Some(&[]), &[])?;
    assert_eq!(
        empty.host_blocked("example.org", 443).await?,
        HostBlockDecision::Blocked(HostBlockReason::Denied)
    );
    Ok(())
}

#[tokio::test]
async fn executor_domain_filter_matches_ipv6_addresses_and_preserves_scope() -> Result<()> {
    let expanded = "2001:0DB8:0000:0000:0000:0000:0000:0001";
    let compressed = "2001:db8::1";
    let state = filtered_state(&[expanded], Some(&[compressed]), &[])?;
    for candidate in [expanded, compressed] {
        assert_eq!(
            state.host_blocked(candidate, /*port*/ 443).await?,
            HostBlockDecision::Allowed
        );
    }
    let state = filtered_state(&["*"], None, &[expanded, "[fe80::1%25labA]"])?;
    for candidate in [compressed, "[FE80:0:0:0:0:0:0:1%labA]"] {
        assert_eq!(
            state.host_blocked(candidate, /*port*/ 443).await?,
            HostBlockDecision::Blocked(HostBlockReason::Denied)
        );
    }
    for candidate in ["fe80::1%labB", "fe80::1%laba", "fe80::1"] {
        assert_eq!(
            state.host_blocked(candidate, /*port*/ 443).await?,
            HostBlockDecision::Allowed
        );
    }
    let state = filtered_state(&["*"], None, &["[fe80::1%25250]", "fe80::2%25"])?;
    for candidate in ["fe80::1%250", "[fe80::1%25250]", "[fe80::2%2525]"] {
        assert_eq!(
            state.host_blocked(candidate, /*port*/ 443).await?,
            HostBlockDecision::Blocked(HostBlockReason::Denied)
        );
    }
    for candidate in ["fe80::1%0", "fe80::2", "fe80::2%250"] {
        assert_eq!(
            state.host_blocked(candidate, /*port*/ 443).await?,
            HostBlockDecision::Allowed
        );
    }
    Ok(())
}

#[tokio::test]
async fn filtered_proxy_keeps_its_filter_local_to_the_launch() -> Result<()> {
    let state = Arc::new(filtered_state(&["*"], Some(&["*.example.com"]), &[])?);
    let proxy = NetworkProxy::builder()
        .state(Arc::clone(&state))
        .managed_proxy_routing(crate::ManagedProxyRouting::DedicatedListeners)
        .build()
        .await?;
    let prepared = proxy.prepare_for_optional_environment(
        HashMap::from([("YARN_NO_PROXY".to_string(), "*".to_string())]),
        /*environment_id*/ None,
    )?;
    assert!(prepared.sandbox_context.allow_local_binding);
    for name in crate::NO_PROXY_ENV_KEYS {
        assert_eq!(prepared.env[*name], "", "{name}");
    }
    assert!(!prepared.env.contains_key("YARN_NO_PROXY"));
    assert!(
        proxy
            .remote_launch_config(LocalBindingPolicy::DefaultFalse)
            .await
            .is_err()
    );
    assert!(
        state
            .replace_config_state(build_config_state(
                state.current_cfg().await?,
                NetworkProxyConstraints::default(),
                crate::Platform::native(),
            )?)
            .await
            .is_err()
    );
    Ok(())
}

#[test]
fn domain_filter_rejects_invalid_patterns_at_setup() {
    assert!(NetworkProxyDomainFilter::compile(Some(&["example.com/path".into()]), &[]).is_err());
    assert!(NetworkProxyDomainFilter::compile(None, &["*".into()]).is_err());
    assert!(
        NetworkProxyDomainFilter::compile(None, &[])
            .unwrap()
            .is_none()
    );
}

#[test]
fn managed_domain_rules_preserve_ipv6_zone_identity() {
    let required = "[fe80::1%25LabA]".to_string();
    for expansion in [None, Some(false), Some(true)] {
        let constraints = NetworkProxyConstraints {
            denied_domains: Some(vec![required.clone()]),
            denylist_expansion_enabled: expansion,
            ..Default::default()
        };
        let mut config = NetworkProxyConfig::default();
        config.set_denied_domains(vec!["fe80:0:0:0:0:0:0:1%LabA".into()]);
        validate_policy_against_constraints(&config, &constraints).unwrap();
        config.set_denied_domains(vec!["[fe80::1%25laba]".into()]);
        assert!(validate_policy_against_constraints(&config, &constraints).is_err());

        let constraints = NetworkProxyConstraints {
            allowed_domains: Some(vec![required.clone()]),
            allowlist_expansion_enabled: expansion,
            ..Default::default()
        };
        let mut config = NetworkProxyConfig::default();
        config.set_allowed_domains(vec!["fe80:0:0:0:0:0:0:1%LabA".into()]);
        validate_policy_against_constraints(&config, &constraints).unwrap();
        config.set_allowed_domains(vec!["[fe80::1%25laba]".into()]);
        assert!(validate_policy_against_constraints(&config, &constraints).is_err());
    }
}

#[tokio::test]
async fn scoped_destination_patterns_preserve_interface_case() -> Result<()> {
    let state = filtered_state(&["*"], Some(&["FE80::*%LabA"]), &[])?;
    assert_eq!(
        state.host_blocked("fe80::1%LabA", 443).await?,
        HostBlockDecision::Allowed
    );
    Ok(())
}

#[test]
fn managed_allowlist_accepts_equivalent_bracketed_address_with_port() {
    let mut config = NetworkProxyConfig::default();
    config.set_allowed_domains(vec!["[2001:db8::1]:443".into()]);
    let constraints = NetworkProxyConstraints {
        allowed_domains: Some(vec!["2001:db8::1".into()]),
        ..Default::default()
    };
    validate_policy_against_constraints(&config, &constraints).unwrap();
}

#[test]
fn fixed_allowlist_accepts_a_normalized_deny_override() {
    let mut config = NetworkProxyConfig::default();
    config.set_allowed_domains(vec!["example.org".into()]);
    config.set_denied_domains(vec!["example.org.".into()]);
    let constraints = NetworkProxyConstraints {
        allowed_domains: Some(vec!["example.org".into()]),
        allowlist_expansion_enabled: Some(false),
        ..Default::default()
    };
    validate_policy_against_constraints(&config, &constraints).unwrap();
}

#[tokio::test]
async fn proxy_reconfiguration_logs_a_change_of_interface_name() -> Result<()> {
    let output = tempfile::NamedTempFile::new()?;
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(std::sync::Mutex::new(output.reopen()?))
        .finish();
    let _capture = tracing::subscriber::set_default(subscriber);
    let state = filtered_state(&["fe80::1%LabA"], None, &[])?;
    let mut config = state.current_cfg().await?;
    config.set_allowed_domains(vec!["fe80::1%laba".into()]);
    state
        .replace_config_state(build_config_state(
            config,
            NetworkProxyConstraints::default(),
            crate::Platform::native(),
        )?)
        .await?;
    let changes = std::fs::read_to_string(output.path())?;
    assert!(
        changes.contains("config entry added to allowlist: fe80::1%laba"),
        "{changes}"
    );
    assert!(
        changes.contains("config entry removed from allowlist: fe80::1%LabA"),
        "{changes}"
    );
    Ok(())
}

#[test]
fn domain_filter_accepts_a_deny_only_unix_socket_map() -> Result<()> {
    let mut proxy = RemoteNetworkProxyConfig::from_effective_config(&NetworkProxyConfig {
        enabled: true,
        allow_upstream_proxy: false,
        ..NetworkProxyConfig::default()
    })?;
    proxy.unix_sockets = Some(serde_json::from_value(serde_json::json!({
        "/example.sock": "deny"
    }))?);
    NetworkProxyState::from_remote_launch_config_with_domain_filter(
        RemoteNetworkProxyLaunchConfig::new(proxy),
        crate::Platform::native(),
        NetworkProxyDomainFilter::compile(Some(&[]), &[])?,
    )?;
    Ok(())
}
