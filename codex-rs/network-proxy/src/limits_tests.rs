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
    let patterns = |names: &[&str]| {
        names
            .iter()
            .map(|name| name.to_string())
            .collect::<Vec<_>>()
    };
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
