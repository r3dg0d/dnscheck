//! Local DNS configuration inspectors. Passive: nothing here sends DNS
//! queries or contacts the network.

pub mod interfaces;
pub mod mullvad;
pub mod networkmanager;
pub mod resolv;
pub mod systemd_resolved;

use crate::proc::CmdError;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

/// Root prefix for every file dnscheck reads (`/etc/resolv.conf`,
/// NetworkManager.conf, `/proc/sys`, `/sys/class/net`, `/etc/os-release`).
/// `DNSCHECK_SYSROOT` overrides it for tests and offline analysis of a
/// mounted system; default `/`.
pub fn sysroot() -> PathBuf {
    std::env::var_os("DNSCHECK_SYSROOT")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from("/"))
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    Ok,
    NotInstalled,
    Failed,
    TimedOut,
    #[default]
    NotQueried,
}

/// How a source was read — never confuse "missing" with "clean".
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SourceStatus {
    pub state: SourceState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SourceStatus {
    pub fn ok(method: &str) -> Self {
        Self {
            state: SourceState::Ok,
            method: Some(method.into()),
            error: None,
        }
    }
    pub fn not_installed(program: &str) -> Self {
        Self {
            state: SourceState::NotInstalled,
            method: None,
            error: Some(format!("{program} not found on PATH")),
        }
    }
    pub fn failed(msg: &str) -> Self {
        Self {
            state: SourceState::Failed,
            method: None,
            error: Some(msg.into()),
        }
    }
    pub fn from_error(e: &CmdError) -> Self {
        let state = match e {
            CmdError::NotInstalled { .. } => SourceState::NotInstalled,
            CmdError::TimedOut { .. } => SourceState::TimedOut,
            _ => SourceState::Failed,
        };
        Self {
            state,
            method: None,
            error: Some(e.describe()),
        }
    }
    pub fn is_ok(&self) -> bool {
        self.state == SourceState::Ok
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Platform {
    /// `ID=nixos` in os-release: remediation hints use NixOS options.
    pub nixos: bool,
}

pub fn platform() -> Platform {
    let text = std::fs::read_to_string(sysroot().join("etc/os-release")).unwrap_or_default();
    Platform {
        nixos: text
            .lines()
            .any(|l| l.trim() == "ID=nixos" || l.trim() == "ID=\"nixos\""),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsInspection {
    pub resolv_conf: Option<resolv::ResolvConf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolv_conf_error: Option<String>,
    /// None = resolvectl not installed.
    pub systemd_resolved: Option<systemd_resolved::ResolvedStatus>,
    /// None = nmcli not installed.
    pub network_manager: Option<networkmanager::NmDns>,
    pub interfaces: interfaces::Interfaces,
    pub mullvad: Option<mullvad::MullvadDns>,
    pub platform: Platform,
    pub consistency: Consistency,
}

/// Whether the snapshot was taken while resolver configuration was stable.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Consistency {
    /// "consistent": a re-read after collection matched.
    /// "inconsistent": configuration kept changing; data may mix states.
    pub state: String,
    pub attempts: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct InspectOptions {
    pub timeout: Duration,
    pub include_mullvad: bool,
    pub max_attempts: u32,
}

fn read_resolv() -> (Option<resolv::ResolvConf>, Option<String>) {
    match resolv::parse_resolv_conf(sysroot().join("etc/resolv.conf")) {
        Ok(r) => (Some(r), None),
        Err(e) => (None, Some(format!("{e:#}"))),
    }
}

fn collect_once(o: InspectOptions) -> DnsInspection {
    let (resolv_conf, resolv_conf_error) = read_resolv();
    DnsInspection {
        resolv_conf,
        resolv_conf_error,
        systemd_resolved: systemd_resolved::query(o.timeout),
        network_manager: networkmanager::query(o.timeout),
        interfaces: interfaces::collect(o.timeout),
        mullvad: o.include_mullvad.then(|| mullvad::query(o.timeout)),
        platform: platform(),
        consistency: Consistency::default(),
    }
}

/// Collect a snapshot, then re-read the resolver configuration. If it
/// changed during collection, collect again (up to `max_attempts`) instead
/// of mixing two states; if it never settles, say so.
pub fn inspect(o: InspectOptions) -> DnsInspection {
    let max = o.max_attempts.max(1);
    let mut attempt = 0;
    loop {
        attempt += 1;
        let mut snap = collect_once(o);
        let nm_ok = snap
            .network_manager
            .as_ref()
            .is_some_and(|n| n.source.is_ok());
        let again = quick_fingerprint(o.timeout, nm_ok);
        let stable = again == snap.fingerprint();
        if stable || attempt >= max {
            snap.consistency = Consistency {
                state: if stable { "consistent" } else { "inconsistent" }.into(),
                attempts: attempt,
            };
            if !stable {
                tracing::warn!("DNS configuration changed during inspection {attempt} times");
            }
            return snap;
        }
        tracing::info!("DNS configuration changed during inspection; collecting again");
    }
}

fn quick_fingerprint(timeout: Duration, include_nm: bool) -> String {
    let (resolv_conf, _) = read_resolv();
    let snap = DnsInspection {
        resolv_conf,
        systemd_resolved: systemd_resolved::query_status_only(timeout),
        network_manager: if include_nm {
            networkmanager::query_devices_only(timeout)
        } else {
            None
        },
        ..Default::default()
    };
    snap.fingerprint()
}

impl DnsInspection {
    /// Resolver-relevant state only (no counters or timestamps).
    pub fn fingerprint(&self) -> String {
        let mut parts = Vec::new();
        if let Some(rc) = &self.resolv_conf {
            parts.push(format!("rc:{:?}|{:?}", rc.nameservers, rc.search));
        }
        if let Some(r) = &self.systemd_resolved {
            let scope = |s: &systemd_resolved::ResolvedScope| {
                format!(
                    "{:?}/{:?}/{:?}/{:?}/{:?}/{:?}",
                    s.ifname, s.servers, s.domains, s.default_route, s.dns_over_tls, s.dnssec
                )
            };
            parts.push(format!("rs:{:?}:{}", r.source.state, scope(&r.global)));
            parts.push(format!("fb:{:?}", r.fallback_servers));
            for l in &r.links {
                parts.push(scope(l));
            }
        }
        if let Some(nm) = self.network_manager.as_ref().filter(|n| n.source.is_ok()) {
            for d in &nm.devices {
                parts.push(format!(
                    "nm:{}:{:?}:{:?}:{:?}",
                    d.device, d.ipv4_dns, d.ipv6_dns, d.domains
                ));
            }
        }
        parts.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_ignores_statistics_but_not_servers() {
        let mut a = DnsInspection {
            systemd_resolved: Some(
                systemd_resolved::parse_json_status(include_str!(
                    "../../tests/fixtures/resolvectl_status.json"
                ))
                .unwrap(),
            ),
            ..Default::default()
        };
        let base = a.fingerprint();
        a.systemd_resolved.as_mut().unwrap().statistics = Some(Default::default());
        assert_eq!(base, a.fingerprint());
        a.systemd_resolved.as_mut().unwrap().links[0]
            .servers
            .clear();
        assert_ne!(base, a.fingerprint());
    }
}
