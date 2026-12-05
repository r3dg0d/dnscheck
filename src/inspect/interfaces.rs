//! Interfaces, addresses and routes from `ip -j` (read-only kernel queries).
//!
//! `ip -j -d addr show` gives link kind (wireguard/tun/…) so VPN detection
//! does not rely only on interface names. Default routes show whether IPv6
//! was configured by router advertisements (`proto ra`), which is where
//! RDNSS-learned DNS servers come from.

use super::{sysroot, SourceStatus};
use crate::proc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Interfaces {
    pub source: SourceStatus,
    pub links: Vec<IfaceInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct IfaceInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    pub operstate: Option<String>,
    /// Kernel link kind from `ip -d` (e.g. "wireguard", "tun"), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub ipv4_addrs: Vec<String>,
    pub ipv6_addrs: Vec<String>,
    /// Has a global IPv6 address that is SLAAC/dynamic (RA-derived).
    pub ipv6_dynamic_global: bool,
    pub is_vpn_like: bool,
    pub is_loopback: bool,
    pub default_route_v4: bool,
    pub default_route_v6: bool,
    /// An IPv6 default route installed from router advertisements.
    pub ipv6_ra_default_route: bool,
    /// /proc/sys/net/ipv6/conf/<if>/accept_ra (kernel RA handling; NM handles RA in userspace and sets 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_ra: Option<u8>,
}

impl IfaceInfo {
    pub fn is_up(&self) -> bool {
        // WireGuard and tun links report UNKNOWN while passing traffic.
        matches!(
            self.operstate.as_deref(),
            Some("UP") | Some("up") | Some("UNKNOWN") | Some("unknown")
        ) && !self.is_loopback
    }
}

pub fn collect(timeout: Duration) -> Interfaces {
    let mut ifs = match proc::run("ip", &["-j", "-d", "addr", "show"], timeout) {
        Ok(out) => match parse_ip_addr_json(&out.stdout) {
            Ok(links) => Interfaces {
                source: SourceStatus::ok("ip -j -d addr show"),
                links,
            },
            Err(e) => Interfaces {
                source: SourceStatus::failed(&format!("ip -j output unusable: {e}")),
                links: sysfs_links(),
            },
        },
        Err(e) => Interfaces {
            source: SourceStatus::from_error(&e),
            links: sysfs_links(),
        },
    };
    if ifs.source.is_ok() {
        for (fam, v6) in [("-4", false), ("-6", true)] {
            if let Ok(out) = proc::run("ip", &["-j", fam, "route", "show", "default"], timeout) {
                apply_default_routes(&out.stdout, v6, &mut ifs.links);
            }
        }
    }
    let root = sysroot();
    for l in &mut ifs.links {
        l.accept_ra = std::fs::read_to_string(
            root.join(format!("proc/sys/net/ipv6/conf/{}/accept_ra", l.name)),
        )
        .ok()
        .and_then(|s| s.trim().parse().ok());
    }
    ifs
}

/// Names + operstate only, when `ip` is unavailable. Addresses stay empty
/// and the source is marked not-ok so nothing is inferred from their absence.
fn sysfs_links() -> Vec<IfaceInfo> {
    let mut v = Vec::new();
    if let Ok(rd) = std::fs::read_dir(sysroot().join("sys/class/net")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let operstate = std::fs::read_to_string(e.path().join("operstate"))
                .ok()
                .map(|s| s.trim().to_string());
            v.push(IfaceInfo {
                is_loopback: name == "lo",
                is_vpn_like: looks_vpn(&name, None),
                name,
                operstate,
                ..Default::default()
            });
        }
    }
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

pub fn parse_ip_addr_json(text: &str) -> Result<Vec<IfaceInfo>, String> {
    let v: Value = serde_json::from_str(text.trim()).map_err(|e| e.to_string())?;
    let arr = v.as_array().ok_or("expected array")?;
    let mut out = Vec::new();
    for l in arr {
        let Some(name) = l.get("ifname").and_then(Value::as_str) else {
            continue;
        };
        let kind = l
            .get("linkinfo")
            .and_then(|li| li.get("info_kind"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let link_type = l.get("link_type").and_then(Value::as_str);
        let mut info = IfaceInfo {
            name: name.to_string(),
            ifindex: l
                .get("ifindex")
                .and_then(Value::as_u64)
                .and_then(|i| u32::try_from(i).ok()),
            operstate: l
                .get("operstate")
                .and_then(Value::as_str)
                .map(str::to_string),
            is_loopback: link_type == Some("loopback") || name == "lo",
            is_vpn_like: looks_vpn(name, kind.as_deref())
                || (link_type == Some("none") && kind.is_none()),
            kind,
            ..Default::default()
        };
        for a in l
            .get("addr_info")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let (Some(fam), Some(local)) = (
                a.get("family").and_then(Value::as_str),
                a.get("local").and_then(Value::as_str),
            ) else {
                continue;
            };
            let plen = a.get("prefixlen").and_then(Value::as_u64).unwrap_or(0);
            let s = format!("{local}/{plen}");
            match fam {
                "inet" => info.ipv4_addrs.push(s),
                "inet6" => {
                    let global = a.get("scope").and_then(Value::as_str) == Some("global");
                    let dynamic = a.get("dynamic").and_then(Value::as_bool).unwrap_or(false)
                        || a.get("mngtmpaddr")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                    if global && dynamic {
                        info.ipv6_dynamic_global = true;
                    }
                    info.ipv6_addrs.push(s);
                }
                _ => {}
            }
        }
        out.push(info);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn apply_default_routes(text: &str, v6: bool, links: &mut [IfaceInfo]) {
    let Ok(Value::Array(routes)) = serde_json::from_str::<Value>(text.trim()) else {
        return;
    };
    for r in routes {
        if r.get("dst").and_then(Value::as_str) != Some("default") {
            continue;
        }
        let Some(dev) = r.get("dev").and_then(Value::as_str) else {
            continue;
        };
        let Some(l) = links.iter_mut().find(|l| l.name == dev) else {
            continue;
        };
        if v6 {
            l.default_route_v6 = true;
            if r.get("protocol").and_then(Value::as_str) == Some("ra") {
                l.ipv6_ra_default_route = true;
            }
        } else {
            l.default_route_v4 = true;
        }
    }
}

/// Which interface the kernel would use to reach `addr` (`ip route get`).
/// Purely local: no packet is sent.
pub fn route_get(addr: &str, timeout: Duration) -> Option<String> {
    addr.parse::<std::net::IpAddr>().ok()?;
    let out = proc::run("ip", &["-j", "route", "get", addr], timeout).ok()?;
    parse_route_get(&out.stdout)
}

pub fn parse_route_get(text: &str) -> Option<String> {
    let v: Value = serde_json::from_str(text.trim()).ok()?;
    v.as_array()?
        .first()?
        .get("dev")?
        .as_str()
        .map(str::to_string)
}

pub fn looks_vpn(name: &str, kind: Option<&str>) -> bool {
    if matches!(
        kind,
        Some("wireguard")
            | Some("tun")
            | Some("tap")
            | Some("ipip")
            | Some("gre")
            | Some("ip6tnl")
            | Some("xfrm")
    ) {
        return true;
    }
    let n = name.to_ascii_lowercase();
    [
        "wg",
        "tun",
        "tap",
        "mullvad",
        "tailscale",
        "nordlynx",
        "proton",
        "vpn",
        "ppp",
        "zt",
    ]
    .iter()
    .any(|p| n.starts_with(p))
        || n.contains("wireguard")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vpn_name_detection() {
        assert!(looks_vpn("wg0", None));
        assert!(looks_vpn("tun0", None));
        assert!(looks_vpn("tailscale0", None));
        assert!(looks_vpn("office", Some("wireguard")));
        assert!(!looks_vpn("eth0", None));
        assert!(!looks_vpn("wlan0", Some("bridge")));
    }

    #[test]
    fn parses_ip_json_and_routes() {
        let mut links =
            parse_ip_addr_json(include_str!("../../tests/fixtures/ip_addr.json")).unwrap();
        let wg = links.iter().find(|l| l.name == "wg0").unwrap();
        assert!(wg.is_vpn_like && wg.is_up());
        assert_eq!(wg.kind.as_deref(), Some("wireguard"));
        let eth = links.iter().find(|l| l.name == "eth0").unwrap();
        assert!(!eth.is_vpn_like);
        assert!(eth.ipv6_dynamic_global);
        assert_eq!(eth.ipv4_addrs, vec!["192.0.2.10/24"]);
        assert!(links.iter().find(|l| l.name == "lo").unwrap().is_loopback);
        apply_default_routes(
            r#"[{"dst":"default","gateway":"fe80::1","dev":"eth0","protocol":"ra","metric":100}]"#,
            true,
            &mut links,
        );
        apply_default_routes(
            r#"[{"dst":"default","gateway":"192.0.2.1","dev":"eth0","protocol":"dhcp"}]"#,
            false,
            &mut links,
        );
        let eth = links.iter().find(|l| l.name == "eth0").unwrap();
        assert!(eth.ipv6_ra_default_route && eth.default_route_v6 && eth.default_route_v4);
    }

    #[test]
    fn route_get_parse() {
        assert_eq!(parse_route_get(r#"[{"dst":"192.0.2.53","dev":"wg0","prefsrc":"10.64.0.2","flags":[],"uid":1000,"cache":[]}]"#).as_deref(), Some("wg0"));
        assert_eq!(parse_route_get("[]"), None);
    }
}
