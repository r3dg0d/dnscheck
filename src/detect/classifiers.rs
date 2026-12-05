//! Classify resolver addresses and redact identifying ones for output.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolverClass {
    LoopbackStub,
    /// RFC 1918 / ULA / CGNAT: LAN router, VPN-internal or overlay resolver.
    Private,
    LinkLocal,
    PublicPrivacy,
    PublicOther,
    /// Matches the user's `known_isp_resolvers` config.
    IspKnown,
    /// Documentation ranges (fixtures/examples).
    Documentation,
    Unknown,
}

impl ResolverClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LoopbackStub => "loopback-stub",
            Self::Private => "private",
            Self::LinkLocal => "link-local",
            Self::PublicPrivacy => "public-privacy",
            Self::PublicOther => "public-other",
            Self::IspKnown => "isp-known",
            Self::Documentation => "documentation",
            Self::Unknown => "unknown-public",
        }
    }

    pub fn notes(self) -> &'static str {
        match self {
            Self::LoopbackStub => "Local stub resolver; the real upstream is configured elsewhere",
            Self::Private => "Private-range resolver (LAN router, VPN-internal or overlay network)",
            Self::LinkLocal => "Link-local resolver (usually the local router)",
            Self::PublicPrivacy => "Well-known public resolver with a published no-logging policy",
            Self::PublicOther => "Well-known public resolver",
            Self::IspKnown => "Listed in your known_isp_resolvers config",
            Self::Documentation => "Documentation address range",
            Self::Unknown => {
                "Public address not in dnscheck's well-known list (often an ISP resolver)"
            }
        }
    }
}

const PRIVACY4: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "94.140.14.14",
    "94.140.15.15",
    "194.242.2.2",
    "194.242.2.3",
    "194.242.2.4",
    "194.242.2.5",
    "194.242.2.9",
];
const PUBLIC4: &[&str] = &[
    "8.8.8.8",
    "8.8.4.4",
    "208.67.222.222",
    "208.67.220.220",
    "4.2.2.1",
    "4.2.2.2",
];
const PRIVACY6: &[&str] = &[
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2620:fe::fe",
    "2620:fe::9",
    "2a07:e340::2",
    "2a07:e340::3",
    "2a07:e340::4",
];
const PUBLIC6: &[&str] = &["2001:4860:4860::8888", "2001:4860:4860::8844"];

/// Extract the IP from `addr`, `addr%zone`, `[v6]:port`, `v4:port`, `addr#name`.
pub fn host_part(addr: &str) -> &str {
    let a = addr.trim();
    let a = a.split('#').next().unwrap_or(a);
    let a = a.split('%').next().unwrap_or(a);
    if let Some(rest) = a.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    if a.matches(':').count() == 1 {
        return a.split(':').next().unwrap_or(a);
    }
    a
}

fn v4_doc(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    matches!(
        (o[0], o[1], o[2]),
        (192, 0, 2) | (198, 51, 100) | (203, 0, 113)
    )
}

fn v6_doc(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] == 0x2001 && s[1] == 0x0db8
}

pub fn classify_resolver(addr: &str) -> ResolverClass {
    classify_with(addr, &[])
}

pub fn classify_with(addr: &str, known_isp: &[String]) -> ResolverClass {
    let host = host_part(addr);
    let Ok(ip) = host.parse::<IpAddr>() else {
        return ResolverClass::Unknown;
    };
    if known_isp
        .iter()
        .any(|k| !k.is_empty() && (host == k || host.starts_with(k.as_str())))
    {
        return ResolverClass::IspKnown;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_loopback() {
                ResolverClass::LoopbackStub
            } else if v4.is_private() || (o[0] == 100 && (64..128).contains(&o[1])) {
                ResolverClass::Private
            } else if v4.is_link_local() {
                ResolverClass::LinkLocal
            } else if v4_doc(v4) {
                ResolverClass::Documentation
            } else if PRIVACY4.contains(&host) {
                ResolverClass::PublicPrivacy
            } else if PUBLIC4.contains(&host) {
                ResolverClass::PublicOther
            } else {
                ResolverClass::Unknown
            }
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let canon = v6.to_string();
            if v6.is_loopback() {
                ResolverClass::LoopbackStub
            } else if seg0 & 0xffc0 == 0xfe80 {
                ResolverClass::LinkLocal
            } else if seg0 & 0xfe00 == 0xfc00 {
                ResolverClass::Private
            } else if v6_doc(v6) {
                ResolverClass::Documentation
            } else if PRIVACY6.contains(&canon.as_str()) {
                ResolverClass::PublicPrivacy
            } else if PUBLIC6.contains(&canon.as_str()) {
                ResolverClass::PublicOther
            } else {
                ResolverClass::Unknown
            }
        }
    }
}

/// Address as shown in output. Public addresses outside the well-known
/// resolver list (e.g. an ISP resolver, or a router's global IPv6 address
/// that embeds your prefix) are redacted unless `reveal` is set.
pub fn display_addr(addr: &str, reveal: bool) -> String {
    if reveal {
        return addr.to_string();
    }
    let host = host_part(addr);
    match (classify_resolver(addr), host.parse::<IpAddr>()) {
        (ResolverClass::Unknown, Ok(IpAddr::V4(_))) => "redacted-ipv4".into(),
        (ResolverClass::Unknown, Ok(IpAddr::V6(_))) => "redacted-ipv6".into(),
        (ResolverClass::Unknown, Err(_)) => "redacted".into(),
        _ => addr.to_string(),
    }
}

pub fn family(addr: &str) -> &'static str {
    if host_part(addr).contains(':') {
        "ipv6"
    } else {
        "ipv4"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common() {
        assert_eq!(classify_resolver("127.0.0.53"), ResolverClass::LoopbackStub);
        assert_eq!(classify_resolver("192.168.1.1"), ResolverClass::Private);
        assert_eq!(classify_resolver("10.64.0.1"), ResolverClass::Private);
        assert_eq!(classify_resolver("100.100.100.100"), ResolverClass::Private);
        assert_eq!(classify_resolver("1.1.1.1"), ResolverClass::PublicPrivacy);
        assert_eq!(classify_resolver("8.8.8.8"), ResolverClass::PublicOther);
        assert_eq!(classify_resolver("fe80::1%3"), ResolverClass::LinkLocal);
        assert_eq!(classify_resolver("fd00::53"), ResolverClass::Private);
        assert_eq!(
            classify_resolver("2001:db8::1"),
            ResolverClass::Documentation
        );
        assert_eq!(
            classify_resolver("2620:fe::fe"),
            ResolverClass::PublicPrivacy
        );
        assert_eq!(
            classify_resolver("[2606:4700:4700::1111]:853"),
            ResolverClass::PublicPrivacy
        );
        assert_eq!(
            classify_resolver("203.0.113.9:53"),
            ResolverClass::Documentation
        );
        assert_eq!(classify_resolver("2a00:1::1"), ResolverClass::Unknown);
    }

    #[test]
    fn known_isp_config_applies() {
        assert_eq!(
            classify_with("203.0.113.9", &["203.0.113.".into()]),
            ResolverClass::IspKnown
        );
    }

    #[test]
    fn redaction() {
        // A router's global IPv6 address embeds the user's prefix.
        assert_eq!(display_addr("2a00:1:2:3::1", false), "redacted-ipv6");
        assert_eq!(display_addr("2a00:1:2:3::1", true), "2a00:1:2:3::1");
        assert_eq!(display_addr("1.1.1.1", false), "1.1.1.1");
        assert_eq!(display_addr("192.168.1.1", false), "192.168.1.1");
        assert_eq!(display_addr("2001:db8::1", false), "2001:db8::1");
    }
}
