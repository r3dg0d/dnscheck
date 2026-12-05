//! NetworkManager DNS via `nmcli` (bounded) and NetworkManager.conf.
//!
//! - `nmcli device show`: runtime DNS per device (what NM pushed to the
//!   resolver, including DHCP/RA-learned servers).
//! - `nmcli connection show uuid …`: configured DNS policy per active
//!   connection (method, static servers, ignore-auto-dns, dns-priority).
//! - `nmcli general`: NM's own connectivity verdict (includes captive-portal
//!   detection when NM's connectivity checking is enabled). dnscheck only
//!   reads that verdict; it does not trigger a check.
//! - NetworkManager.conf + conf.d: the `dns=` and `rc-manager=` modes.

use super::{sysroot, SourceStatus};
use crate::proc::{self, CmdError, CmdOutput};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct NmDns {
    pub source: SourceStatus,
    pub devices: Vec<NmDevice>,
    pub connections: Vec<NmConnectionDns>,
    /// "full", "limited", "portal", "none" or "unknown" (as NM reports it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connectivity: Option<String>,
    /// `[main] dns=` from NetworkManager.conf (+ conf.d); None = not set (NM default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rc_manager: Option<String>,
    /// First error from a detail query; earlier results are kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct NmDevice {
    pub device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    pub ipv4_dns: Vec<String>,
    pub ipv6_dns: Vec<String>,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct NmConnectionDns {
    pub name: String,
    pub uuid: Option<String>,
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conn_type: Option<String>,
    /// Runtime servers for this connection (IP4.DNS / IP6.DNS).
    pub ipv4_dns: Vec<String>,
    pub ipv6_dns: Vec<String>,
    /// Statically configured servers (ipv4.dns / ipv6.dns settings).
    #[serde(default)]
    pub ipv4_dns_configured: Vec<String>,
    #[serde(default)]
    pub ipv6_dns_configured: Vec<String>,
    pub ipv4_method: Option<String>,
    pub ipv6_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_ignore_auto_dns: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_ignore_auto_dns: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_dns_priority: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_dns_priority: Option<i32>,
    /// connection.dns-over-tls: -1 default, 0 no, 1 opportunistic, 2 yes (as text from nmcli).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_over_tls: Option<String>,
}

const DETAIL_FIELDS: &str = "IP4.DNS,IP6.DNS,ipv4.method,ipv6.method,ipv4.dns,ipv6.dns,\
ipv4.ignore-auto-dns,ipv6.ignore-auto-dns,ipv4.dns-priority,ipv6.dns-priority,connection.dns-over-tls";

const DEVICE_FIELDS: &str =
    "GENERAL.DEVICE,GENERAL.TYPE,GENERAL.STATE,GENERAL.CONNECTION,IP4.DNS,IP6.DNS,IP4.DOMAIN,IP6.DOMAIN";

/// `None` when nmcli is not installed.
pub fn query(timeout: Duration) -> Option<NmDns> {
    proc::which("nmcli")?;
    let mut nm = query_with(|args| proc::run_any_status("nmcli", args, timeout));
    let (dns, rc) = read_nm_conf(&sysroot());
    nm.dns_mode = dns;
    nm.rc_manager = rc;
    Some(nm)
}

/// Runtime device DNS only (used for the consistency re-read).
pub fn query_devices_only(timeout: Duration) -> Option<NmDns> {
    proc::which("nmcli")?;
    let mut nm = NmDns::default();
    match proc::run(
        "nmcli",
        &[
            "--mode",
            "multiline",
            "--terse",
            "--escape",
            "no",
            "--fields",
            DEVICE_FIELDS,
            "device",
            "show",
        ],
        timeout,
    ) {
        Ok(o) => {
            nm.source = SourceStatus::ok("nmcli device show");
            nm.devices = parse_device_show(&o.stdout);
        }
        Err(e) => nm.source = SourceStatus::from_error(&e),
    }
    Some(nm)
}

pub fn query_with<R>(mut run: R) -> NmDns
where
    R: FnMut(&[&str]) -> Result<CmdOutput, CmdError>,
{
    let mut result = NmDns {
        source: SourceStatus::ok("nmcli"),
        ..Default::default()
    };

    let listed = match run(&[
        "-t",
        "-f",
        "NAME,UUID,DEVICE,TYPE",
        "connection",
        "show",
        "--active",
    ]) {
        Ok(o) if o.status.success() => o.stdout,
        Ok(o) => {
            let e = o.stderr.trim().to_string();
            result.source = SourceStatus::failed(&format!("nmcli connection show --active: {e}"));
            result.raw_error = Some(e);
            return result;
        }
        Err(e) => {
            result.source = SourceStatus::from_error(&e);
            result.raw_error = Some(e.describe());
            return result;
        }
    };

    for line in listed.lines() {
        if line.is_empty() {
            continue;
        }
        let parts = split_escaped_fields(line);
        if parts.len() != 4 || parts[1].is_empty() {
            continue;
        }
        let mut conn = NmConnectionDns {
            name: parts[0].clone(),
            uuid: Some(parts[1].clone()),
            device: Some(parts[2].clone()).filter(|s| !s.is_empty()),
            conn_type: Some(parts[3].clone()).filter(|s| !s.is_empty()),
            ..Default::default()
        };
        match run(&[
            "--mode",
            "multiline",
            "--terse",
            "--escape",
            "no",
            "--fields",
            DETAIL_FIELDS,
            "connection",
            "show",
            "uuid",
            &parts[1],
        ]) {
            Ok(d) if d.status.success() => parse_nmcli_detail(&d.stdout, &mut conn),
            Ok(d) => {
                result
                    .raw_error
                    .get_or_insert_with(|| d.stderr.trim().to_string());
            }
            Err(e) => {
                result.raw_error.get_or_insert_with(|| e.describe());
            }
        }
        result.connections.push(conn);
    }

    match run(&[
        "--mode",
        "multiline",
        "--terse",
        "--escape",
        "no",
        "--fields",
        DEVICE_FIELDS,
        "device",
        "show",
    ]) {
        Ok(d) if d.status.success() => result.devices = parse_device_show(&d.stdout),
        Ok(d) => {
            result
                .raw_error
                .get_or_insert_with(|| d.stderr.trim().to_string());
        }
        Err(e) => {
            result.raw_error.get_or_insert_with(|| e.describe());
        }
    }

    if let Ok(g) = run(&["-t", "-f", "CONNECTIVITY", "general"]) {
        if g.status.success() {
            result.connectivity = g
                .stdout
                .lines()
                .next()
                .map(|l| l.trim().to_string())
                .filter(|s| !s.is_empty());
        }
    }
    result
}

fn strip_index(key: &str) -> &str {
    match key.split_once('[') {
        Some((base, idx))
            if idx
                .strip_suffix(']')
                .is_some_and(|i| i.parse::<usize>().is_ok()) =>
        {
            base
        }
        _ => key,
    }
}

fn parse_bool(v: &str) -> Option<bool> {
    match v {
        "yes" | "true" => Some(true),
        "no" | "false" => Some(false),
        _ => None,
    }
}

/// Parse labelled terse multiline fields (escaping disabled).
pub fn parse_nmcli_detail(text: &str, conn: &mut NmConnectionDns) {
    for line in text.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = strip_index(key.trim());
        let val = val.trim();
        if val.is_empty() || val == "--" {
            continue;
        }
        match key {
            "IP4.DNS" => push_dns(&mut conn.ipv4_dns, val),
            "IP6.DNS" => push_dns(&mut conn.ipv6_dns, val),
            "ipv4.dns" => push_dns(&mut conn.ipv4_dns_configured, val),
            "ipv6.dns" => push_dns(&mut conn.ipv6_dns_configured, val),
            "ipv4.method" => conn.ipv4_method = Some(val.to_string()),
            "ipv6.method" => conn.ipv6_method = Some(val.to_string()),
            "ipv4.ignore-auto-dns" => conn.ipv4_ignore_auto_dns = parse_bool(val),
            "ipv6.ignore-auto-dns" => conn.ipv6_ignore_auto_dns = parse_bool(val),
            "ipv4.dns-priority" => conn.ipv4_dns_priority = val.parse().ok(),
            "ipv6.dns-priority" => conn.ipv6_dns_priority = val.parse().ok(),
            "connection.dns-over-tls" => conn.dns_over_tls = Some(val.to_string()),
            _ => {}
        }
    }
}

/// Parse `nmcli --mode multiline --terse device show` (one block per device).
pub fn parse_device_show(text: &str) -> Vec<NmDevice> {
    let mut out: Vec<NmDevice> = Vec::new();
    for line in text.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = strip_index(key.trim());
        let val = val.trim();
        if key == "GENERAL.DEVICE" {
            out.push(NmDevice {
                device: val.to_string(),
                ..Default::default()
            });
            continue;
        }
        let Some(dev) = out.last_mut() else { continue };
        if val.is_empty() || val == "--" {
            continue;
        }
        match key {
            "GENERAL.TYPE" => dev.device_type = Some(val.to_string()),
            "GENERAL.STATE" => dev.state = Some(val.to_string()),
            "GENERAL.CONNECTION" => dev.connection = Some(val.to_string()),
            "IP4.DNS" => push_dns(&mut dev.ipv4_dns, val),
            "IP6.DNS" => push_dns(&mut dev.ipv6_dns, val),
            "IP4.DOMAIN" | "IP6.DOMAIN" if !dev.domains.iter().any(|d| d == val) => {
                dev.domains.push(val.to_string());
            }
            _ => {}
        }
    }
    out.retain(|d| !d.device.is_empty());
    out
}

/// Read `[main] dns=` and `rc-manager=` following NM's precedence:
/// /usr/lib/NetworkManager/conf.d, NetworkManager.conf, /run/…/conf.d, /etc/…/conf.d
/// (later wins; files within a directory in lexical order).
pub fn read_nm_conf(root: &Path) -> (Option<String>, Option<String>) {
    let dir_files = |dir: &str| -> Vec<std::path::PathBuf> {
        let mut v: Vec<_> = std::fs::read_dir(root.join(dir))
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().is_some_and(|e| e == "conf"))
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    };
    let mut files = dir_files("usr/lib/NetworkManager/conf.d");
    files.push(root.join("etc/NetworkManager/NetworkManager.conf"));
    files.extend(dir_files("run/NetworkManager/conf.d"));
    files.extend(dir_files("etc/NetworkManager/conf.d"));

    let (mut dns, mut rc) = (None, None);
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        let mut in_main = false;
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                in_main = t == "[main]";
                continue;
            }
            if !in_main || t.starts_with('#') || t.starts_with(';') {
                continue;
            }
            if let Some((k, v)) = t.split_once('=') {
                match k.trim() {
                    "dns" => dns = Some(v.trim().to_string()),
                    "rc-manager" => rc = Some(v.trim().to_string()),
                    _ => {}
                }
            }
        }
    }
    (dns, rc)
}

fn split_escaped_fields(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut escaped = false;
    for c in line.chars() {
        let last = fields.last_mut().expect("non-empty");
        if escaped {
            last.push(c);
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == ':' {
            fields.push(String::new());
        } else {
            last.push(c);
        }
    }
    if escaped {
        fields.last_mut().expect("non-empty").push('\\');
    }
    fields
}

fn push_dns(out: &mut Vec<String>, val: &str) {
    for part in val.split(|c: char| c == ',' || c == '|' || c.is_whitespace()) {
        let part = part.trim();
        if !part.is_empty() && !out.iter().any(|x| x == part) {
            out.push(part.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    fn output(code: i32, stdout: &str, stderr: &str) -> Result<CmdOutput, CmdError> {
        Ok(CmdOutput {
            status: ExitStatus::from_raw(code << 8),
            stdout: stdout.into(),
            stderr: stderr.into(),
        })
    }

    #[test]
    fn parses_nmcli_kv() {
        let mut conn = NmConnectionDns::default();
        parse_nmcli_detail(
            "IP4.DNS:192.0.2.1\nIP4.DNS:198.51.100.1\nipv4.method:auto\nipv4.ignore-auto-dns:yes\nipv4.dns-priority:-50\nconnection.dns-over-tls:-1 (default)\n",
            &mut conn,
        );
        assert_eq!(conn.ipv4_dns, vec!["192.0.2.1", "198.51.100.1"]);
        assert_eq!(conn.ipv4_method.as_deref(), Some("auto"));
        assert_eq!(conn.ipv4_ignore_auto_dns, Some(true));
        assert_eq!(conn.ipv4_dns_priority, Some(-50));
        assert_eq!(conn.dns_over_tls.as_deref(), Some("-1 (default)"));
    }

    #[test]
    fn query_parses_labelled_fields_and_escaped_connection_names() {
        let mut calls = Vec::new();
        let result = query_with(|args| {
            calls.push(args.join(" "));
            match calls.len() {
                1 => output(0, "Desk\\:VPN\\\\Lab:fixture-uuid:fixture0:ethernet\n", ""),
                2 => {
                    assert_eq!(&args[args.len() - 2..], &["uuid", "fixture-uuid"]);
                    assert!(args.contains(&"multiline") && args.contains(&"no"));
                    output(0, "IP4.DNS[1]:192.0.2.1\nIP6.DNS[1]:2001:db8::53\nipv4.method:auto\nipv6.method:manual\nipv4.dns:192.0.2.1,198.51.100.1\n", "")
                }
                3 => output(
                    0,
                    include_str!("../../tests/fixtures/nmcli_device_show.txt"),
                    "",
                ),
                _ => output(0, "portal\n", ""),
            }
        });
        assert_eq!(calls.len(), 4);
        assert!(result.raw_error.is_none());
        let conn = &result.connections[0];
        assert_eq!(conn.name, "Desk:VPN\\Lab");
        assert_eq!(conn.device.as_deref(), Some("fixture0"));
        assert_eq!(conn.ipv4_dns, vec!["192.0.2.1"]);
        assert_eq!(conn.ipv4_dns_configured, vec!["192.0.2.1", "198.51.100.1"]);
        assert_eq!(conn.ipv6_dns, vec!["2001:db8::53"]);
        assert_eq!(result.connectivity.as_deref(), Some("portal"));
        assert_eq!(result.devices.len(), 3);
    }

    #[test]
    fn device_show_handles_multiple_active_interfaces() {
        let devs = parse_device_show(include_str!("../../tests/fixtures/nmcli_device_show.txt"));
        let eth = devs.iter().find(|d| d.device == "eth0").unwrap();
        assert_eq!(eth.ipv4_dns, vec!["192.0.2.53"]);
        assert_eq!(eth.ipv6_dns, vec!["2001:db8:1::1"]);
        assert_eq!(eth.domains, vec!["lan.example"]);
        let wl = devs.iter().find(|d| d.device == "wlan0").unwrap();
        assert_eq!(wl.ipv4_dns, vec!["198.51.100.53", "198.51.100.54"]);
        assert_eq!(wl.state.as_deref(), Some("100 (connected)"));
        let lo = devs.iter().find(|d| d.device == "lo").unwrap();
        assert!(lo.ipv4_dns.is_empty());
    }

    #[test]
    fn failed_detail_stdout_is_not_treated_as_dns_evidence() {
        let mut calls = 0;
        let result = query_with(|_| {
            calls += 1;
            match calls {
                1 => output(
                    0,
                    "first:id1:fixture0:ethernet\nsecond:id2:fixture1:ethernet\n",
                    "",
                ),
                2 => output(1, "IP4.DNS:192.0.2.1\n", "fixture detail refused"),
                3 => output(0, "IP4.DNS:198.51.100.8\n", ""),
                _ => output(1, "", "later failure"),
            }
        });
        assert_eq!(result.raw_error.as_deref(), Some("fixture detail refused"));
        assert!(result.connections[0].ipv4_dns.is_empty());
        assert_eq!(result.connections[1].ipv4_dns, vec!["198.51.100.8"]);
        assert!(result.connectivity.is_none());
    }

    #[test]
    fn list_failure_marks_source_failed() {
        let r = query_with(|_| output(8, "", "NetworkManager is not running"));
        assert!(!r.source.is_ok());
        assert!(r.connections.is_empty());
        let r = query_with(|_| {
            Err(CmdError::TimedOut {
                program: "nmcli".into(),
                secs: 5,
            })
        });
        assert_eq!(r.source.state, super::super::SourceState::TimedOut);
    }

    #[test]
    fn malformed_active_rows_do_not_trigger_detail_queries() {
        let mut detail_calls = 0;
        let result = query_with(|args| {
            if args.contains(&"uuid") {
                detail_calls += 1;
            }
            output(
                0,
                "bad\nmissing::fixture0:ethernet\nextra:id:fixture0:ethernet:extra\n",
                "",
            )
        });
        assert_eq!(detail_calls, 0);
        assert!(result.connections.is_empty());
    }

    #[test]
    fn indexed_dns_and_ipv6_colons_are_preserved() {
        let mut conn = NmConnectionDns::default();
        parse_nmcli_detail("IP4.DNS[1]:192.0.2.1\nIP4.DNS[bogus]:192.0.2.9\nIP6.DNS[1]:2001:db8::53\nipv6.dns:2001:db8::53,2001:db8::54\n", &mut conn);
        assert_eq!(conn.ipv4_dns, vec!["192.0.2.1"]);
        assert_eq!(conn.ipv6_dns, vec!["2001:db8::53"]);
        assert_eq!(
            conn.ipv6_dns_configured,
            vec!["2001:db8::53", "2001:db8::54"]
        );
    }

    #[test]
    fn nm_conf_precedence() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        std::fs::create_dir_all(r.join("etc/NetworkManager/conf.d")).unwrap();
        std::fs::create_dir_all(r.join("usr/lib/NetworkManager/conf.d")).unwrap();
        std::fs::write(
            r.join("usr/lib/NetworkManager/conf.d/00-x.conf"),
            "[main]\ndns=dnsmasq\n",
        )
        .unwrap();
        std::fs::write(
            r.join("etc/NetworkManager/NetworkManager.conf"),
            "[main]\ndns=default\nrc-manager=symlink\n[logging]\ndns=ignored\n",
        )
        .unwrap();
        std::fs::write(
            r.join("etc/NetworkManager/conf.d/50-resolved.conf"),
            "[main]\n# dns=none\ndns=systemd-resolved\n",
        )
        .unwrap();
        assert_eq!(
            read_nm_conf(r),
            (Some("systemd-resolved".into()), Some("symlink".into()))
        );
        assert_eq!(read_nm_conf(&r.join("missing")), (None, None));
    }
}
