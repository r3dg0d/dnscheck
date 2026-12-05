//! End-to-end CLI tests. Hermetic: PATH contains only fake `resolvectl`,
//! `nmcli` and `ip` scripts (shell builtins only), files are read from a
//! fixture root via DNSCHECK_SYSROOT, and XDG dirs point into a temp dir.
//! Nothing here touches the live system or the network (the leak-test case
//! uses a fake resolver on 127.0.0.1).

use std::fs;
use std::net::UdpSocket;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// Prints a file using builtins only (no `cat` in the fake PATH).
const EMIT: &str =
    r#"emit() { while IFS= read -r l || [ -n "$l" ]; do printf '%s\n' "$l"; done < "$1"; }"#;

fn fake_resolvectl() -> String {
    format!(
        r#"#!/bin/sh
{EMIT}
d="$FAKE_DIR"
printf '%s\n' "$*" >> "$d/resolvectl.calls"
case "$*" in
  *statistics*) printf 'Failed to issue DumpStatistics() varlink call: Permission denied\n' >&2; exit 1;;
  *--json=short*status*)
    if [ -f "$d/alternate" ]; then
      read n < "$d/alternate"; printf '%s\n' $((n+1)) > "$d/alternate"
      if [ $((n % 2)) -eq 0 ]; then emit "$d/resolved.json"; else emit "$d/resolved2.json"; fi
    else emit "$d/resolved.json"; fi;;
  *) printf 'fake resolvectl: unsupported %s\n' "$*" >&2; exit 64;;
esac
"#
    )
}

fn fake_nmcli() -> String {
    format!(
        r#"#!/bin/sh
{EMIT}
d="$FAKE_DIR"
[ -f "$d/nmcli.hang" ] && while :; do :; done
case "$*" in
  *"connection show --active"*) printf 'Wired fixture:fixture-uuid:eth0:802-3-ethernet\n';;
  *"uuid fixture-uuid"*) printf 'IP4.DNS[1]:192.0.2.53\nIP6.DNS[1]:2001:db8:1::1\nipv4.method:auto\nipv6.method:auto\n';;
  *"device show"*) emit "$d/nmcli_device_show.txt";;
  *general*) printf 'full\n';;
  *) printf 'fake nmcli: unsupported %s\n' "$*" >&2; exit 64;;
esac
"#
    )
}

fn fake_ip() -> String {
    format!(
        r#"#!/bin/sh
{EMIT}
d="$FAKE_DIR"
case "$*" in
  *"addr show"*) emit "$d/ip_addr.json";;
  *"route show default"*) printf '[]\n';;
  *"route get"*) printf '[{{"dev":"wg0"}}]\n';;
  *) exit 64;;
esac
"#
    )
}

struct Env {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    fake: PathBuf,
    bin: PathBuf,
    home: PathBuf,
}

impl Env {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let fake = tmp.path().join("fake");
        let bin = tmp.path().join("bin");
        let home = tmp.path().join("home");
        for d in [&root.join("etc/NetworkManager"), &fake, &bin, &home] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(
            root.join("etc/resolv.conf"),
            "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch lan.example\n",
        )
        .unwrap();
        fs::write(root.join("etc/os-release"), "NAME=NixOS\nID=nixos\n").unwrap();
        fs::write(
            root.join("etc/NetworkManager/NetworkManager.conf"),
            "[main]\ndns=systemd-resolved\n",
        )
        .unwrap();
        for f in ["ip_addr.json", "nmcli_device_show.txt"] {
            fs::copy(Path::new(FIXTURES).join(f), fake.join(f)).unwrap();
        }
        fs::copy(
            Path::new(FIXTURES).join("resolvectl_status.json"),
            fake.join("resolved.json"),
        )
        .unwrap();
        let e = Env {
            _tmp: tmp,
            root,
            fake,
            bin,
            home,
        };
        e.install("resolvectl", &fake_resolvectl());
        e.install("nmcli", &fake_nmcli());
        e.install("ip", &fake_ip());
        e
    }

    fn install(&self, name: &str, body: &str) {
        let p = self.bin.join(name);
        fs::write(&p, body).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn remove(&self, name: &str) {
        fs::remove_file(self.bin.join(name)).unwrap();
    }

    fn set_resolved(&self, json: &str) {
        fs::write(self.fake.join("resolved.json"), json).unwrap();
    }

    fn state(&self) -> PathBuf {
        self.home.join("state/dnscheck")
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_dnscheck"))
            .args(args)
            .env_clear()
            .env("PATH", &self.bin)
            .env("FAKE_DIR", &self.fake)
            .env("DNSCHECK_SYSROOT", &self.root)
            .env("HOME", &self.home)
            .env("XDG_STATE_HOME", self.home.join("state"))
            .env("XDG_CONFIG_HOME", self.home.join("config"))
            .output()
            .expect("run dnscheck")
    }

    fn json(&self, args: &[&str]) -> (i32, serde_json::Value) {
        let o = self.run(args);
        let v = serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
            panic!(
                "invalid JSON ({e}): stdout={} stderr={}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
        });
        (o.status.code().unwrap_or(-1), v)
    }
}

fn ids(v: &serde_json::Value) -> Vec<String> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn help_version_completions() {
    let e = Env::new();
    let o = e.run(&["--help"]);
    assert!(o.status.success());
    let help = String::from_utf8_lossy(&o.stdout);
    assert!(
        help.contains("leaktest") && help.contains("whoami.akamai.net"),
        "active endpoints disclosed in --help"
    );
    assert!(e.run(&["--version"]).status.success());
    let o = e.run(&["completions", "bash"]);
    assert!(o.status.success() && !o.stdout.is_empty());
}

#[test]
fn status_json() {
    let e = Env::new();
    let (code, v) = e.json(&["--json", "status"]);
    assert_eq!(code, 3, "mixed DoT scopes need attention");
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["attention"], true);
    let links = v["dns"]["links"].as_array().unwrap();
    let wg = links.iter().find(|l| l["ifname"] == "wg0").unwrap();
    assert_eq!(wg["vpn"], true);
    assert_eq!(wg["routing_domains"][0], ".");
    let eth = links.iter().find(|l| l["ifname"] == "eth0").unwrap();
    assert!(eth["servers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["attribution"] == "ra-or-dhcpv6"));
    assert_eq!(v["dns"]["consistency"]["state"], "consistent");
    // Statistics were denied → unavailable, never "validated".
    assert_eq!(v["dns"]["dnssec"]["validation_evidence"], "unavailable");
    assert_eq!(v["dns"]["encryption"]["doh"], "not_inspected");
    assert!(ids(&v).contains(&"dns.leak_resistance.not_established".to_string()));
    // NixOS hints from os-release in the fixture root.
    let fb = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "dns.resolved.fallback_configured")
        .unwrap();
    assert!(fb["remediation_hints"][0]
        .as_str()
        .unwrap()
        .contains("services.resolved.fallbackDns"));
    // Every resolvectl call must carry --no-ask-password (no polkit dialogs).
    let calls = fs::read_to_string(e.fake.join("resolvectl.calls")).unwrap();
    assert!(calls.lines().count() >= 2);
    assert!(
        calls.lines().all(|l| l.contains("--no-ask-password")),
        "{calls}"
    );
    // History recorded privately.
    let meta = fs::metadata(e.state().join("history.json")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(e.state()).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn report_runs() {
    let e = Env::new();
    let (code, v) = e.json(&["--json", "report"]);
    assert_eq!(code, 3);
    assert_eq!(v["schema"], "privsec.report/v1");
    assert_eq!(v["tool"], "dnscheck");
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["state"], "succeeded");
    for k in ["id", "kind", "started_at", "finished_at"] {
        assert!(v["operation"][k].is_string(), "operation.{k}");
    }
    assert!(!v["limitations"].as_array().unwrap().is_empty());
    for f in v["findings"].as_array().unwrap() {
        assert!(f["id"].as_str().unwrap().starts_with("dns."));
        assert!([
            "informational",
            "attention_recommended",
            "configuration_issue"
        ]
        .contains(&f["severity"].as_str().unwrap()));
        assert!(["observed", "unavailable", "unverified"].contains(&f["status"].as_str().unwrap()));
        assert!(["high", "medium", "low"].contains(&f["confidence"].as_str().unwrap()));
    }
    let checks: Vec<_> = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(checks, vec!["inspect", "analyze"]);
}

#[test]
fn legacy_report_shape_is_still_available() {
    let e = Env::new();
    let (code, v) = e.json(&["--json", "report", "--legacy-json"]);
    assert_eq!(code, 0);
    assert_eq!(v["tool"], "dnscheck");
    assert!(v["detection"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| ["info", "warning", "critical"].contains(&f["severity"].as_str().unwrap())));
    assert!(v["detection"]["cannot_detect"].is_array());
}

#[test]
fn public_resolver_addresses_are_redacted_by_default() {
    let e = Env::new();
    let fixture = fs::read_to_string(Path::new(FIXTURES).join("resolvectl_status.json")).unwrap();
    e.set_resolved(&fixture.replace("\"2001:db8:1::1\"", "\"2a00:1:2:3::1\""));
    let o = e.run(&["--json", "report"]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(!out.contains("2a00:1:2:3::1"));
    assert!(out.contains("redacted-ipv6"));
    let o = e.run(&["--json", "--show-addresses", "report"]);
    assert!(String::from_utf8_lossy(&o.stdout).contains("2a00:1:2:3::1"));
}

#[test]
fn lan_default_route_while_vpn_up_is_flagged() {
    let e = Env::new();
    let fixture = fs::read_to_string(Path::new(FIXTURES).join("resolvectl_status.json")).unwrap();
    e.set_resolved(&fixture.replacen("\"defaultRoute\":false", "\"defaultRoute\":true", 1));
    let (_, v) = e.json(&["--json", "status"]);
    assert!(ids(&v).contains(&"dns.vpn.non_vpn_default_route".to_string()));
    let (_, r) = e.json(&["--json", "route", "example.org", "printer.lan.example"]);
    let d = r["decisions"].as_array().unwrap();
    assert_eq!(d[0]["scopes"].as_array().unwrap().len(), 2);
    assert_eq!(d[1]["matched_domain"], "lan.example");
}

#[test]
fn missing_tools_are_unavailable_not_passed() {
    let e = Env::new();
    e.remove("resolvectl");
    e.remove("ip");
    let (code, v) = e.json(&["--json", "report"]);
    assert_eq!(code, 3);
    let f = v["findings"].as_array().unwrap();
    let r = f
        .iter()
        .find(|x| x["id"] == "dns.resolved.unavailable")
        .unwrap();
    assert_eq!(r["status"], "unavailable");
    assert!(f.iter().any(|x| x["id"] == "dns.interfaces.unavailable"));
    assert!(!f
        .iter()
        .any(|x| x["id"].as_str().unwrap().starts_with("dns.dot.")));
}

#[test]
fn hung_subprocess_is_bounded() {
    let e = Env::new();
    fs::write(e.fake.join("nmcli.hang"), "").unwrap();
    let cfg = e.home.join("cfg.json");
    fs::write(&cfg, r#"{"timeouts":{"command_secs":1}}"#).unwrap();
    let start = Instant::now();
    let (_, v) = e.json(&["--json", "--config", cfg.to_str().unwrap(), "status"]);
    assert!(start.elapsed() < Duration::from_secs(20));
    let nm = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "dns.networkmanager.unavailable")
        .unwrap();
    assert!(nm["evidence"][0]["observation"]
        .as_str()
        .unwrap()
        .contains("timed out"));
    assert_eq!(v["dns"]["sources"]["network_manager"]["state"], "timed_out");
}

#[test]
fn changing_configuration_during_inspection_is_reported() {
    let e = Env::new();
    let fixture = fs::read_to_string(Path::new(FIXTURES).join("resolvectl_status.json")).unwrap();
    fs::write(
        e.fake.join("resolved2.json"),
        fixture.replace("10.64.0.1", "10.64.0.9"),
    )
    .unwrap();
    fs::write(e.fake.join("alternate"), "0\n").unwrap();
    let (_, v) = e.json(&["--json", "report"]);
    assert_eq!(v["dns"]["consistency"]["state"], "inconsistent");
    assert_eq!(v["state"], "unverified");
    assert!(ids(&v).contains(&"dns.snapshot.inconsistent".to_string()));
}

#[test]
fn history_and_changes() {
    let e = Env::new();
    let (code, v) = e.json(&["--json", "changes"]);
    assert_eq!(code, 0);
    assert!(v["compared_to"].is_null());
    assert_eq!(v["recorded"], true);
    // A new resolver appears on the LAN link and it becomes a default route while the VPN is up.
    let fixture = fs::read_to_string(Path::new(FIXTURES).join("resolvectl_status.json")).unwrap();
    e.set_resolved(&fixture.replacen("\"defaultRoute\":false", "\"defaultRoute\":true", 1));
    let (code, v) = e.json(&["--json", "changes"]);
    assert_eq!(code, 3, "unexpected change → exit 3");
    assert_eq!(v["unexpected"], true);
    assert!(v["changes_since_last"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["kind"] == "routing_changed" && c["unexpected"] == true));
    let (_, s) = e.json(&["--json", "status"]);
    assert!(!s["recent_changes"].as_array().unwrap().is_empty());
    assert!(s["last_checked_at"].is_string());
}

#[test]
fn dry_run_writes_nothing() {
    let e = Env::new();
    e.json(&["--json", "--dry-run", "status"]);
    assert!(!e.state().join("history.json").exists());
}

#[test]
fn active_checks_respect_offline_and_resolver_allowlist() {
    let e = Env::new();
    let (code, v) = e.json(&["--json", "--offline", "leaktest"]);
    assert_eq!(code, 0);
    assert_eq!(v["state"], "unverified");
    assert_eq!(v["dns"]["planned_only"], true);
    assert!(!e.state().join("verification.json").exists());
    let o = e.run(&["leaktest", "--resolver", "203.0.113.77"]);
    assert_eq!(
        o.status.code(),
        Some(2),
        "unconfigured third-party resolver refused"
    );
}

/// Minimal fake resolver: answers every query with one A record 198.51.100.9 (AD set).
fn fake_resolver() -> std::net::SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            let q = &buf[..n];
            let mut p = 12;
            while q[p] != 0 {
                p += 1 + q[p] as usize;
            }
            let end = p + 5;
            let mut r = q[..end].to_vec();
            r[2] = 0x81;
            r[3] = 0xa0; // QR RD RA AD, NOERROR
            r[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
            r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 9]);
            let _ = sock.send_to(&r, peer);
        }
    });
    addr
}

#[test]
fn leaktest_latency_dnssec_against_local_fake_resolver() {
    let e = Env::new();
    let addr = fake_resolver().to_string();
    let (code, v) = e.json(&["--json", "leaktest", "--resolver", &addr]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["schema"], "privsec.report/v1");
    assert_eq!(v["dns"]["observed_egress"][0]["address"], "198.51.100.9");
    let (_, v) = e.json(&["--json", "latency", "--resolver", &addr]);
    assert_eq!(v["dns"]["targets"][0]["state"], "measured");
    let (_, v) = e.json(&["--json", "dnssec-verify", "--resolver", &addr]);
    assert!(ids(&v).contains(&"dns.dnssec_verify.authenticated".to_string()));
    let (_, s) = e.json(&["--json", "status"]);
    for k in ["leaktest", "latency", "dnssec"] {
        assert!(s["verification"][k]["at"].is_string(), "{k}");
    }
    assert_eq!(
        fs::metadata(e.state().join("verification.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn json_errors_are_complete_documents() {
    let e = Env::new();
    let cfg = e.home.join("bad.json");
    fs::write(&cfg, "{not json").unwrap();
    let (code, v) = e.json(&["--json", "--config", cfg.to_str().unwrap(), "status"]);
    assert_eq!(code, 2);
    assert!(v["error"].as_str().unwrap().contains("config"));
}
