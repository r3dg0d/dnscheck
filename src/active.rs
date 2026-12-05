//! Opt-in active checks. Each one sends DNS queries, so each is a separate
//! command the user must run explicitly, is skipped under `--offline` and
//! `--dry-run`, and only targets the system resolver or configured resolvers
//! (plus loopback addresses for local testing).

use crate::config::Config;
use crate::detect::classifiers::{classify_resolver, display_addr};
use crate::dns::{self, QueryError, TYPE_A};
use crate::report::{CheckRun, CheckState, Confidence, Finding, Severity, Status};
use crate::view::DnsView;
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

pub struct ActiveCtx<'a> {
    pub cfg: &'a Config,
    pub view: &'a DnsView,
    pub reveal: bool,
    /// --offline or --dry-run: plan only, send nothing.
    pub plan_only: bool,
    pub resolver_override: Option<SocketAddr>,
}

pub struct Outcome<T: Serialize> {
    pub checks: Vec<CheckRun>,
    pub findings: Vec<Finding>,
    pub result: T,
}

/// Every address any source lists, unredacted.
fn configured_addresses(view: &DnsView) -> Vec<String> {
    let mut v: Vec<String> = view
        .resolv_conf
        .iter()
        .flat_map(|r| &r.nameservers)
        .chain(view.global.iter().flat_map(|g| &g.servers))
        .chain(view.links.iter().flat_map(|l| &l.servers))
        .map(|s| s.address.clone())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// `--resolver` may only name a loopback address or a resolver that is
/// already configured: dnscheck never probes arbitrary third-party servers.
pub fn check_override(addr: SocketAddr, view: &DnsView) -> Result<(), String> {
    if addr.ip().is_loopback()
        || configured_addresses(view)
            .iter()
            .any(|a| a.parse::<IpAddr>().ok() == Some(addr.ip()))
    {
        Ok(())
    } else {
        Err(format!(
            "{} is neither a loopback address nor a configured resolver; refusing to query it",
            addr.ip()
        ))
    }
}

/// The system resolver as libc would use it: the first resolv.conf nameserver.
pub fn system_resolver(ctx: &ActiveCtx) -> Option<SocketAddr> {
    ctx.resolver_override.or_else(|| {
        ctx.view
            .resolv_conf
            .as_ref()?
            .nameservers
            .first()
            .and_then(|s| dns::parse_server(&s.address))
    })
}

fn show(ctx: &ActiveCtx, ip: &IpAddr) -> String {
    display_addr(&ip.to_string(), ctx.reveal)
}

fn run_state(attempted: usize, failed: usize, timed_out: bool) -> CheckState {
    if attempted == 0 {
        CheckState::Skipped
    } else if failed == attempted {
        if timed_out {
            CheckState::TimedOut
        } else {
            CheckState::Failed
        }
    } else {
        CheckState::Completed
    }
}

fn skipped(name: &str, why: &str) -> CheckRun {
    CheckRun {
        name: name.into(),
        state: CheckState::Skipped,
        duration_ms: 0,
        findings: 1,
        error: Some(why.into()),
    }
}

fn plan_finding(id: &str, check: &str, plan: String) -> Finding {
    Finding::new(
        id,
        check,
        Severity::Informational,
        Confidence::High,
        "Active check not run (--offline or --dry-run)",
    )
    .status(Status::Unverified)
    .evidence("dnscheck", plan)
    .limitation("Nothing was sent; no behaviour was observed.")
}

fn no_resolver(check: &str) -> (CheckRun, Finding) {
    let f = Finding::unavailable(
        format!("dns.{check}.no_resolver"),
        check,
        "No system resolver to query",
        "/etc/resolv.conf has no usable nameserver",
    );
    (
        CheckRun {
            name: check.into(),
            state: CheckState::Failed,
            duration_ms: 0,
            findings: 1,
            error: Some("no resolver".into()),
        },
        f,
    )
}

// ---------------- leak test ----------------

#[derive(Debug, Serialize)]
pub struct LeakResult {
    pub resolver_queried: Option<String>,
    pub endpoints: Vec<EndpointResult>,
    /// Distinct egress addresses reported by the endpoints (redacted unless --show-addresses).
    pub observed_egress: Vec<EgressView>,
    pub expected_egress_configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matches_expected: Option<bool>,
    pub planned_only: bool,
}

#[derive(Debug, Serialize)]
pub struct EndpointResult {
    pub name: String,
    pub qtype: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rcode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct EgressView {
    pub address: String,
    pub class: String,
}

pub fn leaktest(ctx: &ActiveCtx) -> Outcome<LeakResult> {
    let endpoints = ctx.cfg.leak_endpoints();
    let target = system_resolver(ctx);
    let mut res = LeakResult {
        resolver_queried: target.map(|t| display_addr(&t.ip().to_string(), ctx.reveal)),
        endpoints: Vec::new(),
        observed_egress: Vec::new(),
        expected_egress_configured: !ctx.cfg.leak_test.expected_egress.is_empty(),
        matches_expected: None,
        planned_only: ctx.plan_only,
    };
    if ctx.plan_only {
        let plan = format!(
            "Would query {} via {}: {}",
            endpoints.len(),
            res.resolver_queried.as_deref().unwrap_or("(no resolver)"),
            endpoints
                .iter()
                .map(|e| format!("{} {}", e.qtype, e.name))
                .collect::<Vec<_>>()
                .join(", ")
        );
        return Outcome {
            checks: vec![skipped("leaktest", "offline/dry-run")],
            findings: vec![plan_finding("dns.leaktest.not_run", "leaktest", plan)],
            result: res,
        };
    }
    let Some(target) = target else {
        let (c, f) = no_resolver("leaktest");
        return Outcome {
            checks: vec![c],
            findings: vec![f],
            result: res,
        };
    };

    let start = Instant::now();
    let timeout = ctx.cfg.timeouts.query();
    let mut egress: Vec<IpAddr> = Vec::new();
    let (mut failed, mut timed_out) = (0, false);
    for e in &endpoints {
        let qt = dns::qtype_from_str(&e.qtype).unwrap_or(TYPE_A);
        let mut er = EndpointResult {
            name: e.name.clone(),
            qtype: e.qtype.to_ascii_uppercase(),
            state: "answered".into(),
            rcode: None,
            error: None,
            rtt_ms: None,
        };
        match dns::query(target, &e.name, qt, false, timeout) {
            Ok((r, rtt)) => {
                er.rcode = Some(r.rcode_name().into());
                er.rtt_ms = Some(rtt.as_millis() as u64);
                let ips = r.addresses();
                if r.rcode != 0 || ips.is_empty() {
                    er.state = "no_address".into();
                    failed += 1;
                }
                for ip in ips {
                    if !egress.contains(&ip) {
                        egress.push(ip);
                    }
                }
            }
            Err(err) => {
                timed_out |= err == QueryError::Timeout;
                er.state = "failed".into();
                er.error = Some(err.to_string());
                failed += 1;
            }
        }
        res.endpoints.push(er);
    }
    res.observed_egress = egress
        .iter()
        .map(|ip| EgressView {
            address: show(ctx, ip),
            class: classify_resolver(&ip.to_string()).as_str().into(),
        })
        .collect();

    let mut findings = Vec::new();
    let lim = "Shows the path of these queries at this moment only. Browsers/apps using their own DoH, other address families and other links are not covered; a matching result is not proof that nothing leaks.";
    if egress.is_empty() {
        findings.push(Finding::unavailable(
            "dns.leaktest.no_answer",
            "leaktest",
            "Leak-test endpoints returned no resolver address",
            res.endpoints
                .iter()
                .map(|e| {
                    format!(
                        "{} {}: {}",
                        e.qtype,
                        e.name,
                        e.error
                            .as_deref()
                            .or(e.rcode.as_deref())
                            .unwrap_or(&e.state)
                    )
                })
                .collect::<Vec<_>>()
                .join("; "),
        ));
    } else {
        let mut f = Finding::new(
            "dns.leaktest.egress_observed",
            "leaktest",
            Severity::Informational,
            Confidence::Medium,
            "Observed the resolver address that contacted the leak-test servers",
        )
        .evidence(
            format!(
                "query via {}",
                res.resolver_queried.as_deref().unwrap_or("?")
            ),
            res.observed_egress
                .iter()
                .map(|e| format!("{} ({})", e.address, e.class))
                .collect::<Vec<_>>()
                .join(", "),
        )
        .limitation(lim);
        if !ctx.view.vpn.vpn_links_up.is_empty() {
            f = f.evidence(
                "ip",
                format!(
                    "VPN-like links up: {}",
                    ctx.view.vpn.vpn_links_up.join(", ")
                ),
            );
        }
        findings.push(f);
        if res.expected_egress_configured {
            let expected = &ctx.cfg.leak_test.expected_egress;
            let outside: Vec<&IpAddr> = egress
                .iter()
                .filter(|ip| {
                    !expected.iter().any(|e| {
                        e.parse::<IpAddr>().ok().as_ref() == Some(*ip)
                            || ip.to_string().starts_with(e.as_str())
                    })
                })
                .collect();
            res.matches_expected = Some(outside.is_empty());
            if outside.is_empty() {
                findings.push(
                    Finding::new(
                        "dns.leaktest.egress_matches_expected",
                        "leaktest",
                        Severity::Informational,
                        Confidence::Medium,
                        "All observed resolver egress addresses are in leak_test.expected_egress",
                    )
                    .limitation(lim),
                );
            } else {
                findings.push(Finding::new("dns.leaktest.unexpected_egress", "leaktest", Severity::AttentionRecommended, Confidence::Medium,
                    "A resolver outside leak_test.expected_egress answered")
                    .evidence("leak test", outside.iter().map(|ip| show(ctx, ip)).collect::<Vec<_>>().join(", "))
                    .limitation(lim)
                    .hint("Check `dnscheck status` for non-VPN default-route links and IPv6 resolvers.")
                    .tool("mullvadctl"));
            }
        }
    }
    let check = CheckRun {
        name: "leaktest".into(),
        state: run_state(endpoints.len(), failed, timed_out),
        duration_ms: start.elapsed().as_millis() as u64,
        findings: findings.len(),
        error: None,
    };
    Outcome {
        checks: vec![check],
        findings,
        result: res,
    }
}

// ---------------- latency ----------------

#[derive(Debug, Serialize)]
pub struct LatencyResult {
    pub query_name: String,
    pub attempts: u32,
    pub targets: Vec<LatencyTarget>,
    pub planned_only: bool,
}

#[derive(Debug, Serialize)]
pub struct LatencyTarget {
    pub address: String,
    /// "system-resolver", a link name, "global", or "override".
    pub scope: String,
    /// "measured", "unreachable", "skipped".
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub samples_ms: Vec<f64>,
    pub failures: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub median_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_ms: Option<f64>,
}

struct Target {
    addr: String,
    scope: String,
    skip: Option<String>,
}

fn latency_targets(ctx: &ActiveCtx) -> Vec<Target> {
    let mut t: Vec<Target> = Vec::new();
    if let Some(o) = ctx.resolver_override {
        t.push(Target {
            addr: o.to_string(),
            scope: "override".into(),
            skip: None,
        });
        return t;
    }
    if let Some(s) = system_resolver(ctx) {
        t.push(Target {
            addr: s.to_string(),
            scope: "system-resolver".into(),
            skip: None,
        });
    }
    let mut add = |addr: &str, scope: &str, dot: Option<&str>| {
        if t.iter().any(|x| x.addr.trim_end_matches(":53") == addr) {
            return;
        }
        let skip = if matches!(dot, Some("yes") | Some("opportunistic") | Some("true")) {
            Some("DNS-over-TLS is configured for this scope; a direct cleartext query would bypass it (measured via the system resolver instead)".to_string())
        } else if addr.to_ascii_lowercase().starts_with("fe80") {
            Some(
                "link-local IPv6 resolver needs an interface scope; not measured directly"
                    .to_string(),
            )
        } else if classify_resolver(addr).as_str() == "loopback-stub" {
            Some("local stub (measured as system resolver)".to_string())
        } else {
            None
        };
        t.push(Target {
            addr: addr.to_string(),
            scope: scope.to_string(),
            skip,
        });
    };
    if let Some(g) = &ctx.view.global {
        for s in &g.servers {
            add(&s.address, "global", g.dns_over_tls.as_deref());
        }
    }
    for l in ctx.view.links.iter().filter(|l| l.up) {
        for s in &l.servers {
            add(&s.address, &l.ifname, l.dns_over_tls.as_deref());
        }
    }
    if ctx.view.resolver_manager != "systemd-resolved" {
        for s in ctx
            .view
            .resolv_conf
            .iter()
            .flat_map(|r| &r.nameservers)
            .skip(1)
        {
            add(&s.address, "resolv.conf", None);
        }
    }
    t.truncate(32);
    t
}

pub fn latency(ctx: &ActiveCtx) -> Outcome<LatencyResult> {
    let attempts = ctx.cfg.latency.attempts.clamp(1, 10);
    let name = ctx.cfg.latency.query_name.clone();
    let targets = latency_targets(ctx);
    let disp = |a: &str| {
        dns::parse_server(a).map_or_else(
            || display_addr(a, ctx.reveal),
            |sa| {
                let ip = display_addr(&sa.ip().to_string(), ctx.reveal);
                if sa.port() == 53 {
                    ip
                } else {
                    format!("{ip}:{}", sa.port())
                }
            },
        )
    };
    let mut res = LatencyResult {
        query_name: name.clone(),
        attempts,
        targets: Vec::new(),
        planned_only: ctx.plan_only,
    };
    if ctx.plan_only {
        let plan = format!(
            "Would send {attempts} A queries for {name} to: {}",
            targets
                .iter()
                .filter(|t| t.skip.is_none())
                .map(|t| format!("{} ({})", disp(&t.addr), t.scope))
                .collect::<Vec<_>>()
                .join(", ")
        );
        return Outcome {
            checks: vec![skipped("latency", "offline/dry-run")],
            findings: vec![plan_finding("dns.latency.not_run", "latency", plan)],
            result: res,
        };
    }
    if targets.is_empty() {
        let (c, f) = no_resolver("latency");
        return Outcome {
            checks: vec![c],
            findings: vec![f],
            result: res,
        };
    }
    let start = Instant::now();
    let timeout = ctx.cfg.timeouts.query();
    let (mut attempted, mut failed, mut timed_out) = (0, 0, false);
    let mut findings = Vec::new();
    for t in &targets {
        let mut lt = LatencyTarget {
            address: disp(&t.addr),
            scope: t.scope.clone(),
            state: "skipped".into(),
            reason: t.skip.clone(),
            samples_ms: vec![],
            failures: 0,
            min_ms: None,
            median_ms: None,
            max_ms: None,
        };
        if t.skip.is_none() {
            attempted += 1;
            let Some(sa) = dns::parse_server(&t.addr) else {
                continue;
            };
            for _ in 0..attempts {
                match dns::query(sa, &name, TYPE_A, false, timeout) {
                    Ok((_, rtt)) => lt
                        .samples_ms
                        .push((rtt.as_secs_f64() * 10_000.0).round() / 10.0),
                    Err(e) => {
                        timed_out |= e == QueryError::Timeout;
                        lt.failures += 1;
                    }
                }
            }
            if lt.samples_ms.is_empty() {
                lt.state = "unreachable".into();
                failed += 1;
                findings.push(Finding::new(format!("dns.latency.unreachable.{}", t.scope), "latency", Severity::AttentionRecommended, Confidence::High,
                    format!("Configured resolver on {} did not answer", t.scope))
                    .evidence("latency", format!("{}: {} of {attempts} queries failed", lt.address, lt.failures))
                    .limitation("Direct queries are not bound to the link; a different route than resolved's may be used."));
            } else {
                let mut s = lt.samples_ms.clone();
                s.sort_by(|a, b| a.total_cmp(b));
                lt.min_ms = s.first().copied();
                lt.max_ms = s.last().copied();
                lt.median_ms = Some(s[s.len() / 2]);
                lt.state = "measured".into();
            }
        }
        res.targets.push(lt);
    }
    let measured: Vec<String> = res
        .targets
        .iter()
        .filter(|t| t.state == "measured")
        .map(|t| {
            format!(
                "{} ({}): median {:.1} ms",
                t.address,
                t.scope,
                t.median_ms.unwrap_or_default()
            )
        })
        .collect();
    if !measured.is_empty() {
        findings.push(Finding::new("dns.latency.measured", "latency", Severity::Informational, Confidence::High, "Resolver latency measured")
            .evidence("latency", measured.join("; "))
            .limitation("Includes cache effects; direct queries to link resolvers may take a different route than systemd-resolved would."));
    }
    let check = CheckRun {
        name: "latency".into(),
        state: run_state(attempted, failed, timed_out),
        duration_ms: start.elapsed().as_millis() as u64,
        findings: findings.len(),
        error: None,
    };
    Outcome {
        checks: vec![check],
        findings,
        result: res,
    }
}

// ---------------- DNSSEC ----------------

#[derive(Debug, Serialize)]
pub struct DnssecResult {
    pub resolver_queried: Option<String>,
    pub signed_domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed: Option<DnssecProbe>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bogus_domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bogus: Option<DnssecProbe>,
    pub planned_only: bool,
}

#[derive(Debug, Serialize)]
pub struct DnssecProbe {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rcode: Option<String>,
    pub authenticated: bool,
    pub answers: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn probe(target: SocketAddr, name: &str, timeout: Duration) -> DnssecProbe {
    match dns::query(target, name, TYPE_A, true, timeout) {
        Ok((r, _)) => DnssecProbe {
            rcode: Some(r.rcode_name().into()),
            authenticated: r.ad,
            answers: r.answers.len(),
            error: None,
        },
        Err(e) => DnssecProbe {
            rcode: None,
            authenticated: false,
            answers: 0,
            error: Some(e.to_string()),
        },
    }
}

pub fn dnssec_verify(ctx: &ActiveCtx) -> Outcome<DnssecResult> {
    let cfg = &ctx.cfg.dnssec_test;
    let target = system_resolver(ctx);
    let mut res = DnssecResult {
        resolver_queried: target.map(|t| display_addr(&t.ip().to_string(), ctx.reveal)),
        signed_domain: cfg.signed_domain.clone(),
        signed: None,
        bogus_domain: cfg.bogus_domain.clone(),
        bogus: None,
        planned_only: ctx.plan_only,
    };
    if ctx.plan_only {
        let plan = format!(
            "Would query {} (and {}) with the DNSSEC OK bit via {}",
            cfg.signed_domain,
            cfg.bogus_domain.as_deref().unwrap_or("no bogus domain"),
            res.resolver_queried.as_deref().unwrap_or("(no resolver)")
        );
        return Outcome {
            checks: vec![skipped("dnssec", "offline/dry-run")],
            findings: vec![plan_finding("dns.dnssec_verify.not_run", "dnssec", plan)],
            result: res,
        };
    }
    let Some(target) = target else {
        let (c, f) = no_resolver("dnssec");
        return Outcome {
            checks: vec![c],
            findings: vec![f],
            result: res,
        };
    };
    let start = Instant::now();
    let timeout = ctx.cfg.timeouts.query();
    let lim = "The AD flag is asserted by the resolver dnscheck queried (normally the local systemd-resolved stub); dnscheck does not verify signatures itself.";
    let configured = ctx.view.dnssec.configured.as_str();
    let mut findings = Vec::new();
    let s = probe(target, &cfg.signed_domain, timeout);
    let (mut attempted, mut failed, mut timed_out) = (1, 0, false);
    if let Some(e) = &s.error {
        failed += 1;
        timed_out |= e == &QueryError::Timeout.to_string();
        findings.push(Finding::unavailable(
            "dns.dnssec_verify.no_answer",
            "dnssec",
            "DNSSEC test query got no answer",
            format!("{}: {e}", cfg.signed_domain),
        ));
    } else if s.authenticated {
        findings.push(
            Finding::new(
                "dns.dnssec_verify.authenticated",
                "dnssec",
                Severity::Informational,
                Confidence::Medium,
                "The resolver returned the signed test name as DNSSEC-authenticated (AD)",
            )
            .evidence(
                "query",
                format!(
                    "{} → {}, AD=1",
                    cfg.signed_domain,
                    s.rcode.as_deref().unwrap_or("?")
                ),
            )
            .limitation(lim),
        );
    } else {
        let expect = matches!(configured, "yes" | "true");
        findings.push(Finding::new("dns.dnssec_verify.not_authenticated", "dnssec",
            if expect { Severity::AttentionRecommended } else { Severity::Informational }, Confidence::Medium,
            "The signed test name was not returned as DNSSEC-authenticated")
            .evidence("query", format!("{} → {}, AD=0 (configured DNSSEC mode: {configured})", cfg.signed_domain, s.rcode.as_deref().unwrap_or("?")))
            .limitation("Either nothing on the path validates, or the stub does not pass the AD flag; DNSSEC validation is not demonstrated."));
    }
    res.signed = Some(s);
    if let Some(b) = &cfg.bogus_domain {
        attempted += 1;
        let p = probe(target, b, timeout);
        if p.error.is_some() {
            failed += 1;
        } else if p.rcode.as_deref() == Some("SERVFAIL") {
            findings.push(Finding::new("dns.dnssec_verify.bogus_rejected", "dnssec", Severity::Informational, Confidence::Medium,
                "A deliberately broken-signature name was refused (SERVFAIL)")
                .evidence("query", format!("{b} → SERVFAIL"))
                .limitation("SERVFAIL can have other causes (upstream outage); it is consistent with validation, not proof of it."));
        } else if p.answers > 0 {
            findings.push(Finding::new("dns.dnssec_verify.bogus_accepted", "dnssec", Severity::AttentionRecommended, Confidence::Medium,
                "A deliberately broken-signature name resolved: DNSSEC validation is not enforced on this path")
                .evidence("query", format!("{b} → {} with {} answers", p.rcode.as_deref().unwrap_or("?"), p.answers)));
        }
        res.bogus = Some(p);
    }
    let check = CheckRun {
        name: "dnssec".into(),
        state: run_state(attempted, failed, timed_out),
        duration_ms: start.elapsed().as_millis() as u64,
        findings: findings.len(),
        error: None,
    };
    Outcome {
        checks: vec![check],
        findings,
        result: res,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::fake::{self, Answer};
    use crate::view::{build, tests::fixture_inspection};

    fn ctx<'a>(
        cfg: &'a Config,
        view: &'a DnsView,
        addr: SocketAddr,
        plan_only: bool,
    ) -> ActiveCtx<'a> {
        ActiveCtx {
            cfg,
            view,
            reveal: false,
            plan_only,
            resolver_override: Some(addr),
        }
    }

    #[test]
    fn override_must_be_loopback_or_configured() {
        let v = build(&fixture_inspection(), &[]);
        assert!(check_override("127.0.0.1:5353".parse().unwrap(), &v).is_ok());
        assert!(check_override("10.64.0.1:53".parse().unwrap(), &v).is_ok());
        assert!(check_override("203.0.113.77:53".parse().unwrap(), &v).is_err());
    }

    #[test]
    fn leaktest_against_fake_resolver() {
        let addr = fake::spawn(|name, _| Answer {
            rcode: 0,
            ad: false,
            delay: Duration::ZERO,
            records: if name.starts_with("o-o") {
                vec![fake::txt("198.51.100.9")]
            } else {
                vec![fake::a([198, 51, 100, 9])]
            },
        });
        let mut cfg = Config::default();
        let v = build(&fixture_inspection(), &[]);
        let out = leaktest(&ctx(&cfg, &v, addr, false));
        assert_eq!(out.checks[0].state, CheckState::Completed);
        assert_eq!(out.result.observed_egress.len(), 1);
        assert!(out
            .findings
            .iter()
            .any(|f| f.id == "dns.leaktest.egress_observed"));

        cfg.leak_test.expected_egress = vec!["203.0.113.1".into()];
        let out = leaktest(&ctx(&cfg, &v, addr, false));
        assert_eq!(out.result.matches_expected, Some(false));
        assert!(out
            .findings
            .iter()
            .any(|f| f.id == "dns.leaktest.unexpected_egress"
                && f.severity == Severity::AttentionRecommended));
    }

    #[test]
    fn leaktest_with_no_answers_is_unavailable() {
        let addr = fake::spawn(|_, _| Answer {
            rcode: 3,
            ad: false,
            delay: Duration::ZERO,
            records: vec![],
        });
        let cfg = Config::default();
        let v = build(&fixture_inspection(), &[]);
        let out = leaktest(&ctx(&cfg, &v, addr, false));
        assert_eq!(out.checks[0].state, CheckState::Failed);
        assert_eq!(out.findings[0].status, Status::Unavailable);
    }

    #[test]
    fn plan_only_sends_nothing() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let addr = fake::spawn(move |_, _| {
            h.fetch_add(1, Ordering::SeqCst);
            Answer {
                rcode: 0,
                ad: false,
                delay: Duration::ZERO,
                records: vec![],
            }
        });
        let cfg = Config::default();
        let v = build(&fixture_inspection(), &[]);
        let c = ctx(&cfg, &v, addr, true);
        assert_eq!(leaktest(&c).checks[0].state, CheckState::Skipped);
        assert_eq!(latency(&c).checks[0].state, CheckState::Skipped);
        assert_eq!(dnssec_verify(&c).checks[0].state, CheckState::Skipped);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn latency_and_dnssec_against_fake() {
        let addr = fake::spawn(|name, _| Answer {
            rcode: if name == "bogus.example" { 2 } else { 0 },
            ad: name == "signed.example",
            delay: Duration::from_millis(5),
            records: if name == "bogus.example" {
                vec![]
            } else {
                vec![fake::a([192, 0, 2, 1])]
            },
        });
        let mut cfg = Config::default();
        cfg.latency.attempts = 2;
        cfg.dnssec_test.signed_domain = "signed.example".into();
        cfg.dnssec_test.bogus_domain = Some("bogus.example".into());
        let v = build(&fixture_inspection(), &[]);
        let c = ctx(&cfg, &v, addr, false);
        let l = latency(&c);
        assert_eq!(l.result.targets[0].state, "measured");
        assert_eq!(l.result.targets[0].samples_ms.len(), 2);
        assert!(l.result.targets[0].median_ms.unwrap() >= 4.0);
        let d = dnssec_verify(&c);
        let ids: Vec<_> = d.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"dns.dnssec_verify.authenticated"));
        assert!(ids.contains(&"dns.dnssec_verify.bogus_rejected"));
    }

    #[test]
    fn latency_skips_dot_scopes_for_cleartext() {
        let cfg = Config::default();
        let v = build(&fixture_inspection(), &[]);
        let c = ActiveCtx {
            cfg: &cfg,
            view: &v,
            reveal: false,
            plan_only: true,
            resolver_override: None,
        };
        let t = latency_targets(&c);
        // eth0 is opportunistic DoT in the fixture → skipped; wg0 (DoT off) measured.
        assert!(t
            .iter()
            .find(|x| x.addr == "192.0.2.53")
            .unwrap()
            .skip
            .is_some());
        assert!(t
            .iter()
            .find(|x| x.addr == "10.64.0.1")
            .unwrap()
            .skip
            .is_none());
        assert_eq!(t[0].scope, "system-resolver");
    }
}
