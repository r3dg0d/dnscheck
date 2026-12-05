//! Minimal DNS-over-UDP client used only by the opt-in active checks.
//! One question per query; A/AAAA/TXT answers parsed; EDNS0 with the DO
//! bit for the DNSSEC check. No TCP fallback: truncated answers are reported.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub const TYPE_A: u16 = 1;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;

pub fn qtype_from_str(s: &str) -> Option<u16> {
    match s.to_ascii_uppercase().as_str() {
        "A" => Some(TYPE_A),
        "AAAA" => Some(TYPE_AAAA),
        "TXT" => Some(TYPE_TXT),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Txt(Vec<String>),
    Other(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub id: u16,
    pub rcode: u8,
    pub truncated: bool,
    /// Authenticated Data: the answering resolver claims DNSSEC validation.
    pub ad: bool,
    pub answers: Vec<RData>,
}

impl Response {
    pub fn rcode_name(&self) -> &'static str {
        match self.rcode {
            0 => "NOERROR",
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            4 => "NOTIMP",
            5 => "REFUSED",
            _ => "OTHER",
        }
    }

    /// IP addresses found in A/AAAA answers and in TXT strings.
    pub fn addresses(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for a in &self.answers {
            match a {
                RData::A(ip) => out.push(IpAddr::V4(*ip)),
                RData::Aaaa(ip) => out.push(IpAddr::V6(*ip)),
                RData::Txt(parts) => {
                    for p in parts {
                        // Google's TXT may be "edns0-client-subnet 192.0.2.0/24"; only bare IPs count.
                        if let Ok(ip) = p.trim().parse() {
                            out.push(ip);
                        }
                    }
                }
                RData::Other(_) => {}
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryError {
    InvalidName,
    Timeout,
    Io(String),
    Malformed(String),
}

impl std::fmt::Display for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidName => write!(f, "invalid query name"),
            Self::Timeout => write!(f, "no answer before timeout"),
            Self::Io(e) => write!(f, "socket error: {e}"),
            Self::Malformed(e) => write!(f, "malformed response: {e}"),
        }
    }
}

fn random_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(Instant::now().elapsed().as_nanos());
    h.finish() as u16
}

pub fn build_query(
    id: u16,
    name: &str,
    qtype: u16,
    dnssec_ok: bool,
) -> Result<Vec<u8>, QueryError> {
    let mut b = Vec::with_capacity(64);
    b.extend_from_slice(&id.to_be_bytes());
    b.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    b.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    b.extend_from_slice(&[0, 0, 0, 0]); // AN, NS
    b.extend_from_slice(&(dnssec_ok as u16).to_be_bytes()); // ARCOUNT
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return Err(QueryError::InvalidName);
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(QueryError::InvalidName);
        }
        b.push(label.len() as u8);
        b.extend_from_slice(label.as_bytes());
    }
    b.push(0);
    b.extend_from_slice(&qtype.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes()); // IN
    if dnssec_ok {
        // OPT RR: root name, type 41, UDP size 1232, ext-rcode/version 0, DO flag.
        b.push(0);
        b.extend_from_slice(&TYPE_OPT.to_be_bytes());
        b.extend_from_slice(&1232u16.to_be_bytes());
        b.extend_from_slice(&[0, 0, 0x80, 0]);
        b.extend_from_slice(&0u16.to_be_bytes());
    }
    Ok(b)
}

fn skip_name(buf: &[u8], mut pos: usize) -> Result<usize, QueryError> {
    let mut guard = 0;
    loop {
        guard += 1;
        if guard > 128 {
            return Err(QueryError::Malformed("name too long".into()));
        }
        let len = *buf
            .get(pos)
            .ok_or_else(|| QueryError::Malformed("truncated name".into()))?
            as usize;
        if len == 0 {
            return Ok(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Ok(pos + 2);
        }
        pos += 1 + len;
    }
}

fn u16_at(buf: &[u8], pos: usize) -> Result<u16, QueryError> {
    buf.get(pos..pos + 2)
        .map(|s| u16::from_be_bytes([s[0], s[1]]))
        .ok_or_else(|| QueryError::Malformed("truncated".into()))
}

pub fn parse_response(buf: &[u8]) -> Result<Response, QueryError> {
    if buf.len() < 12 {
        return Err(QueryError::Malformed("short header".into()));
    }
    let id = u16_at(buf, 0)?;
    let flags = u16_at(buf, 2)?;
    if flags & 0x8000 == 0 {
        return Err(QueryError::Malformed("not a response".into()));
    }
    let qd = u16_at(buf, 4)?;
    let an = u16_at(buf, 6)?;
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(buf, pos)? + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..an {
        pos = skip_name(buf, pos)?;
        let rtype = u16_at(buf, pos)?;
        let rdlen = u16_at(buf, pos + 8)? as usize;
        let start = pos + 10;
        let rd = buf
            .get(start..start + rdlen)
            .ok_or_else(|| QueryError::Malformed("truncated rdata".into()))?;
        answers.push(match (rtype, rdlen) {
            (TYPE_A, 4) => RData::A(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])),
            (TYPE_AAAA, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(rd);
                RData::Aaaa(Ipv6Addr::from(o))
            }
            (TYPE_TXT, _) => {
                let mut parts = Vec::new();
                let mut i = 0;
                while i < rd.len() {
                    let l = rd[i] as usize;
                    let s = rd
                        .get(i + 1..i + 1 + l)
                        .ok_or_else(|| QueryError::Malformed("bad TXT".into()))?;
                    parts.push(String::from_utf8_lossy(s).into_owned());
                    i += 1 + l;
                }
                RData::Txt(parts)
            }
            (t, _) => RData::Other(t),
        });
        pos = start + rdlen;
    }
    Ok(Response {
        id,
        rcode: (flags & 0x000f) as u8,
        truncated: flags & 0x0200 != 0,
        ad: flags & 0x0020 != 0,
        answers,
    })
}

/// Send one query and wait for the matching answer. Returns the response
/// and the round-trip time.
pub fn query(
    server: SocketAddr,
    name: &str,
    qtype: u16,
    dnssec_ok: bool,
    timeout: Duration,
) -> Result<(Response, Duration), QueryError> {
    let id = random_id();
    let pkt = build_query(id, name, qtype, dnssec_ok)?;
    let bind: SocketAddr = if server.is_ipv6() {
        "[::]:0".parse().expect("addr")
    } else {
        "0.0.0.0:0".parse().expect("addr")
    };
    let sock = UdpSocket::bind(bind).map_err(|e| QueryError::Io(e.to_string()))?;
    sock.connect(server)
        .map_err(|e| QueryError::Io(e.to_string()))?;
    let start = Instant::now();
    sock.send(&pkt).map_err(|e| QueryError::Io(e.to_string()))?;
    let mut buf = [0u8; 4096];
    loop {
        let left = timeout
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or(QueryError::Timeout)?;
        sock.set_read_timeout(Some(left))
            .map_err(|e| QueryError::Io(e.to_string()))?;
        match sock.recv(&mut buf) {
            Ok(n) => {
                let rtt = start.elapsed();
                match parse_response(&buf[..n]) {
                    Ok(r) if r.id == id => return Ok((r, rtt)),
                    _ => continue, // stray or spoofed packet: keep waiting
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(QueryError::Timeout)
            }
            Err(e) => return Err(QueryError::Io(e.to_string())),
        }
    }
}

/// Parse `ip`, `ip:port`, `[v6]:port`; default port 53.
pub fn parse_server(s: &str) -> Option<SocketAddr> {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(sa);
    }
    s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53))
}

/// Test helper: a local fake resolver answering from a closure.
#[cfg(test)]
pub mod fake {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    pub struct Answer {
        pub rcode: u8,
        pub ad: bool,
        pub records: Vec<(u16, Vec<u8>)>,
        pub delay: Duration,
    }

    pub fn a(ip: [u8; 4]) -> (u16, Vec<u8>) {
        (TYPE_A, ip.to_vec())
    }

    pub fn txt(s: &str) -> (u16, Vec<u8>) {
        let mut v = vec![s.len() as u8];
        v.extend_from_slice(s.as_bytes());
        (TYPE_TXT, v)
    }

    /// Echo the question, attach answers. Returns the bound address.
    pub fn spawn<F>(handler: F) -> SocketAddr
    where
        F: Fn(&str, u16) -> Answer + Send + Sync + 'static,
    {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let handler = Arc::new(handler);
        thread::spawn(move || {
            let mut buf = [0u8; 1500];
            while let Ok((n, peer)) = sock.recv_from(&mut buf) {
                let q = &buf[..n];
                let end = skip_name(q, 12).unwrap();
                let mut labels = Vec::new();
                let mut p = 12;
                while q[p] != 0 {
                    let l = q[p] as usize;
                    labels.push(String::from_utf8_lossy(&q[p + 1..p + 1 + l]).into_owned());
                    p += 1 + l;
                }
                let qtype = u16::from_be_bytes([q[end], q[end + 1]]);
                let ans = handler(&labels.join("."), qtype);
                thread::sleep(ans.delay);
                let mut r = q[..end + 4].to_vec();
                let flags: u16 = 0x8180 | u16::from(ans.rcode) | if ans.ad { 0x0020 } else { 0 };
                r[2..4].copy_from_slice(&flags.to_be_bytes());
                r[6..8].copy_from_slice(&(ans.records.len() as u16).to_be_bytes());
                r[10..12].copy_from_slice(&0u16.to_be_bytes());
                for (t, data) in &ans.records {
                    r.extend_from_slice(&[0xc0, 12]);
                    r.extend_from_slice(&t.to_be_bytes());
                    r.extend_from_slice(&1u16.to_be_bytes());
                    r.extend_from_slice(&60u32.to_be_bytes());
                    r.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    r.extend_from_slice(data);
                }
                let _ = sock.send_to(&r, peer);
            }
        });
        addr
    }
}

#[cfg(test)]
mod tests {
    use super::fake::*;
    use super::*;

    #[test]
    fn query_roundtrip_against_local_fake() {
        let addr = spawn(|name, qt| {
            assert_eq!(name, "whoami.example.com");
            Answer {
                rcode: 0,
                ad: false,
                records: if qt == TYPE_A {
                    vec![a([198, 51, 100, 7])]
                } else {
                    vec![txt("198.51.100.8")]
                },
                delay: Duration::ZERO,
            }
        });
        let (r, _) = query(
            addr,
            "whoami.example.com",
            TYPE_A,
            false,
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(
            r.addresses(),
            vec!["198.51.100.7".parse::<IpAddr>().unwrap()]
        );
        let (r, _) = query(
            addr,
            "whoami.example.com.",
            TYPE_TXT,
            true,
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(
            r.addresses(),
            vec!["198.51.100.8".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn ad_flag_and_rcode() {
        let addr = spawn(|_, _| Answer {
            rcode: 2,
            ad: true,
            records: vec![],
            delay: Duration::ZERO,
        });
        let (r, _) = query(addr, "example.com", TYPE_A, true, Duration::from_secs(2)).unwrap();
        assert!(r.ad);
        assert_eq!(r.rcode_name(), "SERVFAIL");
    }

    #[test]
    fn timeout_is_reported() {
        let addr = spawn(|_, _| Answer {
            rcode: 0,
            ad: false,
            records: vec![],
            delay: Duration::from_millis(800),
        });
        assert_eq!(
            query(
                addr,
                "example.com",
                TYPE_A,
                false,
                Duration::from_millis(150)
            )
            .unwrap_err(),
            QueryError::Timeout
        );
    }

    #[test]
    fn rejects_bad_names_and_short_packets() {
        assert_eq!(
            build_query(1, "bad name.example", TYPE_A, false).unwrap_err(),
            QueryError::InvalidName
        );
        assert_eq!(
            build_query(1, "", TYPE_A, false).unwrap_err(),
            QueryError::InvalidName
        );
        assert!(parse_response(&[0; 5]).is_err());
        let mut q = build_query(7, "example.com", TYPE_A, false).unwrap();
        assert!(parse_response(&q).is_err(), "a query is not a response");
        q[2] |= 0x80;
        q[6] = 0;
        q[7] = 3; // claims answers that are not there
        assert!(parse_response(&q).is_err());
    }

    #[test]
    fn server_parsing() {
        assert_eq!(parse_server("192.0.2.1").unwrap().port(), 53);
        assert_eq!(parse_server("127.0.0.1:5353").unwrap().port(), 5353);
        assert_eq!(parse_server("[2001:db8::1]:53").unwrap().port(), 53);
        assert!(parse_server("example.com").is_none());
    }
}
