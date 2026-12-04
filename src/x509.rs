//! Just enough X.509 (DER) to audit a server's leaf certificate: issuer and subject names,
//! validity dates, DNS/IP subject-alternative names. No signature checking — this reports
//! what was on the wire, it doesn't decide trust.

pub struct Cert {
    pub issuer: String,  // "C=US, O=Example, CN=Example CA"
    pub subject: String,
    pub cn: Option<String>,
    pub not_before: i64, // unix seconds
    pub not_after: i64,
    pub dns: Vec<String>,
    pub ips: Vec<String>,
    pub self_signed: bool,
}

struct Der<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Der<'a> {
    fn new(b: &'a [u8]) -> Self {
        Der { b, p: 0 }
    }
    /// Next TLV: (tag, contents).
    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.b.get(self.p)?;
        let l0 = *self.b.get(self.p + 1)? as usize;
        let mut p = self.p + 2;
        let len = if l0 < 0x80 {
            l0
        } else {
            let n = l0 & 0x7f;
            if n == 0 || n > 4 {
                return None;
            }
            let mut v = 0usize;
            for i in 0..n {
                v = (v << 8) | *self.b.get(p + i)? as usize;
            }
            p += n;
            v
        };
        let body = self.b.get(p..p.checked_add(len)?)?;
        self.p = p + len;
        Some((tag, body))
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.p).copied()
    }
    fn done(&self) -> bool {
        self.p >= self.b.len()
    }
}

fn attr_name(oid: &[u8]) -> Option<&'static str> {
    match oid {
        [0x55, 0x04, 0x03] => Some("CN"),
        [0x55, 0x04, 0x06] => Some("C"),
        [0x55, 0x04, 0x07] => Some("L"),
        [0x55, 0x04, 0x08] => Some("ST"),
        [0x55, 0x04, 0x0a] => Some("O"),
        [0x55, 0x04, 0x0b] => Some("OU"),
        _ => None,
    }
}

/// Distinguished name in wire order, e.g. "C=US, O=Let's Encrypt, CN=R11", plus the CN.
fn name(b: &[u8]) -> (String, Option<String>) {
    let mut parts = vec![];
    let mut cn = None;
    let mut rdns = Der::new(b);
    while let Some((_, set)) = rdns.next() {
        let mut s = Der::new(set);
        while let Some((_, atv)) = s.next() {
            let mut a = Der::new(atv);
            let (Some((_, oid)), Some((_, val))) = (a.next(), a.next()) else { continue };
            if let Some(n) = attr_name(oid) {
                let v = String::from_utf8_lossy(val).into_owned();
                if n == "CN" {
                    cn = Some(v.clone());
                }
                parts.push(format!("{}={}", n, v));
            }
        }
    }
    (parts.join(", "), cn)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}

fn time(tag: u8, b: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(b).ok()?;
    let n = |a: usize, l: usize| s.get(a..a + l)?.parse::<i64>().ok();
    let (y, o) = match tag {
        0x17 => {
            let yy = n(0, 2)?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, 2)
        }
        0x18 => (n(0, 4)?, 4),
        _ => return None,
    };
    let (mo, d, h, mi) = (n(o, 2)?, n(o + 2, 2)?, n(o + 4, 2)?, n(o + 6, 2)?);
    let sec = n(o + 8, 2).unwrap_or(0);
    Some(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + sec)
}

pub fn parse(der: &[u8]) -> Option<Cert> {
    let (_, cert) = Der::new(der).next()?;
    let (_, tbs) = Der::new(cert).next()?;
    let mut t = Der::new(tbs);
    if t.peek()? == 0xa0 {
        t.next()?; // version
    }
    t.next()?; // serial
    t.next()?; // signature algorithm
    let (_, issuer_b) = t.next()?;
    let (_, validity) = t.next()?;
    let (_, subject_b) = t.next()?;
    t.next()?; // public key
    let mut v = Der::new(validity);
    let (t1, nb) = v.next()?;
    let (t2, na) = v.next()?;
    let (issuer, _) = name(issuer_b);
    let (subject, cn) = name(subject_b);
    let mut c = Cert {
        self_signed: issuer_b == subject_b,
        issuer,
        subject,
        cn,
        not_before: time(t1, nb)?,
        not_after: time(t2, na)?,
        dns: vec![],
        ips: vec![],
    };
    while !t.done() {
        let Some((tag, body)) = t.next() else { break };
        if tag != 0xa3 {
            continue;
        }
        let Some((_, exts)) = Der::new(body).next() else { break };
        let mut e = Der::new(exts);
        while let Some((_, ext)) = e.next() {
            let mut x = Der::new(ext);
            let Some((_, oid)) = x.next() else { continue };
            if oid != [0x55, 0x1d, 0x11] {
                continue; // only subjectAltName
            }
            let mut val = x.next();
            if matches!(val, Some((0x01, _))) {
                val = x.next(); // critical flag
            }
            let Some((_, octets)) = val else { continue };
            let Some((_, names)) = Der::new(octets).next() else { continue };
            let mut g = Der::new(names);
            while let Some((gt, gv)) = g.next() {
                match gt {
                    0x82 => c.dns.push(String::from_utf8_lossy(gv).to_lowercase()),
                    0x87 if gv.len() == 4 => c.ips.push(format!("{}.{}.{}.{}", gv[0], gv[1], gv[2], gv[3])),
                    _ => {}
                }
            }
        }
    }
    Some(c)
}

/// Does the certificate cover this hostname (SAN DNS names, else CN; one-label wildcards)?
pub fn matches(c: &Cert, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_lowercase();
    if c.ips.iter().any(|ip| *ip == host) {
        return true;
    }
    let names: Vec<String> = if c.dns.is_empty() { c.cn.iter().map(|s| s.to_lowercase()).collect() } else { c.dns.clone() };
    names.iter().any(|n| {
        if let Some(rest) = n.strip_prefix("*.") {
            host.split_once('.').map(|(_, h)| h == rest).unwrap_or(false)
        } else {
            *n == host
        }
    })
}
