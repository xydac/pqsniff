//! SSH: both sides send a version banner and a KEXINIT message in the clear before any key is
//! agreed (RFC 4253 §4.2, §7.1). KEXINIT lists every algorithm a side supports, in order of
//! preference. Nothing announces the choice: both sides independently take the first algorithm
//! on the client's list that the server also lists, so it can be worked out from the two lists.
//!
//! The kernel filter passes only segments that start a banner or a cleartext KEXINIT, on any
//! port, so bulk SSH traffic never reaches userspace. A KEXINIT longer than one segment (modern
//! OpenSSH clients send ~1.5 KB) is cut where the filter dropped its tail; the key-exchange list
//! comes first, so the kex is still known, and later lists are used only if they arrived whole.

use super::{jlist, jstr, mac_str, Key, Pkt, Sniffer, Stream};
use std::fmt::Write as _;

/// KEXINIT name-lists, in wire order.
const KEX: usize = 0;
const HOSTKEY: usize = 1;
const ENC_CS: usize = 2;
const ENC_SC: usize = 3;
const MAC_CS: usize = 4;
const MAC_SC: usize = 5;
const COMP_CS: usize = 6;
const COMP_SC: usize = 7;
const LISTS: usize = 10;

/// netifyd risk ids (nd-risks.hpp), set like nDPI's ssh.c: a side offers an obsolete cipher.
pub const RISK_OBSOLETE_CLIENT: u16 = 25;
pub const RISK_OBSOLETE_SERVER: u16 = 26;
const OBSOLETE_CIPHERS: [&str; 6] = ["arcfour256", "arcfour128", "3des-cbc", "blowfish-cbc", "cast128-cbc", "arcfour"];

const CLIENT_MARKERS: [&str; 2] = ["ext-info-c", "kex-strict-c-v00@openssh.com"];
const SERVER_MARKERS: [&str; 2] = ["ext-info-s", "kex-strict-s-v00@openssh.com"];

/// Post-quantum or hybrid key exchange: ML-KEM, Streamlined NTRU Prime, or the older Kyber drafts.
pub fn is_pq(kex: &str) -> bool {
    kex.contains("mlkem") || kex.contains("sntrup") || kex.contains("kyber")
}
/// Entries in the kex list that signal extensions rather than name a method.
fn pseudo(name: &str) -> bool {
    name.starts_with("ext-info-") || name.starts_with("kex-strict-") || name == "kex-guess2@matt.ucc.asn.au"
}
/// AEAD ciphers carry their own integrity: no separate MAC is negotiated.
fn aead(cipher: &str) -> bool {
    cipher.contains("gcm") || cipher.starts_with("chacha20-poly1305")
}

/// The first algorithm on the client's list that the server also supports (RFC 4253 §7.1).
pub fn negotiate<'a>(client: &'a [String], server: &[String]) -> Option<&'a str> {
    client.iter().find(|c| !pseudo(c) && server.contains(c)).map(|s| s.as_str())
}

/// The name-lists of one KEXINIT that arrived whole (a cut one is left out).
#[derive(Clone, Default, Debug)]
pub struct KexInit {
    pub lists: Vec<Vec<String>>,
}
impl KexInit {
    fn list(&self, i: usize) -> Option<&[String]> {
        self.lists.get(i).map(|v| v.as_slice())
    }
    fn has(&self, name: &str) -> bool {
        self.list(KEX).is_some_and(|l| l.iter().any(|n| n == name))
    }
    /// HASSH (Salesforce): MD5 of "kex;cipher;mac;compression" for this side's direction.
    fn hassh(&self, client: bool) -> Option<String> {
        use md5::{Digest, Md5};
        let (e, m, c) = if client { (ENC_CS, MAC_CS, COMP_CS) } else { (ENC_SC, MAC_SC, COMP_SC) };
        let s = [KEX, e, m, c].iter().map(|&i| self.list(i).map(|l| l.join(","))).collect::<Option<Vec<_>>>()?.join(";");
        Some(Md5::digest(s.as_bytes()).iter().map(|b| format!("{:02x}", b)).collect())
    }
}

/// The banner line and the KEXINIT that follows it, from one side's reassembled bytes.
pub fn parse(d: &[u8]) -> (Option<String>, Option<KexInit>) {
    // "SSH-protoversion-softwareversion SP comments CR LF", at most 255 bytes
    let Some(nl) = d.iter().take(255).position(|&b| b == b'\n') else { return (None, None) };
    let line = String::from_utf8_lossy(&d[..nl]).trim_end_matches('\r').to_string();
    if !line.starts_with("SSH-") || line[4..].find('-').is_none() {
        return (None, None);
    }
    // binary packet: uint32 length, byte padding length, payload (byte 20 = KEXINIT), padding
    let p = &d[nl + 1..];
    if p.len() < 6 + 16 || p[5] != 20 {
        return (Some(line), None);
    }
    let len = u32::from_be_bytes([p[0], p[1], p[2], p[3]]) as usize;
    if !(16..=35000).contains(&len) {
        return (Some(line), None);
    }
    let body = &p[6 + 16..p.len().min(4 + len).max(6 + 16)]; // after the message type and 16-byte cookie
    let mut kx = KexInit::default();
    let mut o = 0;
    while kx.lists.len() < LISTS && o + 4 <= body.len() {
        let n = u32::from_be_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]) as usize;
        let Some(names) = body.get(o + 4..o + 4 + n) else { break };
        let s = String::from_utf8_lossy(names);
        kx.lists.push(if s.is_empty() { vec![] } else { s.split(',').map(String::from).collect() });
        o += 4 + n;
    }
    (Some(line), if kx.lists.is_empty() { None } else { Some(kx) })
}

struct Side {
    addr: (std::net::IpAddr, u16),
    mac: [u8; 6],
    stream: Stream,
    banner: Option<String>,
    kex: Option<KexInit>,
}
impl Default for Side {
    fn default() -> Self {
        Side { addr: (std::net::Ipv4Addr::UNSPECIFIED.into(), 0), mac: [0; 6], stream: Stream::default(), banner: None, kex: None }
    }
}
impl Side {
    fn complete(&self) -> bool {
        self.kex.as_ref().is_some_and(|k| k.lists.len() == LISTS)
    }
}

/// One SSH connection: side 0 sent the first banner seen, side 1 is its peer.
pub struct Conn {
    t: f64,
    pub last: f64,
    sides: [Side; 2],
    pub done: bool,
}

impl Conn {
    /// Which side is the client: KEXINIT markers first, then port 22, then the lower port.
    fn client(&self) -> usize {
        for (i, s) in self.sides.iter().enumerate() {
            if let Some(k) = &s.kex {
                if CLIENT_MARKERS.iter().any(|m| k.has(m)) {
                    return i;
                }
                if SERVER_MARKERS.iter().any(|m| k.has(m)) {
                    return 1 - i;
                }
            }
        }
        let port = |i: usize| self.sides[i].addr.1;
        match (port(0), port(1)) {
            (22, _) => 1,
            (_, 22) => 0,
            (a, b) if a < b => 1,
            _ => 0,
        }
    }

    fn line(&self) -> Option<String> {
        let ci = self.client();
        let (c, s) = (&self.sides[ci], &self.sides[1 - ci]);
        let (ca, sa) = (c.addr, s.addr);
        if c.banner.is_none() && s.banner.is_none() {
            return None;
        }
        let mut j = String::new();
        let _ = write!(
            j,
            "{{\"t\":{:.3},\"proto\":\"ssh\",\"mac\":\"{}\",\"client\":\"{}\",\"server\":\"{}\",\"port\":{}",
            self.t,
            mac_str(&c.mac),
            ca.0,
            sa.0,
            sa.1
        );
        for (k, b) in [("client_banner", &c.banner), ("server_banner", &s.banner)] {
            if let Some(b) = b {
                let _ = write!(j, ",\"{}\":{}", k, jstr(b));
            }
        }
        let (ck, sk) = (c.kex.as_ref(), s.kex.as_ref());
        for (k, h) in [("hassh", ck.and_then(|x| x.hassh(true))), ("hassh_server", sk.and_then(|x| x.hassh(false)))] {
            if let Some(h) = h {
                let _ = write!(j, ",\"{}\":\"{}\"", k, h);
            }
        }
        let kexes = |k: Option<&KexInit>| {
            k.and_then(|x| x.list(KEX)).map(|l| l.iter().filter(|n| !pseudo(n)).cloned().collect::<Vec<_>>())
        };
        let mut risks = vec![];
        let obsolete = |k: Option<&KexInit>, i| k.and_then(|x| x.list(i)).is_some_and(|l| l.iter().any(|n| OBSOLETE_CIPHERS.contains(&n.as_str())));
        if obsolete(ck, ENC_CS) || c.banner.as_deref().is_some_and(old_protocol) {
            risks.push(RISK_OBSOLETE_CLIENT);
        }
        if obsolete(sk, ENC_SC) || s.banner.as_deref().is_some_and(old_protocol) {
            risks.push(RISK_OBSOLETE_SERVER);
        }
        match kexes(ck) {
            Some(o) => {
                let _ = write!(j, ",\"offered\":{},\"client_pq\":{}", jlist(&o), o.iter().any(|n| is_pq(n)));
            }
            None => j.push_str(",\"client_kexinit\":false"),
        }
        match kexes(sk) {
            Some(o) => {
                let _ = write!(j, ",\"server_pq\":{}", o.iter().any(|n| is_pq(n)));
            }
            None => j.push_str(",\"server_kexinit\":false"),
        }
        if let (Some(ck), Some(sk)) = (ck, sk) {
            let pick = |ci: usize, si: usize| Some(negotiate(ck.list(ci)?, sk.list(si)?));
            if let Some(kex) = pick(KEX, KEX) {
                match kex {
                    Some(k) => {
                        let _ = write!(j, ",\"chosen\":{},\"pq\":{}", jstr(k), is_pq(k));
                    }
                    None => j.push_str(",\"chosen\":null,\"pq\":false"), // no common method: the connection fails
                }
            }
            if let Some(Some(h)) = pick(HOSTKEY, HOSTKEY) {
                let _ = write!(j, ",\"host_key\":{}", jstr(h));
            }
            if let Some(Some(e)) = pick(ENC_CS, ENC_CS) {
                let _ = write!(j, ",\"cipher\":{}", jstr(e));
                if !aead(e) {
                    if let Some(Some(m)) = pick(MAC_CS, MAC_CS) {
                        let _ = write!(j, ",\"hmac\":{}", jstr(m));
                    }
                }
            }
            let strict = ck.has("kex-strict-c-v00@openssh.com") && sk.has("kex-strict-s-v00@openssh.com");
            let _ = write!(j, ",\"strict_kex\":{}", strict);
        }
        let _ = write!(j, ",\"risks\":[{}]}}\n", risks.iter().map(|r| r.to_string()).collect::<Vec<_>>().join(","));
        Some(j)
    }
}

/// SSH protocol 1 (but not "1.99", which means a server that also speaks 2.0).
fn old_protocol(banner: &str) -> bool {
    banner.starts_with("SSH-1.") && !banner.starts_with("SSH-1.99-")
}

fn starts_banner(b: &[u8]) -> bool {
    b.starts_with(b"SSH-")
}

impl Sniffer {
    /// Handle a TCP segment if it belongs to SSH. Returns false to let TLS look at it.
    pub(super) fn ssh_packet(&mut self, ts: f64, p: &Pkt, payload: &[u8]) -> bool {
        let fwd: Key = (p.src, p.sport, p.dst, p.dport, false);
        let rev: Key = (p.dst, p.dport, p.src, p.sport, false);
        let (key, side) = if self.ssh.contains_key(&fwd) {
            (fwd, 0)
        } else if self.ssh.contains_key(&rev) {
            (rev, 1)
        } else if starts_banner(payload) && self.conns.len() + self.ssh.len() <= 50_000 {
            let mut c = Conn { t: ts, last: ts, sides: Default::default(), done: false };
            c.sides[0].addr = (p.src, p.sport);
            c.sides[1].addr = (p.dst, p.dport);
            self.ssh.insert(fwd, c);
            (fwd, 0)
        } else {
            return false;
        };
        let c = self.ssh.get_mut(&key).unwrap();
        c.last = ts;
        if c.done || payload.is_empty() {
            return true;
        }
        let s = &mut c.sides[side];
        s.mac = p.smac;
        s.stream.put_tcp(p.seq, payload, starts_banner);
        let (banner, kex) = parse(&s.stream.data);
        s.banner = banner;
        if kex.is_some() {
            s.kex = kex;
        }
        if c.sides.iter().all(Side::complete) {
            self.ssh_emit(key);
        }
        true
    }

    fn ssh_emit(&mut self, k: Key) {
        let Some(c) = self.ssh.get_mut(&k) else { return };
        if c.done {
            return;
        }
        c.done = true;
        let line = c.line();
        let t = c.t;
        for s in c.sides.iter_mut() {
            s.stream = Stream::default();
        }
        if let Some(l) = line {
            self.write(t, &l);
            self.emitted += 1;
        }
    }

    pub(super) fn ssh_gc(&mut self, now: f64) {
        let mut ripe = vec![];
        let mut stale = vec![];
        for (k, c) in &self.ssh {
            // Both kex lists are in but a KEXINIT was cut short: its tail won't come through the filter.
            let kex_known = c.sides.iter().all(|s| s.kex.is_some());
            if !c.done && kex_known && now - c.t > 3.0 {
                ripe.push(*k);
            }
            if now - c.last > if c.done { 120.0 } else { 15.0 } {
                stale.push(*k);
            }
        }
        for k in ripe {
            self.ssh_emit(k);
        }
        for k in stale {
            self.ssh_emit(k); // one side never sent its KEXINIT: still a line
            self.ssh.remove(&k);
        }
    }
}
