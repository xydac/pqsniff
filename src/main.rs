//! pqsniff — passive post-quantum TLS / QUIC / SSH handshake logger.
//!
//! Watches an interface (or reads a pcap file) for the two handshake messages that are
//! still sent in the clear and prints one JSON line per connection:
//!   * ClientHello: which key-exchange groups the device offers, and which it sends key
//!     shares for (SNI, ALPN, ECH too);
//!   * ServerHello: which group the server picked (TLS 1.3 key_share), the cipher, and
//!     whether it first asked the client to retry (HelloRetryRequest).
//! TCP 443 is reassembled (post-quantum ClientHellos are ~1.8 KB, more than one segment).
//! QUIC (UDP 443) hides the same messages inside "Initial" packets whose keys are derived
//! from public values (RFC 9001 §5.2), so they are decrypted here to read the handshake.
//! Nothing past the handshake is kept: payload after the hellos is dropped.
//!
//! Also: JA4 client fingerprint, the server's leaf certificate on TLS <= 1.2 (TLS 1.3 encrypts
//! it), and nDPI/netifyd-numbered risk ids (expired / expiring / mismatched / self-signed /
//! too-long certificate, obsolete TLS, weak cipher, no SNI).
//!
//! SSH (`ssh.rs`): the version banners and KEXINIT lists are in the clear too; the chosen key
//! exchange, host key and cipher are worked out from them, plus HASSH fingerprints.
//!
//! See `pqsniff --help` and README.md.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::Write;
use std::net::IpAddr;


#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
mod filter;
mod ssh;
mod tui;
mod view;
mod x509;
#[cfg(test)]
mod tests;

// ------------------------------------------------------------------ names
fn group_name(g: u16) -> String {
    match g {
        0x0017 => "secp256r1".into(),
        0x0018 => "secp384r1".into(),
        0x0019 => "secp521r1".into(),
        0x001d => "x25519".into(),
        0x001e => "x448".into(),
        0x0100..=0x0104 => format!("ffdhe{}", [2048, 3072, 4096, 6144, 8192][(g - 0x100) as usize]),
        0x0200 => "MLKEM512".into(),
        0x0201 => "MLKEM768".into(),
        0x0202 => "MLKEM1024".into(),
        0x11eb => "SecP256r1MLKEM768".into(),
        0x11ec => "X25519MLKEM768".into(),
        0x11ed => "SecP384r1MLKEM1024".into(),
        0x6399 => "X25519Kyber768Draft00".into(), // pre-standard; still seen on old stacks
        0x639a => "SecP256r1Kyber768Draft00".into(),
        _ => format!("0x{:04x}", g),
    }
}
/// Post-quantum hybrid or pure ML-KEM / Kyber group.
fn is_pq(g: u16) -> bool {
    matches!(g, 0x0200..=0x0202 | 0x11eb..=0x11ed | 0x6399 | 0x639a)
}
fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && (v >> 8) == (v & 0xff)
}

// ------------------------------------------------------------------ hello parsing
#[derive(Default, Clone)]
struct ClientHello {
    legacy: u16,
    ciphers: Vec<u16>,
    exts: Vec<u16>,
    sigalgs: Vec<u16>,
    sid: Vec<u8>,
    sni: Option<String>,
    groups: Vec<u16>,
    shares: Vec<u16>,
    versions: Vec<u16>,
    alpn: Vec<String>,
    ech: bool,
}
#[derive(Default, Clone)]
struct ServerHello {
    version: u16, // negotiated (supported_versions if present)
    cipher: u16,
    resumed: bool,
    group: Option<u16>,
    hrr: bool,
}

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Rd<'a> {
    fn new(b: &'a [u8]) -> Self {
        Rd { b, p: 0 }
    }
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.p)?;
        self.p += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let s = self.take(2)?;
        Some(u16::from_be_bytes([s[0], s[1]]))
    }
    fn u24(&mut self) -> Option<usize> {
        let s = self.take(3)?;
        Some(((s[0] as usize) << 16) | ((s[1] as usize) << 8) | s[2] as usize)
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(s)
    }
    fn v8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn v16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn left(&self) -> usize {
        self.b.len().saturating_sub(self.p)
    }
}

fn u16s(b: &[u8]) -> Vec<u16> {
    b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).filter(|v| !is_grease(*v)).collect()
}

fn parse_client_hello(body: &[u8]) -> Option<ClientHello> {
    let mut r = Rd::new(body);
    let mut ch = ClientHello { legacy: r.u16()?, ..Default::default() };
    r.take(32)?;
    ch.sid = r.v8()?.to_vec();
    ch.ciphers = u16s(r.v16()?);
    r.v8()?; // compression
    if r.left() == 0 {
        return Some(ch);
    }
    let mut e = Rd::new(r.v16()?);
    while e.left() >= 4 {
        let typ = e.u16()?;
        let data = e.v16()?;
        let mut d = Rd::new(data);
        if !is_grease(typ) {
            ch.exts.push(typ);
        }
        match typ {
            13 => ch.sigalgs = d.v16().map(u16s).unwrap_or_default(),
            0 => {
                let mut l = Rd::new(d.v16()?);
                if l.u8()? == 0 {
                    ch.sni = Some(String::from_utf8_lossy(l.v16()?).into_owned());
                }
            }
            10 => ch.groups = u16s(d.v16()?),
            16 => {
                let mut l = Rd::new(d.v16()?);
                while l.left() > 0 {
                    ch.alpn.push(String::from_utf8_lossy(l.v8()?).into_owned());
                }
            }
            43 => ch.versions = u16s(d.v8()?),
            51 => {
                let mut l = Rd::new(d.v16()?);
                while l.left() >= 4 {
                    let g = l.u16()?;
                    l.v16()?;
                    if !is_grease(g) {
                        ch.shares.push(g);
                    }
                }
            }
            0xfe0d => ch.ech = true,
            _ => {}
        }
    }
    Some(ch)
}

fn parse_server_hello(body: &[u8], client_sid: &[u8]) -> Option<ServerHello> {
    let mut r = Rd::new(body);
    let legacy = r.u16()?;
    let random = r.take(32)?;
    let sid = r.v8()?;
    // TLS <= 1.2: the server echoes the client's session id to resume. TLS 1.3 echoes it on every
    // connection (middlebox compatibility) and resumes with a pre_shared_key extension instead.
    let echo = !sid.is_empty() && sid == client_sid;
    let mut sh = ServerHello { version: legacy, cipher: r.u16()?, hrr: random == HRR_RANDOM, resumed: echo, ..Default::default() };
    r.u8()?;
    if r.left() == 0 {
        return Some(sh);
    }
    let mut e = Rd::new(r.v16()?);
    let mut psk = false;
    while e.left() >= 4 {
        let typ = e.u16()?;
        let mut d = Rd::new(e.v16()?);
        match typ {
            43 => sh.version = d.u16()?,
            51 => sh.group = Some(d.u16()?), // ServerHello: group + share; HRR: group only
            41 => psk = true,
            _ => {}
        }
    }
    if sh.version >= 0x0304 {
        sh.resumed = psk;
    }
    Some(sh)
}

/// Handshake messages (type, body) found in a byte run of handshake data.
fn handshake_msgs(hs: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = vec![];
    let mut r = Rd::new(hs);
    while r.left() >= 4 {
        let t = r.u8().unwrap();
        let n = r.u24().unwrap();
        match r.take(n) {
            Some(b) => out.push((t, b)),
            None => break,
        }
    }
    out
}

/// TLS-over-TCP: strip the record layer, keep plaintext handshake records, stop at the
/// first application-data record (TLS 1.3 encrypts everything after the ServerHello).
fn tls_handshake_bytes(stream: &[u8], stop_at_ccs: bool) -> Vec<u8> {
    let mut hs = vec![];
    let mut r = Rd::new(stream);
    while r.left() >= 5 {
        let typ = r.u8().unwrap();
        r.u16();
        let n = r.u16().unwrap() as usize;
        let Some(body) = r.take(n) else { break };
        match typ {
            22 => hs.extend_from_slice(body),
            20 if !stop_at_ccs => {} // TLS 1.3 "middlebox" CCS; in 1.2 everything after it is encrypted
            _ => break,
        }
    }
    hs
}


// ------------------------------------------------------------------ JA4 (FoxIO spec)
fn sha12(s: &str) -> String {
    use sha2::{Digest, Sha256};
    if s.is_empty() {
        return "000000000000".into();
    }
    Sha256::digest(s.as_bytes()).iter().take(6).map(|b| format!("{:02x}", b)).collect()
}
fn ja4(ch: &ClientHello, quic: bool) -> String {
    let ver = ch.versions.iter().copied().max().unwrap_or(ch.legacy);
    let v = match ver {
        0x0304 => "13", 0x0303 => "12", 0x0302 => "11", 0x0301 => "10", 0x0300 => "s3", _ => "00",
    };
    let alpn = match ch.alpn.first() {
        None => "00".to_string(),
        Some(a) if a.is_empty() => "00".to_string(),
        Some(a) => {
            let (f, l) = (a.chars().next().unwrap(), a.chars().last().unwrap());
            if f.is_ascii_alphanumeric() && l.is_ascii_alphanumeric() {
                format!("{}{}", f, l)
            } else {
                let h: String = a.bytes().map(|b| format!("{:02x}", b)).collect();
                format!("{}{}", &h[..1], &h[h.len() - 1..])
            }
        }
    };
    let a = format!(
        "{}{}{}{:02}{:02}{}",
        if quic { "q" } else { "t" },
        v,
        if ch.sni.is_some() { "d" } else { "i" },
        ch.ciphers.len().min(99),
        ch.exts.len().min(99),
        alpn
    );
    let mut cs: Vec<String> = ch.ciphers.iter().map(|c| format!("{:04x}", c)).collect();
    cs.sort();
    let mut es: Vec<String> = ch.exts.iter().filter(|e| **e != 0 && **e != 16).map(|e| format!("{:04x}", e)).collect();
    es.sort();
    let mut c = es.join(",");
    if !ch.sigalgs.is_empty() {
        c.push('_');
        c.push_str(&ch.sigalgs.iter().map(|x| format!("{:04x}", x)).collect::<Vec<_>>().join(","));
    }
    format!("{}_{}_{}", a, sha12(&cs.join(",")), if es.is_empty() { "000000000000".into() } else { sha12(&c) })
}

/// Ciphers without forward secrecy, or broken (RC4, 3DES, NULL): netifyd/nDPI "weak cipher".
fn weak_cipher(c: u16) -> bool {
    matches!(c, 0x0000..=0x0005 | 0x000a | 0x002f | 0x0035 | 0x003c | 0x003d | 0x009c | 0x009d | 0xc011 | 0xc012 | 0xc007 | 0xc008)
}

// ------------------------------------------------------------------ per-connection state
#[derive(Default)]
struct Stream {
    base: Option<u32>,
    data: Vec<u8>,
    pending: BTreeMap<u32, Vec<u8>>,
}
const CAP: usize = 24 * 1024;

impl Stream {
    /// Insert bytes at a relative offset and grow the contiguous prefix.
    fn put(&mut self, off: u32, bytes: &[u8]) {
        if bytes.is_empty() || self.data.len() >= CAP || off as usize > CAP {
            return;
        }
        self.pending.insert(off, bytes.to_vec());
        while let Some((&o, _)) = self.pending.iter().next() {
            let end = self.data.len() as u32;
            if o > end {
                break;
            }
            let b = self.pending.remove(&o).unwrap();
            let skip = (end - o) as usize;
            if skip < b.len() {
                self.data.extend_from_slice(&b[skip..]);
            }
        }
    }
    /// The stream starts at the first segment for which `start` holds (a TLS handshake record,
    /// an SSH banner); earlier segments are ignored.
    fn put_tcp(&mut self, seq: u32, bytes: &[u8], start: fn(&[u8]) -> bool) {
        if self.base.is_none() {
            if !start(bytes) {
                return;
            }
            self.base = Some(seq);
        }
        let base = self.base.unwrap();
        let off = seq.wrapping_sub(base);
        if off < 0x8000_0000 {
            self.put(off, bytes);
        }
    }
}

fn starts_tls_record(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] == 22 && b[1] == 3
}

struct QuicKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

struct Conn {
    quic: bool,
    t: f64,
    last: f64,
    mac: [u8; 6],
    client: (IpAddr, u16),
    server: (IpAddr, u16),
    c2s: Stream,
    s2c: Stream,
    ch: Option<ClientHello>,
    sh: Option<ServerHello>,
    cert: Option<(x509::Cert, String)>, // leaf + sha256 fingerprint
    ske_group: Option<u16>,             // TLS 1.2 ECDHE curve
    server_done: bool,
    hrr: bool,
    done: bool,
    qkeys: Option<(QuicKeys, QuicKeys)>, // (client, server)
}

// ------------------------------------------------------------------ QUIC initial packets
mod quic {
    use super::QuicKeys;
    use aes::cipher::{BlockEncrypt, KeyInit};
    use aes::Aes128;
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes128Gcm, Nonce};
    use hkdf::Hkdf;
    use sha2::Sha256;

    const SALT_V1: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb,
        0x7f, 0x0a,
    ];
    const SALT_V2: [u8; 20] = [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd,
        0x2e, 0xd9,
    ];
    pub const V1: u32 = 1;
    pub const V2: u32 = 0x6b33_43cf;

    fn expand_label(secret: &[u8], label: &str, out: &mut [u8]) {
        let full = format!("tls13 {}", label);
        let mut info = vec![(out.len() >> 8) as u8, out.len() as u8, full.len() as u8];
        info.extend_from_slice(full.as_bytes());
        info.push(0);
        Hkdf::<Sha256>::from_prk(secret).expect("prk").expand(&info, out).expect("expand");
    }

    /// Initial keys for both directions from the client's first Destination Connection ID.
    pub fn keys(version: u32, dcid: &[u8]) -> (QuicKeys, QuicKeys) {
        let (salt, pre) = if version == V2 { (&SALT_V2, "quicv2 ") } else { (&SALT_V1, "quic ") };
        let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), dcid);
        let side = |label: &str| {
            let mut s = [0u8; 32];
            expand_label(&prk, label, &mut s);
            let mut k = QuicKeys { key: [0; 16], iv: [0; 12], hp: [0; 16] };
            expand_label(&s, &format!("{}key", pre), &mut k.key);
            expand_label(&s, &format!("{}iv", pre), &mut k.iv);
            expand_label(&s, &format!("{}hp", pre), &mut k.hp);
            k
        };
        (side("client in"), side("server in"))
    }

    pub fn varint(b: &[u8], p: &mut usize) -> Option<u64> {
        let f = *b.get(*p)?;
        let n = 1usize << (f >> 6);
        let s = b.get(*p..*p + n)?;
        let mut v = (f & 0x3f) as u64;
        for x in &s[1..] {
            v = (v << 8) | *x as u64;
        }
        *p += n;
        Some(v)
    }

    pub struct Long<'a> {
        pub version: u32,
        pub dcid: &'a [u8],
        pub initial: bool,
        pub end: usize, // end of this packet within the datagram
        pn_off: usize,
    }

    /// Parse a long-header packet at the start of `d`.
    pub fn long(d: &[u8]) -> Option<Long<'_>> {
        let f = *d.first()?;
        if f & 0x80 == 0 {
            return None;
        }
        let version = u32::from_be_bytes(d.get(1..5)?.try_into().ok()?);
        if version != V1 && version != V2 {
            return None;
        }
        let ty = (f >> 4) & 3;
        let initial = if version == V2 { ty == 1 } else { ty == 0 };
        let mut p = 5;
        let dl = *d.get(p)? as usize;
        let dcid = d.get(p + 1..p + 1 + dl)?;
        p += 1 + dl;
        let sl = *d.get(p)? as usize;
        p += 1 + sl;
        if initial {
            let tl = varint(d, &mut p)? as usize;
            p += tl;
        }
        let len = varint(d, &mut p)? as usize;
        let end = p.checked_add(len)?;
        if end > d.len() {
            return None;
        }
        Some(Long { version, dcid, initial, end, pn_off: p })
    }

    /// Remove header protection and decrypt one Initial packet; returns the frames.
    pub fn open(d: &[u8], pk: &Long, k: &QuicKeys) -> Option<Vec<u8>> {
        let sample = d.get(pk.pn_off + 4..pk.pn_off + 20)?;
        let mut block = aes::Block::clone_from_slice(sample);
        Aes128::new_from_slice(&k.hp).ok()?.encrypt_block(&mut block);
        let first = d[0] ^ (block[0] & 0x0f);
        let pn_len = (first & 3) as usize + 1;
        let mut header = d[..pk.pn_off + pn_len].to_vec();
        header[0] = first;
        let mut pn: u64 = 0;
        for i in 0..pn_len {
            header[pk.pn_off + i] ^= block[1 + i];
            pn = (pn << 8) | header[pk.pn_off + i] as u64;
        }
        let mut nonce = k.iv;
        for (i, b) in pn.to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        let ct = d.get(pk.pn_off + pn_len..pk.end)?;
        Aes128Gcm::new_from_slice(&k.key)
            .ok()?
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: ct, aad: &header })
            .ok()
    }

    /// CRYPTO frame pieces (offset, bytes) from decrypted Initial frames.
    pub fn crypto_frames(f: &[u8]) -> Vec<(u64, Vec<u8>)> {
        let mut out = vec![];
        let mut p = 0;
        while p < f.len() {
            let Some(t) = varint(f, &mut p) else { break };
            match t {
                0x00 | 0x01 => {}
                0x02 | 0x03 => {
                    let mut ok = || -> Option<()> {
                        varint(f, &mut p)?;
                        varint(f, &mut p)?;
                        let n = varint(f, &mut p)?;
                        varint(f, &mut p)?;
                        for _ in 0..n {
                            varint(f, &mut p)?;
                            varint(f, &mut p)?;
                        }
                        if t == 0x03 {
                            for _ in 0..3 {
                                varint(f, &mut p)?;
                            }
                        }
                        Some(())
                    };
                    if ok().is_none() {
                        break;
                    }
                }
                0x06 => {
                    let (Some(off), Some(len)) = (varint(f, &mut p), varint(f, &mut p)) else { break };
                    let Some(b) = f.get(p..p + len as usize) else { break };
                    out.push((off, b.to_vec()));
                    p += len as usize;
                }
                _ => break, // CONNECTION_CLOSE etc.: nothing more we need
            }
        }
        out
    }
}

// ------------------------------------------------------------------ the sniffer
type Key = (IpAddr, u16, IpAddr, u16, bool);

enum Out {
    None,
    Stream(Box<dyn Write>),
    Hourly(String),
}

/// How connections are shown on the terminal, besides the JSON output.
enum View {
    None,
    Text(bool), // one colored line per connection (bool: colors)
    Tui(Box<tui::Ui>),
}

struct Sniffer {
    conns: HashMap<Key, Conn>,
    ssh: HashMap<Key, ssh::Conn>,
    out: Out,
    view: View,
    filter: Option<view::Filter>, // what gets written / printed (-f)
    verbose: bool,
    pkts: u64,
    emitted: u64,
}

fn mac_str(m: &[u8; 6]) -> String {
    m.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(":")
}
fn jstr(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}
fn jlist(v: &[String]) -> String {
    format!("[{}]", v.iter().map(|s| jstr(s)).collect::<Vec<_>>().join(","))
}
fn tls_ver(v: u16) -> String {
    match v {
        0x0304 => "1.3".into(),
        0x0303 => "1.2".into(),
        0x0302 => "1.1".into(),
        0x0301 => "1.0".into(),
        _ => format!("0x{:04x}", v),
    }
}

/// Local time "YYYYmmdd-HH" (musl reads the POSIX TZ string from the environment).
#[allow(deprecated)]
fn hour_stamp(t: f64) -> String {
    unsafe {
        let tt = t as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&tt, &mut tm);
        format!("{:04}{:02}{:02}-{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour)
    }
}

impl Sniffer {
    fn write(&mut self, t: f64, line: &str) {
        let rec = if self.filter.is_some() || !matches!(self.view, View::None) { view::Rec::from_json(line) } else { None };
        let pass = match (&self.filter, &rec) {
            (Some(f), Some(r)) => f.matches(r),
            _ => true,
        };
        match (&mut self.view, rec) {
            (View::Text(color), Some(r)) if pass => println!("{}", view::line(&r, *color)),
            (View::Tui(ui), Some(r)) => ui.push(r), // the dashboard filters on its own
            _ => {}
        }
        if !pass {
            return;
        }
        match &mut self.out {
            Out::None => {}
            Out::Stream(w) => {
                let _ = w.write_all(line.as_bytes());
                let _ = w.flush();
            }
            Out::Hourly(dir) => {
                let path = format!("{}/tls-{}.jsonl", dir, hour_stamp(t));
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                    let _ = f.write_all(line.as_bytes()); // one write per line: O_APPEND keeps lines whole
                }
            }
        }
    }

    fn emit(&mut self, k: Key) {
        let Some(c) = self.conns.get_mut(&k) else { return };
        if c.done || c.ch.is_none() {
            return;
        }
        c.done = true;
        let ch = c.ch.clone().unwrap_or_default();
        let names = |v: &[u16]| v.iter().map(|g| group_name(*g)).collect::<Vec<_>>();
        let mut risks: Vec<u16> = vec![];
        let mut j = String::new();
        let _ = write!(
            j,
            "{{\"t\":{:.3},\"proto\":\"{}\",\"mac\":\"{}\",\"client\":\"{}\",\"server\":\"{}\",\"port\":{}",
            c.t,
            if c.quic { "quic" } else { "tcp" },
            mac_str(&c.mac),
            c.client.0,
            c.server.0,
            c.server.1
        );
        match &ch.sni {
            Some(s) => {
                let _ = write!(j, ",\"sni\":{}", jstr(s));
            }
            None if !ch.ech => risks.push(35),
            None => {}
        }
        let _ = write!(
            j,
            ",\"ja4\":\"{}\",\"offered\":{},\"key_share\":{},\"client_pq\":{}",
            ja4(&ch, c.quic),
            jlist(&names(&ch.groups)),
            jlist(&names(&ch.shares)),
            ch.groups.iter().chain(&ch.shares).any(|g| is_pq(*g))
        );
        if !ch.alpn.is_empty() {
            let _ = write!(j, ",\"alpn\":{}", jlist(&ch.alpn));
        }
        if ch.ech {
            j.push_str(",\"ech\":true");
        }
        match &c.sh {
            Some(sh) => {
                let _ = write!(j, ",\"tls\":\"{}\",\"cipher\":\"0x{:04x}\"", tls_ver(sh.version), sh.cipher);
                match sh.group.or(c.ske_group) {
                    Some(g) => {
                        let _ = write!(j, ",\"chosen\":{},\"pq\":{}", jstr(&group_name(g)), is_pq(g));
                    }
                    None => j.push_str(",\"chosen\":null,\"pq\":false"), // RSA/DHE key exchange or resumed session
                }
                if c.hrr {
                    j.push_str(",\"hrr\":true");
                }
                if sh.resumed {
                    j.push_str(",\"resumed\":true");
                }
                if sh.version < 0x0303 {
                    risks.push(36);
                }
                if weak_cipher(sh.cipher) {
                    risks.push(41);
                }
            }
            None => j.push_str(",\"server_hello\":false"),
        }
        if let Some((cert, fp)) = &c.cert {
            let _ = write!(
                j,
                ",\"issuer_dn\":{},\"subject_dn\":{},\"fingerprint\":\"{}\",\"not_before\":{},\"not_after\":{}",
                jstr(&cert.issuer),
                jstr(&cert.subject),
                fp,
                cert.not_before,
                cert.not_after
            );
            if let Some(cn) = &cert.cn {
                let _ = write!(j, ",\"server_cn\":{}", jstr(cn));
            }
            let now = c.t as i64;
            if now > cert.not_after {
                risks.push(30);
            } else if cert.not_after - now < 30 * 86400 {
                risks.push(29);
            }
            if ch.sni.as_deref().map(|h| !x509::matches(cert, h)).unwrap_or(false) {
                risks.push(31);
            }
            if cert.not_after - cert.not_before > 398 * 86400 {
                risks.push(32);
            }
            if cert.self_signed {
                risks.push(37);
            }
        }
        risks.sort();
        let _ = write!(j, ",\"risks\":[{}]}}\n", risks.iter().map(|r| r.to_string()).collect::<Vec<_>>().join(","));
        let t = c.t;
        c.c2s = Stream::default();
        c.s2c = Stream::default();
        self.write(t, &j);
        self.emitted += 1;
    }

    fn progress(&mut self, k: Key) {
        let Some(c) = self.conns.get_mut(&k) else { return };
        if c.done {
            return;
        }
        let chs = if c.quic { c.c2s.data.clone() } else { tls_handshake_bytes(&c.c2s.data, false) };
        if c.ch.is_none() {
            if let Some((1, b)) = handshake_msgs(&chs).first().copied() {
                c.ch = parse_client_hello(b);
            }
        }
        let Some(ch) = &c.ch else { return };
        let mut shs = if c.quic { c.s2c.data.clone() } else { tls_handshake_bytes(&c.s2c.data, false) };
        let mut msgs = handshake_msgs(&shs).into_iter().map(|(t, b)| (t, b.to_vec())).collect::<Vec<_>>();
        // TLS <= 1.2: after the CCS everything is encrypted, so re-read stopping there
        let legacy = msgs.iter().find(|(t, _)| *t == 2).and_then(|(_, b)| parse_server_hello(b, &ch.sid)).map(|s| s.version < 0x0304 && !s.hrr);
        if !c.quic && legacy == Some(true) {
            shs = tls_handshake_bytes(&c.s2c.data, true);
            msgs = handshake_msgs(&shs).into_iter().map(|(t, b)| (t, b.to_vec())).collect();
        }
        for (t, b) in &msgs {
            match t {
                2 => {
                    if let Some(sh) = parse_server_hello(b, &ch.sid) {
                        if sh.hrr {
                            c.hrr = true;
                        } else if c.sh.is_none() {
                            c.sh = Some(sh);
                        }
                    }
                }
                11 if c.cert.is_none() => {
                    // certificate_list<0..2^24-1>, first entry = the server's own certificate
                    let mut r = Rd::new(b);
                    if let (Some(_), Some(n)) = (r.u24(), r.u24()) {
                        if let Some(der) = r.take(n) {
                            use sha2::{Digest, Sha256};
                            let fp: String = Sha256::digest(der).iter().map(|x| format!("{:02x}", x)).collect();
                            c.cert = x509::parse(der).map(|x| (x, fp));
                        }
                    }
                }
                12 => {
                    if b.first() == Some(&3) && b.len() >= 3 {
                        c.ske_group = Some(u16::from_be_bytes([b[1], b[2]])); // named_curve
                    }
                }
                4 | 14 => c.server_done = true, // NewSessionTicket / ServerHelloDone
                _ => {}
            }
        }
        let ready = match &c.sh {
            None => false,
            Some(sh) if sh.version >= 0x0304 || c.quic => true,
            Some(sh) => sh.resumed || c.server_done, // TLS <= 1.2: wait for the certificate flight
        };
        if ready {
            self.emit(k);
        }
    }

    fn gc(&mut self, now: f64) {
        let stale: Vec<_> =
            self.conns.iter().filter(|(_, c)| now - c.last > if c.done { 120.0 } else { 15.0 }).map(|(k, _)| *k).collect();
        for k in stale {
            self.emit(k); // a ClientHello with no ServerHello still gets a line
            self.conns.remove(&k);
        }
        self.ssh_gc(now);
    }

    fn packet(&mut self, ts: f64, frame: &[u8]) {
        self.pkts += 1;
        let Some(p) = parse_frame(frame) else { return };
        if p.udp {
            let to_server = p.dport == 443;
            let key = if to_server { (p.src, p.sport, p.dst, p.dport, true) } else { (p.dst, p.dport, p.src, p.sport, true) };
            self.quic(ts, key, to_server, &p, frame);
            return;
        }
        let payload = &frame[p.payload..p.payload + p.plen];
        let fwd = (p.src, p.sport, p.dst, p.dport, false);
        let rev = (p.dst, p.dport, p.src, p.sport, false);
        let (key, to_server) = if self.conns.contains_key(&fwd) {
            (fwd, true)
        } else if self.conns.contains_key(&rev) {
            (rev, false)
        } else if self.ssh_packet(ts, &p, payload) {
            return;
        } else {
            // a new connection starts where a ClientHello starts: record type 22, version 3.x, msg type 1
            if payload.len() < 6 || payload[0] != 22 || payload[1] != 3 || payload[5] != 1 || self.conns.len() > 50_000 {
                return;
            }
            self.conns.insert(fwd, new_conn(false, ts, &p, (p.src, p.sport), (p.dst, p.dport)));
            (fwd, true)
        };
        let c = self.conns.get_mut(&key).unwrap();
        c.last = ts;
        if c.done || payload.is_empty() {
            return;
        }
        if to_server { &mut c.c2s } else { &mut c.s2c }.put_tcp(p.seq, payload, starts_tls_record);
        self.progress(key);
    }

    fn quic(&mut self, ts: f64, key: Key, to_server: bool, p: &Pkt, frame: &[u8]) {
        let mut d = &frame[p.payload..p.payload + p.plen];
        while let Some(pk) = quic::long(d) {
            if pk.initial {
                if to_server && !self.conns.contains_key(&key) {
                    if self.conns.len() > 50_000 {
                        return;
                    }
                    let mut c = new_conn(true, ts, p, (key.0, key.1), (key.2, key.3));
                    c.qkeys = Some(quic::keys(pk.version, pk.dcid));
                    self.conns.insert(key, c);
                }
                let Some(c) = self.conns.get_mut(&key) else { return };
                c.last = ts;
                if c.done {
                    return;
                }
                let (ck, sk) = c.qkeys.as_ref().unwrap();
                let mut frames = quic::open(d, &pk, if to_server { ck } else { sk });
                if frames.is_none() && to_server {
                    // after a Retry the client uses a new DCID: re-derive
                    c.qkeys = Some(quic::keys(pk.version, pk.dcid));
                    frames = quic::open(d, &pk, &c.qkeys.as_ref().unwrap().0);
                }
                if let Some(f) = frames {
                    let s = if to_server { &mut c.c2s } else { &mut c.s2c };
                    for (off, b) in quic::crypto_frames(&f) {
                        if off < CAP as u64 {
                            s.put(off as u32, &b);
                        }
                    }
                    self.progress(key);
                }
            }
            d = &d[pk.end..];
        }
    }
}

fn new_conn(quic: bool, ts: f64, p: &Pkt, client: (IpAddr, u16), server: (IpAddr, u16)) -> Conn {
    Conn {
        quic,
        t: ts,
        last: ts,
        mac: p.smac,
        client,
        server,
        c2s: Stream::default(),
        s2c: Stream::default(),
        ch: None,
        sh: None,
        cert: None,
        ske_group: None,
        server_done: false,
        hrr: false,
        done: false,
        qkeys: None,
    }
}

// ------------------------------------------------------------------ Ethernet / IP / TCP / UDP
struct Pkt {
    smac: [u8; 6],
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    udp: bool,
    seq: u32,
    payload: usize,
    plen: usize,
}

fn parse_frame(f: &[u8]) -> Option<Pkt> {
    let smac: [u8; 6] = f.get(6..12)?.try_into().ok()?;
    let mut et = u16::from_be_bytes([*f.get(12)?, *f.get(13)?]);
    let mut o = 14;
    if et == 0x8100 {
        et = u16::from_be_bytes([*f.get(16)?, *f.get(17)?]);
        o = 18;
    }
    let (src, dst, proto, l4, l4end) = match et {
        0x0800 => {
            let ihl = ((*f.get(o)? & 0x0f) as usize) * 4;
            let total = u16::from_be_bytes([*f.get(o + 2)?, *f.get(o + 3)?]) as usize;
            let frag = u16::from_be_bytes([*f.get(o + 6)?, *f.get(o + 7)?]);
            if frag & 0x1fff != 0 {
                return None;
            }
            let a: [u8; 4] = f.get(o + 12..o + 16)?.try_into().ok()?;
            let b: [u8; 4] = f.get(o + 16..o + 20)?.try_into().ok()?;
            (IpAddr::from(a), IpAddr::from(b), *f.get(o + 9)?, o + ihl, (o + total).min(f.len()))
        }
        0x86dd => {
            let plen = u16::from_be_bytes([*f.get(o + 4)?, *f.get(o + 5)?]) as usize;
            let a: [u8; 16] = f.get(o + 8..o + 24)?.try_into().ok()?;
            let b: [u8; 16] = f.get(o + 24..o + 40)?.try_into().ok()?;
            (IpAddr::from(a), IpAddr::from(b), *f.get(o + 6)?, o + 40, (o + 40 + plen).min(f.len()))
        }
        _ => return None,
    };
    let sport = u16::from_be_bytes([*f.get(l4)?, *f.get(l4 + 1)?]);
    let dport = u16::from_be_bytes([*f.get(l4 + 2)?, *f.get(l4 + 3)?]);
    match proto {
        6 => {
            let seq = u32::from_be_bytes(f.get(l4 + 4..l4 + 8)?.try_into().ok()?);
            let off = ((*f.get(l4 + 12)? >> 4) as usize) * 4;
            let payload = l4 + off;
            Some(Pkt { smac, src, dst, sport, dport, udp: false, seq, payload, plen: l4end.saturating_sub(payload) })
        }
        17 if sport == 443 || dport == 443 => {
            let payload = l4 + 8;
            Some(Pkt { smac, src, dst, sport, dport, udp: true, seq: 0, payload, plen: l4end.saturating_sub(payload) })
        }
        _ => None,
    }
}

// ------------------------------------------------------------------ sources
fn read_pcap(path: &str, s: &mut Sniffer) -> std::io::Result<()> {
    let b = std::fs::read(path)?;
    let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "not a pcap file");
    let magic = u32::from_le_bytes(b.get(0..4).ok_or_else(bad)?.try_into().unwrap());
    let (le, nano) = match magic {
        0xa1b2c3d4 => (true, false),
        0xa1b23c4d => (true, true),
        0xd4c3b2a1 => (false, false),
        0x4d3cb2a1 => (false, true),
        _ => return Err(bad()),
    };
    let u32at = |p: usize| {
        let a: [u8; 4] = b[p..p + 4].try_into().unwrap();
        if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) }
    };
    if u32at(20) != 1 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "need an Ethernet capture"));
    }
    let mut p = 24;
    while p + 16 <= b.len() {
        let ts = u32at(p) as f64 + u32at(p + 4) as f64 / if nano { 1e9 } else { 1e6 };
        let n = u32at(p + 8) as usize;
        p += 16;
        if p + n > b.len() {
            break;
        }
        s.packet(ts, &b[p..p + n]);
        s.gc(ts);
        p += n;
    }
    s.gc(f64::MAX);
    Ok(())
}

/// Read timeout for the capture: the TUI redraws every 100 ms, otherwise wake once a second.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
fn read_timeout(s: &Sniffer) -> libc::timeval {
    if matches!(s.view, View::Tui(_)) {
        libc::timeval { tv_sec: 0, tv_usec: 100_000 }
    } else {
        libc::timeval { tv_sec: 1, tv_usec: 0 }
    }
}

/// The live loop shared by every OS: `read` waits up to the read timeout and hands the frames it
/// got to `s.packet`; between reads this ages out connections, drives the TUI and stops after `-s`.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
fn capture_loop(s: &mut Sniffer, secs: u64, mut read: impl FnMut(&mut Sniffer) -> std::io::Result<()>) -> std::io::Result<()> {
    let tui = matches!(s.view, View::Tui(_));
    let start = now();
    let mut last_gc = start;
    let mut last_stats = start;
    loop {
        read(s)?;
        let t = now();
        if t - last_gc > 5.0 {
            s.gc(t);
            last_gc = t;
        }
        if let View::Tui(ui) = &mut s.view {
            ui.status = format!("{} packets · {} handshakes · {}s", s.pkts, s.emitted, (t - start) as u64);
            if ui.tick(t) {
                s.gc(f64::MAX);
                return Ok(());
            }
        }
        if s.verbose && !tui && t - last_stats > 60.0 {
            last_stats = t;
            eprintln!("pqsniff: {} packets, {} tracked, {} handshakes", s.pkts, s.conns.len() + s.ssh.len(), s.emitted);
        }
        if secs > 0 && t - start > secs as f64 {
            s.gc(f64::MAX);
            return Ok(());
        }
    }
}

/// Linux: an `AF_PACKET` socket with the classic BPF filter attached, one frame per `recv`.
#[cfg(target_os = "linux")]
fn live(iface: &str, secs: u64, promisc: bool, s: &mut Sniffer) -> std::io::Result<()> {
    use filter::FILTER;
    unsafe {
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, (libc::ETH_P_ALL as u16).to_be() as i32);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let insns: Vec<libc::sock_filter> =
            FILTER.iter().map(|&(code, jt, jf, k)| libc::sock_filter { code, jt, jf, k }).collect();
        let prog = libc::sock_fprog { len: insns.len() as u16, filter: insns.as_ptr() as *mut _ };
        if libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &prog as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::sock_fprog>() as u32) < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let name = std::ffi::CString::new(iface).unwrap();
        let idx = libc::if_nametoindex(name.as_ptr());
        if idx == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no such interface"));
        }
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        sll.sll_ifindex = idx as i32;
        if libc::bind(fd, &sll as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_ll>() as u32) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // Promiscuous mode for this socket only (the kernel drops it when we exit): on a switch
        // mirror port the frames are addressed to other machines and the NIC would discard them.
        let mr = libc::packet_mreq { mr_ifindex: idx as i32, mr_type: libc::PACKET_MR_PROMISC as u16, mr_alen: 0, mr_address: [0; 8] };
        if promisc && libc::setsockopt(fd, libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP, &mr as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::packet_mreq>() as u32) < 0
        {
            eprintln!("pqsniff: warning: could not enable promiscuous mode: {}", std::io::Error::last_os_error());
        }
        let tv = read_timeout(s);
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as u32);
        let mut buf = vec![0u8; 65536];
        capture_loop(s, secs, |s| {
            let n = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
            if n > 0 {
                s.packet(now(), &buf[..n as usize]);
            }
            Ok(())
        })
    }
}

/// macOS and FreeBSD (OPNsense, pfSense): a `/dev/bpf` device bound to the interface with the
/// same classic BPF filter. One `read` returns a batch of frames, each behind a `bpf_hdr`.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn live(iface: &str, secs: u64, promisc: bool, s: &mut Sniffer) -> std::io::Result<()> {
    use filter::FILTER;
    use std::io::{Error, ErrorKind};
    // <net/bpf.h>; libc has these for FreeBSD but not for macOS, and the layout is the same.
    #[repr(C)]
    struct BpfInsn { code: u16, jt: u8, jf: u8, k: u32 }
    #[repr(C)]
    struct BpfProgram { len: libc::c_uint, insns: *const BpfInsn }
    // struct ifreq: the name, then a 16-byte union BIOCSETIF doesn't read.
    #[repr(C)]
    struct IfReq { name: [libc::c_char; 16], _union: [u8; 16] }
    const DLT_EN10MB: libc::c_uint = 1;
    unsafe fn ctl<T>(fd: i32, req: libc::c_ulong, arg: *const T) -> std::io::Result<()> {
        if libc::ioctl(fd, req, arg) < 0 { Err(Error::last_os_error()) } else { Ok(()) }
    }
    unsafe {
        // FreeBSD hands out a fresh device from /dev/bpf; macOS has /dev/bpf0, bpf1, … and each
        // can be open only once, so skip the busy ones.
        let mut fd = -1;
        for i in -1..256 {
            let path = std::ffi::CString::new(if i < 0 { "/dev/bpf".to_string() } else { format!("/dev/bpf{}", i) }).unwrap();
            fd = libc::open(path.as_ptr(), libc::O_RDONLY);
            if fd >= 0 {
                break;
            }
            let e = Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EBUSY) => continue,
                Some(libc::ENOENT) if i < 0 => continue,
                Some(libc::EACCES) | Some(libc::EPERM) => {
                    return Err(Error::new(e.kind(), format!("/dev/bpf: {} (run as root)", e)));
                }
                _ => return Err(e),
            }
        }
        if fd < 0 {
            return Err(Error::new(ErrorKind::Other, "no free /dev/bpf device"));
        }
        // A bigger kernel buffer than the 4 KiB default, so bursts are not dropped (the kernel caps it).
        let blen: libc::c_uint = 1 << 20;
        let _ = ctl(fd, libc::BIOCSBLEN, &blen);
        if iface.len() >= 16 {
            return Err(Error::new(ErrorKind::NotFound, "no such interface"));
        }
        let mut ifr: IfReq = std::mem::zeroed();
        for (d, &c) in ifr.name.iter_mut().zip(iface.as_bytes()) {
            *d = c as libc::c_char;
        }
        ctl(fd, libc::BIOCSETIF, &ifr).map_err(|e| match e.raw_os_error() {
            Some(libc::ENXIO) | Some(libc::EINVAL) => Error::new(ErrorKind::NotFound, "no such interface"),
            _ => e,
        })?;
        // The filter and the frame parser read Ethernet headers: refuse lo0, utun*, pppoe0, …
        let mut dlt: libc::c_uint = 0;
        ctl(fd, libc::BIOCGDLT, &mut dlt)?;
        if dlt != DLT_EN10MB {
            return Err(Error::new(ErrorKind::Unsupported,
                format!("{} is not an Ethernet interface (link type {}); pick an Ethernet or Wi-Fi one", iface, dlt)));
        }
        // Hand frames over as they arrive instead of when the buffer is full.
        let on: libc::c_uint = 1;
        ctl(fd, libc::BIOCIMMEDIATE, &on)?;
        let insns: Vec<BpfInsn> = FILTER.iter().map(|&(code, jt, jf, k)| BpfInsn { code, jt, jf, k }).collect();
        let prog = BpfProgram { len: insns.len() as libc::c_uint, insns: insns.as_ptr() };
        ctl(fd, libc::BIOCSETF, &prog)?;
        if promisc {
            if let Err(e) = ctl(fd, libc::BIOCPROMISC as libc::c_ulong, std::ptr::null::<u8>()) {
                eprintln!("pqsniff: warning: could not enable promiscuous mode: {}", e);
            }
        }
        let tv = read_timeout(s);
        ctl(fd, libc::BIOCSRTIMEOUT, &tv)?;
        // A read must ask for exactly the kernel's buffer size.
        let mut blen: libc::c_uint = 0;
        ctl(fd, libc::BIOCGBLEN, &mut blen)?;
        let mut buf = vec![0u8; blen as usize];
        let r = capture_loop(s, secs, |s| {
            let n = libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len());
            if n < 0 {
                let e = Error::last_os_error();
                return match e.kind() {
                    ErrorKind::Interrupted | ErrorKind::WouldBlock => Ok(()),
                    _ => Err(e),
                };
            }
            let t = now();
            bpf_frames(&buf[..n as usize], |f| s.packet(t, f));
            Ok(())
        });
        libc::close(fd);
        r
    }
}

/// Splits one `/dev/bpf` read into frames: each is a `bpf_hdr`, the captured bytes, then padding
/// to BPF_WORDALIGN (4 bytes on macOS, a `long` on FreeBSD).
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn bpf_frames(buf: &[u8], mut f: impl FnMut(&[u8])) {
    const ALIGN: usize = if cfg!(target_os = "macos") { 4 } else { std::mem::size_of::<libc::c_long>() };
    let mut p = 0;
    while p + std::mem::size_of::<libc::bpf_hdr>() <= buf.len() {
        let h: libc::bpf_hdr = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(p) as *const libc::bpf_hdr) };
        let start = p + h.bh_hdrlen as usize;
        let end = start + h.bh_caplen as usize;
        if end > buf.len() {
            break;
        }
        f(&buf[start..end]);
        p = (end + ALIGN - 1) & !(ALIGN - 1);
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
fn live(_: &str, _: u64, _: bool, _: &mut Sniffer) -> std::io::Result<()> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "live capture needs Linux, macOS or FreeBSD; use -r file.pcap"))
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
fn now() -> f64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

const HELP: &str = "\
pqsniff — see which TLS, QUIC and SSH connections on your network are post-quantum

Reads the parts of every TLS/QUIC handshake that are still sent in the clear and
prints one JSON line per connection: the key-exchange groups the client offered,
the one the server chose (post-quantum or not), SNI, ALPN, JA4, and on TLS <= 1.2
the server certificate with expiry / hostname / self-signed checks.
QUIC (HTTP/3) is read too: its handshake packets are decrypted with the public
Initial keys (RFC 9001). SSH on any port: the key exchange both sides settle on,
worked out from their cleartext KEXINIT lists. Nothing after the handshake is kept.

USAGE:
    pqsniff -i <interface> [options]      watch live traffic (Linux, macOS, FreeBSD; as root)
    pqsniff -r <capture.pcap> [options]   read a capture file (any OS)
    pqsniff --report <logs.jsonl>...      summarize stored logs (any OS)

On a terminal it prints one colored line per connection; piped or with -o/-d it
writes JSON lines. --tui shows a live dashboard instead.

OPTIONS:
    -i, --interface <name>   interface to watch, e.g. eth0 (OpenWrt: br-lan, the LAN bridge;
                             OPNsense/pfSense: the LAN NIC, e.g. igb1; macOS: en0)
    -r, --read <file>        read a pcap file (Ethernet; pcapng: convert with `editcap -F pcap`)
    -o, --output <file>      append JSON lines to <file> (default: standard output)
    -d, --dir <dir>          write <dir>/tls-YYYYmmdd-HH.jsonl, one file per local hour
    -s, --seconds <n>        stop after <n> seconds (live only; default: run until killed)
    -P, --no-promisc         don't put the interface in promiscuous mode (on a router,
                             which already sees the traffic it forwards; saves some work)
    -f, --filter <terms>     show/write only matching connections; all terms must match,
                             ! negates: tcp quic ssh tls pq risk, or any text (IP, MAC,
                             host name, :port, group). e.g. -f 'ssh !pq', -f 'tls risk'
    -t, --tui                live dashboard: tabs, scrolling, filter with /, q quits
    -R, --report <files>     dashboard over stored JSON logs (plain text when piped)
    -j, --json               JSON lines on the terminal too
    -v, --verbose            print packet and handshake counters to stderr every minute
    -h, --help               show this help
    -V, --version            show the version

OUTPUT (one JSON object per handshake, main fields):
    proto        tcp | quic
    client, server, port, mac (client's Ethernet address), sni, alpn, ja4
    offered      groups the client supports, in its order of preference
    key_share    groups it actually sent keys for
    client_pq    the client offered a post-quantum group
    chosen       group the server picked (null: RSA key exchange or resumed TLS 1.2)
    pq           this connection uses a post-quantum key exchange
    tls, cipher  negotiated version and cipher suite
    hrr          the server asked the client to retry with another group
    risks        29 cert expires < 30 days, 30 expired, 31 hostname mismatch,
                 32 validity > 398 days, 35 no SNI, 36 TLS < 1.2, 37 self-signed,
                 41 weak cipher (no forward secrecy, RC4, 3DES)
    issuer_dn, subject_dn, fingerprint, not_before, not_after   (TLS <= 1.2 only)
    server_hello: false    the server never answered

SSH LINES (proto: ssh):
    client_banner, server_banner   version lines, e.g. SSH-2.0-OpenSSH_10.5
    offered      key exchanges the client supports, in its order of preference
    client_pq, server_pq   that side offers a post-quantum key exchange
    chosen, pq   the key exchange used (first on the client's list the server has)
    host_key, cipher, hmac, strict_kex (Terrapin fix), hassh, hassh_server
    risks        25 client / 26 server offers an obsolete cipher or speaks SSH 1

EXAMPLES:
    pqsniff -i eth0                           # colored lines on the terminal
    pqsniff -i eth0 --tui -f ssh              # dashboard, SSH only
    pqsniff --report /tmp/pqsniff/*.jsonl     # what the logs say
    pqsniff -i eth0 -s 30                     # quick look: stop after 30 seconds
    pqsniff -i eth0 -d /var/log/pqsniff       # hourly files, run as a service
    pqsniff -r capture.pcap | jq -r .pq | sort | uniq -c

This logs which sites every device on the network talks to. Only run it on
networks you own or administer.
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut iface, mut read, mut output, mut dir, mut secs, mut verbose) = (None, None, None, None, 0u64, false);
    let (mut promisc, mut json, mut tui_mode, mut filter, mut report) = (true, false, false, None, None::<Vec<String>>);
    let mut i = 0;
    let die = |m: String| -> ! {
        eprintln!("pqsniff: {}\nTry 'pqsniff --help'.", m);
        std::process::exit(2)
    };
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(files) = &mut report {
            if !a.starts_with('-') {
                files.push(a.to_string());
                i += 1;
                continue;
            }
        }
        let mut val = || {
            i += 1;
            args.get(i).cloned().unwrap_or_else(|| die(format!("{} needs a value", a)))
        };
        match a {
            "-h" | "--help" => {
                print!("{}", HELP);
                return;
            }
            "-V" | "--version" => {
                println!("pqsniff {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "-i" | "--interface" => iface = Some(val()),
            "-r" | "--read" => read = Some(val()),
            "-o" | "--output" => output = Some(val()),
            "-d" | "--dir" => dir = Some(val()),
            "-s" | "--seconds" => secs = val().parse().unwrap_or_else(|_| die("--seconds needs a number".into())),
            "-f" | "--filter" => filter = Some(val()),
            "-v" | "--verbose" => verbose = true,
            "-P" | "--no-promisc" => promisc = false,
            "-j" | "--json" => json = true,
            "-t" | "--tui" => tui_mode = true,
            "-R" | "--report" => report = Some(vec![]),
            _ => die(format!("unknown option '{}'", a)),
        }
        i += 1;
    }
    let color = tui::color_ok();

    if let Some(files) = report {
        if files.is_empty() {
            die("--report needs log files, e.g. /tmp/pqsniff/*.jsonl".into());
        }
        let mut ui = tui::Ui::new(format!("report · {} file{}", files.len(), if files.len() == 1 { "" } else { "s" }), filter.as_deref().unwrap_or(""));
        ui.start_on(1);
        for f in &files {
            let text = std::fs::read_to_string(f).unwrap_or_else(|e| die(format!("{}: {}", f, e)));
            for l in text.lines() {
                if let Some(r) = view::Rec::from_json(l) {
                    ui.push(r);
                }
            }
        }
        if !json && tui::is_tty(0) && tui::is_tty(1) {
            ui.run();
        } else {
            print!("{}", view::report_text(&ui.records(), color && tui::is_tty(1)));
        }
        return;
    }

    if iface.is_some() == read.is_some() {
        die("give either -i <interface> or -r <file> (or --report <logs>)".into());
    }
    if output.is_some() && dir.is_some() {
        die("use -o or -d, not both".into());
    }
    if tui_mode && !(tui::is_tty(0) && tui::is_tty(1)) {
        die("--tui needs a terminal".into());
    }
    let to_file = output.is_some() || dir.is_some();
    let out = match (output, dir) {
        (Some(p), _) => match std::fs::OpenOptions::new().create(true).append(true).open(&p) {
            Ok(f) => Out::Stream(Box::new(f)),
            Err(e) => die(format!("{}: {}", p, e)),
        },
        (None, Some(d)) => {
            if let Err(e) = std::fs::create_dir_all(&d) {
                die(format!("{}: {}", d, e));
            }
            Out::Hourly(d)
        }
        // On a terminal show readable lines (or the dashboard); JSON when piped or with --json.
        _ if tui_mode || (!json && tui::is_tty(1)) => Out::None,
        _ => Out::Stream(Box::new(std::io::stdout())),
    };
    let view = if tui_mode {
        let title = match (&read, &iface) {
            (Some(f), _) => format!("file · {}", f.rsplit('/').next().unwrap_or(f)),
            (_, i) => format!("live · {}", i.as_deref().unwrap_or("")),
        };
        View::Tui(Box::new(tui::Ui::new(title, filter.as_deref().unwrap_or(""))))
    } else if !to_file && !json && tui::is_tty(1) {
        println!("{}", tui::legend(color));
        View::Text(color)
    } else {
        View::None
    };
    let mut s = Sniffer { conns: HashMap::new(), ssh: HashMap::new(), out, view, filter: filter.as_deref().map(view::Filter::new), verbose, pkts: 0, emitted: 0 };
    let r = match (read, iface) {
        (Some(f), _) => read_pcap(&f, &mut s),
        (_, Some(i)) => live(&i, secs, promisc, &mut s),
        _ => unreachable!(),
    };
    if let Err(e) = r {
        eprintln!("pqsniff: {}", e);
        std::process::exit(1);
    }
    if let View::Tui(ui) = &mut s.view {
        if !ui.quit {
            ui.status = format!("{} packets · {} handshakes · finished", s.pkts, s.emitted);
            ui.run();
        }
    } else if s.verbose {
        eprintln!("pqsniff: {} packets, {} handshakes", s.pkts, s.emitted);
    }
}
