//! Tests: RFC 9001 key vectors, JA4 known answer, X.509 parsing, and end-to-end runs of
//! synthetic packets through the sniffer (TCP split ClientHello, HelloRetryRequest, a bad
//! TLS 1.2 certificate, an encrypted QUIC Initial with out-of-order CRYPTO frames, and SSH
//! banners + KEXINIT: negotiation, client/server roles, a KEXINIT cut short by the filter),
//! and the readable views: reading our JSON back, filters, colored lines, the report.

use super::*;
use std::cell::RefCell;
use std::rc::Rc;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

// ------------------------------------------------------------------ fixtures
const CERT: &[u8] = include_bytes!("../tests/data/selfsigned-expired.der");

#[derive(Clone, Default)]
struct Buf(Rc<RefCell<Vec<u8>>>);
impl Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn sniffer() -> (Sniffer, Buf) {
    let buf = Buf::default();
    (Sniffer { conns: HashMap::new(), ssh: HashMap::new(), out: Out::Stream(Box::new(buf.clone())), view: View::None, filter: None, verbose: false, pkts: 0, emitted: 0 }, buf)
}
fn lines(b: &Buf) -> Vec<String> {
    String::from_utf8(b.0.borrow().clone()).unwrap().lines().map(String::from).collect()
}

const CLIENT: [u8; 4] = [192, 0, 2, 10];
const SERVER: [u8; 4] = [198, 51, 100, 20];

fn frame(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, udp: bool, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, src[3], 0x08, 0x00];
    let l4 = if udp { 8 } else { 20 };
    let total = (20 + l4 + payload.len()) as u16;
    f.extend_from_slice(&[0x45, 0, (total >> 8) as u8, total as u8, 0, 0, 0x40, 0, 64, if udp { 17 } else { 6 }, 0, 0]);
    f.extend_from_slice(&src);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    if udp {
        f.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        f.extend_from_slice(&[0, 0]);
    } else {
        f.extend_from_slice(&seq.to_be_bytes());
        f.extend_from_slice(&[0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    }
    f.extend_from_slice(payload);
    f
}

fn v8(b: &[u8]) -> Vec<u8> {
    let mut v = vec![b.len() as u8];
    v.extend_from_slice(b);
    v
}
fn v16(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}
fn ext(t: u16, body: &[u8]) -> Vec<u8> {
    let mut v = t.to_be_bytes().to_vec();
    v.extend(v16(body));
    v
}
fn hs(t: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let mut v = vec![t, (n >> 16) as u8, (n >> 8) as u8, n as u8];
    v.extend_from_slice(body);
    v
}
fn record(t: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![t, 3, 3];
    v.extend(v16(body));
    v
}
fn u16list(v: &[u16]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_be_bytes()).collect()
}

/// ClientHello handshake message.
fn client_hello(sni: &str, groups: &[u16], shares: &[(u16, usize)], versions: &[u16], alpn: &[&str]) -> Vec<u8> {
    let mut b = vec![3, 3];
    b.extend([7u8; 32]);
    b.extend(v8(&[9u8; 32]));
    b.extend(v16(&u16list(&[0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f])));
    b.extend([1, 0]);
    let mut e = vec![];
    let mut name = vec![0];
    name.extend(v16(sni.as_bytes()));
    e.extend(ext(0, &v16(&name)));
    e.extend(ext(10, &v16(&u16list(groups))));
    if !alpn.is_empty() {
        let l: Vec<u8> = alpn.iter().flat_map(|a| v8(a.as_bytes())).collect();
        e.extend(ext(16, &v16(&l)));
    }
    e.extend(ext(13, &v16(&u16list(&[0x0403, 0x0804, 0x0401]))));
    if !versions.is_empty() {
        e.extend(ext(43, &v8(&u16list(versions))));
    }
    if !shares.is_empty() {
        let mut ks = vec![];
        for (g, n) in shares {
            ks.extend(g.to_be_bytes());
            ks.extend(v16(&vec![0x42; *n]));
        }
        e.extend(ext(51, &v16(&ks)));
    }
    b.extend(v16(&e));
    hs(1, &b)
}

/// ServerHello handshake message. `share`: (group, key length); key length 0 = HRR form.
fn server_hello(tls13: bool, hrr: bool, cipher: u16, share: Option<(u16, usize)>) -> Vec<u8> {
    let mut b = vec![3, 3];
    b.extend(if hrr { HRR_RANDOM } else { [5u8; 32] });
    // TLS 1.3 echoes the client's session id on every connection; on 1.2 a different one = no resumption.
    b.extend(v8(&[if tls13 { 9u8 } else { 8 }; 32]));
    b.extend(cipher.to_be_bytes());
    b.push(0);
    let mut e = vec![];
    if tls13 {
        e.extend(ext(43, &[3, 4]));
    }
    if let Some((g, n)) = share {
        let mut s = g.to_be_bytes().to_vec();
        if !hrr {
            s.extend(v16(&vec![0x24; n]));
        }
        e.extend(ext(51, &s));
    }
    if !e.is_empty() {
        b.extend(v16(&e));
    }
    hs(2, &b)
}

fn tcp_conn(s: &mut Sniffer, t: f64, client_segments: &[Vec<u8>], server_segments: &[Vec<u8>]) {
    let mut seq = 1000u32;
    for seg in client_segments {
        s.packet(t, &frame(CLIENT, 50000, SERVER, 443, false, seq, seg));
        seq = seq.wrapping_add(seg.len() as u32);
    }
    let mut seq = 9000u32;
    for seg in server_segments {
        s.packet(t + 0.02, &frame(SERVER, 443, CLIENT, 50000, false, seq, seg));
        seq = seq.wrapping_add(seg.len() as u32);
    }
}

// ------------------------------------------------------------------ unit tests
#[test]
fn quic_initial_keys_rfc9001_a1() {
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let (c, s) = quic::keys(quic::V1, &dcid);
    assert_eq!(hex(&c.key), "1f369613dd76d5467730efcbe3b1a22d");
    assert_eq!(hex(&c.iv), "fa044b2f42a3fd3b46fb255c");
    assert_eq!(hex(&c.hp), "9f50449e04a0e810283a1e9933adedd2");
    assert_eq!(hex(&s.key), "cf3a5331653c364c88f0f379b6067e37");
    assert_eq!(hex(&s.iv), "0ac1493ca1905853b0bba03e");
    assert_eq!(hex(&s.hp), "c206b8d9b9f0f37644430b490eeaa314");
}

#[test]
fn ja4_known_cipher_hash() {
    // FoxIO's JA4 example cipher list -> JA4_b
    assert_eq!(sha12("002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9"), "8daaf6152771");
}

#[test]
fn ja4_parts() {
    let m = client_hello("example.com", &[0x1a1a, 0x11ec, 0x001d], &[(0x11ec, 1216)], &[0x0304, 0x0303], &["http/1.1", "h2"]);
    let ch = parse_client_hello(&m[4..]).unwrap();
    let j = ja4(&ch, false);
    // 5 ciphers, 6 extensions, first ALPN "http/1.1" -> "h1" (first and last character)
    assert!(j.starts_with("t13d0506h1_"), "{}", j);
    assert_eq!(ja4(&ch, true)[..1], *"q");
    assert_eq!(ch.groups, vec![0x11ec, 0x001d], "GREASE dropped");
}

#[test]
fn x509_fields_and_hostnames() {
    let c = x509::parse(CERT).unwrap();
    assert_eq!(c.subject, "C=US, O=pqsniff test, CN=test.example");
    assert_eq!(c.issuer, c.subject);
    assert!(c.self_signed);
    assert_eq!(c.not_before, 1_577_836_800); // 2020-01-01
    assert_eq!(c.not_after, 1_609_459_200); // 2021-01-01
    assert!(x509::matches(&c, "test.example"));
    assert!(x509::matches(&c, "TEST.example."));
    assert!(x509::matches(&c, "a.wild.example"));
    assert!(!x509::matches(&c, "b.a.wild.example"), "wildcard covers one label only");
    assert!(!x509::matches(&c, "wild.example"));
    assert!(x509::matches(&c, "192.0.2.7"));
    assert!(!x509::matches(&c, "other.example"));
}

#[test]
fn group_names() {
    assert_eq!(group_name(0x11ec), "X25519MLKEM768");
    assert!(is_pq(0x11ec) && is_pq(0x6399) && !is_pq(0x001d));
    assert!(is_grease(0x3a3a) && !is_grease(0x3a3b));
}

// ------------------------------------------------------------------ end to end
#[test]
fn tcp_post_quantum_split_client_hello() {
    let (mut s, out) = sniffer();
    let ch = record(22, &client_hello("example.com", &[0x2a2a, 0x11ec, 0x001d], &[(0x11ec, 1216), (0x001d, 32)], &[0x0304], &["h2"]));
    assert!(ch.len() > 1400, "a post-quantum ClientHello needs two segments");
    let sh = record(22, &server_hello(true, false, 0x1302, Some((0x11ec, 1120))));
    tcp_conn(&mut s, 1_700_000_000.0, &[ch[..1000].to_vec(), ch[1000..].to_vec()], &[sh[..700].to_vec(), sh[700..].to_vec()]);
    let l = lines(&out);
    assert_eq!(l.len(), 1, "{:?}", l);
    let j = &l[0];
    for want in [
        "\"proto\":\"tcp\"",
        "\"sni\":\"example.com\"",
        "\"offered\":[\"X25519MLKEM768\",\"x25519\"]",
        "\"key_share\":[\"X25519MLKEM768\",\"x25519\"]",
        "\"client_pq\":true",
        "\"tls\":\"1.3\"",
        "\"chosen\":\"X25519MLKEM768\",\"pq\":true",
        "\"risks\":[]",
    ] {
        assert!(j.contains(want), "missing {} in {}", want, j);
    }
}

#[test]
fn tcp_hello_retry_request() {
    let (mut s, out) = sniffer();
    let ch = record(22, &client_hello("retry.example", &[0x001d, 0x11ec], &[(0x001d, 32)], &[0x0304], &[]));
    let mut srv = record(22, &server_hello(true, true, 0x1301, Some((0x11ec, 0))));
    srv.extend(record(20, &[1])); // middlebox-compatibility CCS
    srv.extend(record(22, &server_hello(true, false, 0x1301, Some((0x11ec, 1120)))));
    tcp_conn(&mut s, 1_700_000_000.0, &[ch], &[srv]);
    let j = &lines(&out)[0];
    assert!(j.contains("\"chosen\":\"X25519MLKEM768\",\"pq\":true") && j.contains("\"hrr\":true"), "{}", j);
}

#[test]
fn tcp_tls12_certificate_risks() {
    let (mut s, out) = sniffer();
    let ch = record(22, &client_hello("other.example", &[0x001d, 0x0017], &[], &[], &["http/1.1"]));
    let mut certs = vec![];
    let n = CERT.len();
    certs.extend([(n >> 16) as u8, (n >> 8) as u8, n as u8]);
    certs.extend_from_slice(CERT);
    let mut list = vec![(certs.len() >> 16) as u8, (certs.len() >> 8) as u8, certs.len() as u8];
    list.extend(certs);
    let mut flight = server_hello(false, false, 0xc02b, None);
    flight.extend(hs(11, &list));
    flight.extend(hs(12, &[3, 0x00, 0x17, 65])); // ECDHE, named_curve secp256r1 (rest of the message ignored)
    flight.extend(hs(14, &[]));
    tcp_conn(&mut s, 1_700_000_000.0, &[ch], &[record(22, &flight)]);
    let j = &lines(&out)[0];
    for want in [
        "\"tls\":\"1.2\"",
        "\"chosen\":\"secp256r1\",\"pq\":false",
        "\"issuer_dn\":\"C=US, O=pqsniff test, CN=test.example\"",
        "\"server_cn\":\"test.example\"",
        "\"risks\":[30,31,37]", // expired, hostname mismatch, self-signed
    ] {
        assert!(j.contains(want), "missing {} in {}", want, j);
    }
}

#[test]
fn tcp_not_tls_is_ignored() {
    let (mut s, out) = sniffer();
    tcp_conn(&mut s, 1.0, &[b"GET / HTTP/1.1\r\n\r\n".to_vec()], &[b"HTTP/1.1 200 OK\r\n\r\n".to_vec()]);
    s.gc(f64::MAX);
    assert!(lines(&out).is_empty());
}

#[test]
fn client_hello_without_answer_still_logged() {
    let (mut s, out) = sniffer();
    let ch = record(22, &client_hello("silent.example", &[0x001d], &[(0x001d, 32)], &[0x0304], &[]));
    tcp_conn(&mut s, 1.0, &[ch], &[]);
    assert!(lines(&out).is_empty(), "waits for the server");
    s.gc(f64::MAX);
    assert!(lines(&out)[0].contains("\"server_hello\":false"));
}

// ------------------------------------------------------------------ QUIC
fn varint(v: usize) -> Vec<u8> {
    if v < 64 {
        vec![v as u8]
    } else {
        vec![0x40 | (v >> 8) as u8, v as u8]
    }
}
fn crypto_frame(off: usize, data: &[u8]) -> Vec<u8> {
    let mut f = vec![0x06];
    f.extend(varint(off));
    f.extend(varint(data.len()));
    f.extend_from_slice(data);
    f
}

/// Build a protected QUIC v1 Initial packet (the inverse of quic::open).
fn seal(k: &QuicKeys, dcid: &[u8], scid: &[u8], pn: u32, frames: &[u8]) -> Vec<u8> {
    use aes::cipher::{BlockEncrypt, KeyInit};
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes128Gcm, Nonce};
    let mut plain = frames.to_vec();
    plain.resize(plain.len().max(1162), 0); // PADDING, like a real 1200-byte Initial
    let len = 4 + plain.len() + 16;
    let mut h = vec![0xc3, 0, 0, 0, 1]; // long header, Initial, 4-byte packet number
    h.extend(v8(dcid));
    h.extend(v8(scid));
    h.push(0); // no token
    h.extend([0x40 | (len >> 8) as u8, len as u8]);
    let pn_off = h.len();
    h.extend(pn.to_be_bytes());
    let mut nonce = k.iv;
    for (i, b) in (pn as u64).to_be_bytes().iter().enumerate() {
        nonce[4 + i] ^= b;
    }
    let ct = Aes128Gcm::new_from_slice(&k.key).unwrap().encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: &h }).unwrap();
    let mut block = aes::Block::clone_from_slice(&ct[..16]); // sample starts 4 bytes after the packet number start
    aes::Aes128::new_from_slice(&k.hp).unwrap().encrypt_block(&mut block);
    h[0] ^= block[0] & 0x0f;
    for i in 0..4 {
        h[pn_off + i] ^= block[1 + i];
    }
    h.extend(ct);
    h
}

#[test]
fn quic_initial_out_of_order_crypto_frames() {
    let (mut s, out) = sniffer();
    let dcid = [0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8];
    let scid = [0x5c, 0x1d];
    let (ck, sk) = quic::keys(quic::V1, &dcid);
    let ch = client_hello("quic.example", &[0x11ec, 0x001d], &[(0x11ec, 1216), (0x001d, 32)], &[0x0304], &["h3"]);
    // Chrome-style: the ClientHello split into CRYPTO frames sent in reverse order, over two packets
    let mut p1 = crypto_frame(600, &ch[600..]);
    p1.extend(crypto_frame(0, &[]));
    let p2 = crypto_frame(0, &ch[..600]);
    let sh = server_hello(true, false, 0x1301, Some((0x11ec, 1120)));
    let t = 1_700_000_000.0;
    s.packet(t, &frame(CLIENT, 51000, SERVER, 443, true, 0, &seal(&ck, &dcid, &scid, 0, &p1)));
    s.packet(t, &frame(CLIENT, 51000, SERVER, 443, true, 0, &seal(&ck, &dcid, &scid, 1, &p2)));
    assert!(lines(&out).is_empty());
    s.packet(t + 0.03, &frame(SERVER, 443, CLIENT, 51000, true, 0, &seal(&sk, &scid, &[0xee; 8], 0, &crypto_frame(0, &sh))));
    let j = &lines(&out)[0];
    for want in ["\"proto\":\"quic\"", "\"sni\":\"quic.example\"", "\"alpn\":[\"h3\"]", "\"chosen\":\"X25519MLKEM768\",\"pq\":true", "\"ja4\":\"q13d"] {
        assert!(j.contains(want), "missing {} in {}", want, j);
    }
}

// ------------------------------------------------------------------ SSH
fn kexinit(lists: [&str; 10]) -> Vec<u8> {
    let mut b = vec![20];
    b.extend_from_slice(&[0x5a; 16]); // cookie
    for l in lists {
        b.extend_from_slice(&(l.len() as u32).to_be_bytes());
        b.extend_from_slice(l.as_bytes());
    }
    b.extend_from_slice(&[0, 0, 0, 0, 0]); // first_kex_packet_follows, reserved
    let mut pad = 8 - (5 + b.len()) % 8;
    if pad < 4 {
        pad += 8;
    }
    let mut p = ((1 + b.len() + pad) as u32).to_be_bytes().to_vec();
    p.push(pad as u8);
    p.extend(b);
    p.extend(vec![0; pad]);
    p
}

const PQ_KEX_C: &str = "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp256,ext-info-c,kex-strict-c-v00@openssh.com";
const PQ_KEX_S: &str = "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com";
const HOSTKEYS: &str = "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256";
const CIPHERS: &str = "chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com";
const MACS: &str = "umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-256";

fn lists(kex: &str, hostkeys: &str, ciphers: &str, macs: &str) -> [String; 10] {
    let l = |s: &str| s.to_string();
    [l(kex), l(hostkeys), l(ciphers), l(ciphers), l(macs), l(macs), l("none,zlib@openssh.com"), l("none,zlib@openssh.com"), l(""), l("")]
}
fn kx(l: &[String; 10]) -> Vec<u8> {
    kexinit(std::array::from_fn(|i| l[i].as_str()))
}

/// The server's banner comes first (as with OpenSSH), then the client's; each side's segments
/// follow on in sequence. `None` = a segment the kernel filter dropped (its sequence space is skipped).
fn ssh_conn(s: &mut Sniffer, t: f64, cport: u16, sport: u16, client: &[Option<Vec<u8>>], server: &[Option<Vec<u8>>]) {
    let (mut cs, mut ss) = (1000u32, 9000u32);
    let n = client.len().max(server.len());
    for i in 0..n {
        if let Some(seg) = server.get(i) {
            if let Some(b) = seg {
                s.packet(t, &frame(SERVER, sport, CLIENT, cport, false, ss, b));
            }
            ss = ss.wrapping_add(seg.as_ref().map_or(1400, |b| b.len()) as u32);
        }
        if let Some(seg) = client.get(i) {
            if let Some(b) = seg {
                s.packet(t + 0.01, &frame(CLIENT, cport, SERVER, sport, false, cs, b));
            }
            cs = cs.wrapping_add(seg.as_ref().map_or(1400, |b| b.len()) as u32);
        }
    }
}

#[test]
fn ssh_negotiation_rules() {
    let v = |s: &str| s.split(',').map(String::from).collect::<Vec<_>>();
    // first on the client's list that the server has; extension markers never win
    assert_eq!(ssh::negotiate(&v("ext-info-c,a,b,c"), &v("c,b,ext-info-c")), Some("b"));
    assert_eq!(ssh::negotiate(&v("a,b"), &v("c")), None);
    assert!(ssh::is_pq("mlkem768x25519-sha256") && ssh::is_pq("sntrup761x25519-sha512@openssh.com"));
    assert!(!ssh::is_pq("curve25519-sha256"));
}

#[test]
fn ssh_hassh_known_answer() {
    let l = lists("curve25519-sha256,ecdh-sha2-nistp256,ext-info-c", "ssh-ed25519", "aes128-ctr,aes256-ctr", "hmac-sha2-256,hmac-sha1");
    let mut d = b"SSH-2.0-OpenSSH_9.6\r\n".to_vec();
    d.extend(kx(&l));
    let (banner, k) = ssh::parse(&d);
    assert_eq!(banner.as_deref(), Some("SSH-2.0-OpenSSH_9.6"));
    // md5("curve25519-sha256,ecdh-sha2-nistp256,ext-info-c;aes128-ctr,aes256-ctr;hmac-sha2-256,hmac-sha1;none,zlib@openssh.com")
    let (mut s, out) = sniffer();
    let srv = lists("curve25519-sha256", "ssh-ed25519", "aes128-ctr", "hmac-sha2-256");
    ssh_conn(&mut s, 1_700_000_000.0, 50000, 22, &[Some(d.clone())], &[Some([b"SSH-2.0-OpenSSH_9.6\r\n".to_vec(), kx(&srv)].concat())]);
    assert_eq!(k.unwrap().lists.len(), 10);
    let l = lines(&out);
    assert!(l[0].contains("\"hassh\":\"5a9255c58c2e312d3efeec8f02de20f0\""), "{}", l[0]);
}

#[test]
fn ssh_post_quantum_port_22() {
    let (mut s, out) = sniffer();
    let c = [b"SSH-2.0-OpenSSH_10.0\r\n".to_vec(), kx(&lists(PQ_KEX_C, HOSTKEYS, CIPHERS, MACS))];
    let sv = [b"SSH-2.0-OpenSSH_10.2 Debian\r\n".to_vec(), kx(&lists(PQ_KEX_S, "ssh-ed25519,rsa-sha2-512", CIPHERS, MACS))];
    ssh_conn(&mut s, 1_700_000_000.0, 50000, 22, &[Some(c[0].clone()), Some(c[1].clone())], &[Some(sv[0].clone()), Some(sv[1].clone())]);
    let l = lines(&out);
    assert_eq!(l.len(), 1, "{:?}", l);
    let j = &l[0];
    for want in [
        "\"proto\":\"ssh\"",
        "\"client\":\"192.0.2.10\",\"server\":\"198.51.100.20\",\"port\":22",
        "\"client_banner\":\"SSH-2.0-OpenSSH_10.0\"",
        "\"server_banner\":\"SSH-2.0-OpenSSH_10.2 Debian\"",
        "\"offered\":[\"mlkem768x25519-sha256\",\"sntrup761x25519-sha512\",\"curve25519-sha256\",\"ecdh-sha2-nistp256\"]",
        "\"client_pq\":true,\"server_pq\":true",
        "\"chosen\":\"mlkem768x25519-sha256\",\"pq\":true",
        "\"host_key\":\"ssh-ed25519\"",
        "\"cipher\":\"chacha20-poly1305@openssh.com\"",
        "\"strict_kex\":true",
        "\"risks\":[]",
    ] {
        assert!(j.contains(want), "missing {} in {}", want, j);
    }
    assert!(j.contains("\"hassh\":\"") && j.contains("\"hassh_server\":\""));
    assert!(!j.contains("\"hmac\""), "AEAD cipher: no MAC is negotiated");
}

#[test]
fn ssh_classical_server_cbc_and_hmac() {
    // An old server: no post-quantum kex, no strict kex, offers an obsolete cipher.
    let (mut s, out) = sniffer();
    let c = [b"SSH-2.0-OpenSSH_10.0\r\n".to_vec(), kx(&lists(PQ_KEX_C, HOSTKEYS, "aes128-ctr,aes256-ctr", MACS))].concat();
    let sv = [b"SSH-2.0-OpenSSH_7.4\r\n".to_vec(), kx(&lists("curve25519-sha256,diffie-hellman-group14-sha1", "rsa-sha2-512,ssh-rsa", "aes128-ctr,3des-cbc", "hmac-sha2-256,hmac-sha1"))].concat();
    ssh_conn(&mut s, 1_700_000_000.0, 50000, 22, &[Some(c)], &[Some(sv)]);
    let j = &lines(&out)[0];
    for want in [
        "\"client_pq\":true,\"server_pq\":false",
        "\"chosen\":\"curve25519-sha256\",\"pq\":false",
        "\"host_key\":\"rsa-sha2-512\"",
        "\"cipher\":\"aes128-ctr\",\"hmac\":\"hmac-sha2-256\"",
        "\"strict_kex\":false",
        "\"risks\":[26]",
    ] {
        assert!(j.contains(want), "missing {} in {}", want, j);
    }
}

#[test]
fn ssh_other_port_cut_kexinit_and_roles() {
    // Port 2222, no client markers (roles from ports), and a client KEXINIT longer than one
    // segment whose second half the filter dropped: the kex is still known, the HASSH is not.
    let (mut s, out) = sniffer();
    let hostkeys = (0..60).map(|i| format!("ssh-ed25519-cert-v{:02}@example.com", i)).collect::<Vec<_>>().join(",");
    let ck = kx(&lists("sntrup761x25519-sha512,curve25519-sha256", &hostkeys, CIPHERS, MACS));
    assert!(ck.len() > 2000);
    let sk = kx(&lists("curve25519-sha256,sntrup761x25519-sha512", "ssh-ed25519", CIPHERS, MACS));
    let t = 1_700_000_000.0;
    ssh_conn(
        &mut s,
        t,
        50000,
        2222,
        &[Some(b"SSH-2.0-PuTTY_Release_0.83\r\n".to_vec()), Some(ck[..1400].to_vec()), None],
        &[Some(b"SSH-2.0-dropbear_2025.88\r\n".to_vec()), Some(sk)],
    );
    assert!(lines(&out).is_empty(), "waits for the rest of the KEXINIT");
    s.gc(t + 4.0);
    let l = lines(&out);
    assert_eq!(l.len(), 1, "{:?}", l);
    let j = &l[0];
    for want in [
        "\"client\":\"192.0.2.10\",\"server\":\"198.51.100.20\",\"port\":2222",
        "\"client_banner\":\"SSH-2.0-PuTTY_Release_0.83\"",
        "\"chosen\":\"sntrup761x25519-sha512\",\"pq\":true",
    ] {
        assert!(j.contains(want), "missing {} in {}", want, j);
    }
    assert!(!j.contains("\"hassh\":") && j.contains("\"hassh_server\":"), "{}", j);
    assert!(!j.contains("\"host_key\""), "the client's host key list was cut: {}", j);
}

#[test]
fn ssh_server_never_answers_and_obsolete_client() {
    let (mut s, out) = sniffer();
    let c = [b"SSH-2.0-OldClient_1.0\r\n".to_vec(), kx(&lists("diffie-hellman-group1-sha1", "ssh-dss", "arcfour,3des-cbc", "hmac-md5"))].concat();
    let t = 1_700_000_000.0;
    ssh_conn(&mut s, t, 50000, 22, &[Some(c)], &[]);
    s.gc(t + 20.0);
    let l = lines(&out);
    assert_eq!(l.len(), 1, "{:?}", l);
    for want in ["\"client_pq\":false", "\"server_kexinit\":false", "\"risks\":[25]"] {
        assert!(l[0].contains(want), "missing {} in {}", want, l[0]);
    }
    assert!(!l[0].contains("\"chosen\""));
}

#[test]
fn ssh_lookalike_payloads_ignored() {
    // A KEXINIT-shaped packet with no banner before it, and text that isn't a banner.
    let (mut s, out) = sniffer();
    let k = kx(&lists(PQ_KEX_C, HOSTKEYS, CIPHERS, MACS));
    s.packet(1.0, &frame(CLIENT, 50000, SERVER, 22, false, 1, &k));
    s.packet(1.0, &frame(CLIENT, 50001, SERVER, 8080, false, 1, b"SSH-is-not-a-banner without newline"));
    s.gc(100.0);
    assert!(lines(&out).is_empty());
}

// ------------------------------------------------------------------ views
fn ssh_line() -> String {
    let (mut s, out) = sniffer();
    let c = [b"SSH-2.0-OpenSSH_10.0\r\n".to_vec(), kx(&lists(PQ_KEX_C, HOSTKEYS, CIPHERS, MACS))].concat();
    let sv = [b"SSH-2.0-OpenSSH_7.4\r\n".to_vec(), kx(&lists("curve25519-sha256", "ssh-ed25519", "aes128-ctr,3des-cbc", MACS))].concat();
    ssh_conn(&mut s, 1_700_000_000.0, 50000, 22, &[Some(c)], &[Some(sv)]);
    lines(&out).remove(0)
}
fn tls_line() -> String {
    let (mut s, out) = sniffer();
    let ch = record(22, &client_hello("example.com", &[0x11ec, 0x001d], &[(0x11ec, 1216)], &[0x0304], &["h2"]));
    let sh = record(22, &server_hello(true, false, 0x1302, Some((0x11ec, 1120))));
    tcp_conn(&mut s, 1_700_000_000.0, &[ch], &[sh]);
    lines(&out).remove(0)
}

#[test]
fn view_json_reader() {
    use view::J;
    assert_eq!(view::parse_json(r#"{"a":[1,-2.5,"x\"é"],"b":null,"c":true}"#), Some(J::O(vec![
        ("a".into(), J::A(vec![J::N(1.0), J::N(-2.5), J::S("x\"é".into())])),
        ("b".into(), J::Null),
        ("c".into(), J::B(true)),
    ])));
    assert_eq!(view::parse_json("{\"a\":"), None);
    // our own lines read back
    let t = view::Rec::from_json(&tls_line()).unwrap();
    assert_eq!((t.proto, t.sni.as_str(), t.chosen.as_deref(), t.pq, t.answered), (view::Proto::Tcp, "example.com", Some("X25519MLKEM768"), true, true));
    assert_eq!(t.t, 1_700_000_000.0);
    let s = view::Rec::from_json(&ssh_line()).unwrap();
    assert_eq!((s.proto, s.software.as_str(), s.chosen.as_deref(), s.pq), (view::Proto::Ssh, "OpenSSH_7.4", Some("curve25519-sha256"), false));
    assert_eq!(s.reason(), Some("server has no PQ"));
    assert_eq!(s.problems(), vec!["old server cipher", "no strict-kex"]);
    assert_eq!(s.target(), "198.51.100.20:22");
}

#[test]
fn view_filters() {
    let t = view::Rec::from_json(&tls_line()).unwrap();
    let s = view::Rec::from_json(&ssh_line()).unwrap();
    let m = |f: &str, r: &view::Rec| view::Filter::new(f).matches(r);
    assert!(m("", &t) && m("  ", &s));
    assert!(m("tls pq", &t) && !m("ssh", &t) && m("tcp", &t) && !m("quic", &t));
    assert!(m("ssh !pq risk", &s) && !m("!risk", &s));
    assert!(m("EXAMPLE.com", &t) && m("192.0.2.10", &s) && m(":22", &s) && m("openssh_7", &s) && m("02:00", &s));
    assert!(!m("example.com", &s) && m("!example.com", &s));
}

#[test]
fn view_lines_and_report() {
    let s = view::Rec::from_json(&ssh_line()).unwrap();
    let plain = view::line(&s, false);
    assert!(plain.contains(" --  ssh   192.0.2.10") && plain.contains("curve25519-sha256") && plain.ends_with("server has no PQ old server cipher no strict-kex"), "{}", plain);
    let colored = view::line(&s, true);
    assert!(colored.contains("\x1b[") && view::fit(&colored, 20).matches(|c: char| !c.is_control()).count() >= 20);
    assert_eq!(view::fit("\x1b[31mabcdef\x1b[0m", 3), "\x1b[31mabc\x1b[0m");
    assert_eq!(view::pad("abcdef", 4), "ab… ");
    let t = view::Rec::from_json(&tls_line()).unwrap();
    let r = view::report_text(&[t, s], false);
    for want in ["2 connections", "Post-quantum", " 50%", "example.com", "198.51.100.20:22", "OpenSSH_7.4", "old server cipher", "1 connections with problems"] {
        assert!(r.contains(want), "missing {} in\n{}", want, r);
    }
}

#[test]
fn resumption_tls12_echo_tls13_psk() {
    let sid = [9u8; 32];
    let body = |sh: Vec<u8>| sh[4..].to_vec();
    // TLS 1.3 full handshake: the echoed session id alone is not a resumption.
    let full = parse_server_hello(&body(server_hello(true, false, 0x1301, Some((0x11ec, 1120)))), &sid).unwrap();
    assert!(!full.resumed && full.version == 0x0304);
    // TLS 1.3 with pre_shared_key (41, selected identity 0) is.
    let mut b = vec![3, 3];
    b.extend([5u8; 32]);
    b.extend(v8(&sid));
    b.extend(0x1301u16.to_be_bytes());
    b.push(0);
    let mut e = ext(43, &[3, 4]);
    e.extend(ext(51, &[0, 0x1d, 0, 2, 1, 2]));
    e.extend(ext(41, &[0, 0]));
    b.extend(v16(&e));
    assert!(parse_server_hello(&b, &sid).unwrap().resumed);
    // TLS 1.2: echoing the client's session id is a resumption; another id is not.
    let mut b12 = vec![3, 3];
    b12.extend([5u8; 32]);
    b12.extend(v8(&sid));
    b12.extend(0xc02bu16.to_be_bytes());
    b12.push(0);
    assert!(parse_server_hello(&b12, &sid).unwrap().resumed);
    assert!(!parse_server_hello(&body(server_hello(false, false, 0xc02b, None)), &sid).unwrap().resumed);
}

/// One `/dev/bpf` read holding frames of odd lengths (so padding follows them), a header length
/// that leaves the frame unaligned like the kernel does for Ethernet, and a cut-off last frame.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
#[test]
fn bpf_read_buffer_split() {
    let align = if cfg!(target_os = "macos") { 4 } else { std::mem::size_of::<libc::c_long>() };
    let hdrlen = std::mem::size_of::<libc::bpf_hdr>() + 2;
    let mut buf = Vec::new();
    let frames: [&[u8]; 3] = [&[1; 61], &[2; 3], &[3; 40]];
    for (i, f) in frames.iter().enumerate() {
        let p = buf.len();
        let mut h: libc::bpf_hdr = unsafe { std::mem::zeroed() };
        h.bh_caplen = f.len() as u32;
        h.bh_datalen = f.len() as u32;
        h.bh_hdrlen = hdrlen as u16;
        buf.resize(p + hdrlen, 0);
        unsafe { std::ptr::write_unaligned(buf.as_mut_ptr().add(p) as *mut libc::bpf_hdr, h) };
        buf.extend_from_slice(f);
        if i < 2 {
            buf.resize((buf.len() + align - 1) / align * align, 0xee);
        }
    }
    buf.truncate(buf.len() - 1);
    let mut got = Vec::new();
    bpf_frames(&buf, |f| got.push(f.to_vec()));
    assert_eq!(got, vec![vec![1; 61], vec![2; 3]]);

    // Frames from the read go through the normal pipeline: a whole TLS 1.3 handshake.
    let (c, sv) = ([192, 0, 2, 10], [198, 51, 100, 20]);
    let ch = record(22, &client_hello("example.com", &[0x11ec, 0x1d], &[(0x11ec, 1216)], &[0x0304], &["h2"]));
    let sh = record(22, &server_hello(true, false, 0x1301, Some((0x11ec, 1120))));
    let mut buf = Vec::new();
    for f in [frame(c, 50000, sv, 443, false, 1, &ch), frame(sv, 443, c, 50000, false, 1, &sh)] {
        let mut h: libc::bpf_hdr = unsafe { std::mem::zeroed() };
        h.bh_caplen = f.len() as u32;
        h.bh_hdrlen = hdrlen as u16;
        let p = buf.len();
        buf.resize(p + hdrlen, 0);
        unsafe { std::ptr::write_unaligned(buf.as_mut_ptr().add(p) as *mut libc::bpf_hdr, h) };
        buf.extend_from_slice(&f);
        buf.resize((buf.len() + align - 1) / align * align, 0);
    }
    let (mut s, out) = sniffer();
    bpf_frames(&buf, |f| s.packet(1.0, f));
    s.gc(f64::MAX);
    let l = lines(&out);
    assert_eq!(l.len(), 1, "{:?}", l);
    assert!(l[0].contains("\"pq\":true") && l[0].contains("\"sni\":\"example.com\""), "{}", l[0]);
}
