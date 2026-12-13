//! Human-readable views of pqsniff's JSON lines: colored one-line summaries, filters, and the
//! aggregate tables shown by `--report` and the `--tui` dashboard. Everything here works from the
//! JSON lines themselves (a tiny reader for our own output), so stored logs and live capture
//! go through the same code.

use std::collections::HashMap;
use std::fmt::Write as _;

// ------------------------------------------------------------------ a small JSON reader
#[derive(Debug, Clone, PartialEq)]
pub enum J {
    Null,
    B(bool),
    N(f64),
    S(String),
    A(Vec<J>),
    O(Vec<(String, J)>),
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
}
impl P<'_> {
    fn ws(&mut self) {
        while self.b.get(self.i).is_some_and(|c| c.is_ascii_whitespace()) {
            self.i += 1;
        }
    }
    fn eat(&mut self, c: u8) -> Option<()> {
        self.ws();
        (self.b.get(self.i) == Some(&c)).then(|| self.i += 1)
    }
    fn lit(&mut self, s: &str, v: J) -> Option<J> {
        self.b[self.i..].starts_with(s.as_bytes()).then(|| {
            self.i += s.len();
            v
        })
    }
    fn val(&mut self) -> Option<J> {
        self.ws();
        match *self.b.get(self.i)? {
            b'{' => {
                self.i += 1;
                let mut o = vec![];
                if self.eat(b'}').is_some() {
                    return Some(J::O(o));
                }
                loop {
                    self.ws();
                    let J::S(k) = self.str()? else { return None };
                    self.eat(b':')?;
                    o.push((k, self.val()?));
                    if self.eat(b',').is_none() {
                        self.eat(b'}')?;
                        return Some(J::O(o));
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut a = vec![];
                if self.eat(b']').is_some() {
                    return Some(J::A(a));
                }
                loop {
                    a.push(self.val()?);
                    if self.eat(b',').is_none() {
                        self.eat(b']')?;
                        return Some(J::A(a));
                    }
                }
            }
            b'"' => self.str(),
            b't' => self.lit("true", J::B(true)),
            b'f' => self.lit("false", J::B(false)),
            b'n' => self.lit("null", J::Null),
            _ => {
                // our numbers are plain decimals ("1797146368.949", "443"): no float parser needed
                let neg = self.eat(b'-').is_some();
                let (mut v, mut scale, mut frac, start) = (0f64, 1f64, false, self.i);
                while let Some(&c) = self.b.get(self.i) {
                    match c {
                        b'0'..=b'9' => {
                            v = v * 10.0 + (c - b'0') as f64;
                            if frac {
                                scale *= 10.0;
                            }
                        }
                        b'.' if !frac => frac = true,
                        _ => break,
                    }
                    self.i += 1;
                }
                (self.i > start).then(|| J::N(if neg { -v / scale } else { v / scale }))
            }
        }
    }
    fn str(&mut self) -> Option<J> {
        if self.b.get(self.i) != Some(&b'"') {
            return None;
        }
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = *self.b.get(self.i)?;
            self.i += 1;
            match c {
                b'"' => return Some(J::S(String::from_utf8_lossy(&out).into_owned())),
                b'\\' => {
                    let e = *self.b.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let h = std::str::from_utf8(self.b.get(self.i..self.i + 4)?).ok()?;
                            self.i += 4;
                            let ch = char::from_u32(u32::from_str_radix(h, 16).ok()?).unwrap_or('?');
                            out.extend_from_slice(ch.to_string().as_bytes());
                        }
                        c => out.push(c),
                    }
                }
                c => out.push(c),
            }
        }
    }
}

pub fn parse_json(s: &str) -> Option<J> {
    P { b: s.as_bytes(), i: 0 }.val()
}

// ------------------------------------------------------------------ one connection
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Proto {
    Tcp,
    Quic,
    Ssh,
}
impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Quic => "quic",
            Proto::Ssh => "ssh",
        }
    }
}

/// The fields of one JSON line that the views use.
#[derive(Clone, Debug)]
pub struct Rec {
    pub t: f64,
    pub proto: Proto,
    pub mac: String,
    pub client: String,
    pub server: String,
    pub port: u16,
    pub sni: String,
    pub software: String, // SSH server software, from its banner
    pub chosen: Option<String>,
    pub pq: bool,
    pub client_pq: bool,
    pub server_pq: Option<bool>,
    pub answered: bool,
    pub hrr: bool,
    pub strict_kex: Option<bool>,
    pub risks: Vec<u16>,
}

fn banner_software(b: &str) -> String {
    // "SSH-2.0-OpenSSH_10.2 Debian" -> "OpenSSH_10.2 Debian"
    b.splitn(3, '-').nth(2).unwrap_or(b).to_string()
}

impl Rec {
    pub fn from_json(line: &str) -> Option<Rec> {
        let J::O(o) = parse_json(line)? else { return None };
        let get = |k: &str| o.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        let s = |k: &str| match get(k) {
            Some(J::S(v)) => v.clone(),
            _ => String::new(),
        };
        let b = |k: &str| match get(k) {
            Some(J::B(v)) => Some(*v),
            _ => None,
        };
        let proto = match s("proto").as_str() {
            "tcp" => Proto::Tcp,
            "quic" => Proto::Quic,
            "ssh" => Proto::Ssh,
            _ => return None,
        };
        Some(Rec {
            t: match get("t") {
                Some(J::N(t)) => *t,
                _ => 0.0,
            },
            proto,
            mac: s("mac"),
            client: s("client"),
            server: s("server"),
            port: match get("port") {
                Some(J::N(p)) => *p as u16,
                _ => 0,
            },
            sni: s("sni"),
            software: banner_software(&s("server_banner")),
            chosen: match get("chosen") {
                Some(J::S(c)) => Some(c.clone()),
                _ => None,
            },
            pq: b("pq").unwrap_or(false),
            client_pq: b("client_pq").unwrap_or(false),
            server_pq: b("server_pq"),
            answered: b("server_hello") != Some(false) && b("server_kexinit") != Some(false),
            hrr: b("hrr").unwrap_or(false),
            strict_kex: b("strict_kex"),
            risks: match get("risks") {
                Some(J::A(a)) => a.iter().filter_map(|v| if let J::N(n) = v { Some(*n as u16) } else { None }).collect(),
                _ => vec![],
            },
        })
    }

    /// What the connection went to: the SNI, else the server address (SSH: with its port).
    pub fn target(&self) -> String {
        match self.proto {
            Proto::Ssh => format!("{}:{}", self.server, self.port),
            _ if !self.sni.is_empty() => self.sni.clone(),
            _ => self.server.clone(),
        }
    }
    /// The device: its Ethernet address, else its IP.
    pub fn device(&self) -> &str {
        if self.mac.is_empty() || self.mac == "00:00:00:00:00:00" {
            &self.client
        } else {
            &self.mac
        }
    }
    /// Why this connection is not post-quantum (None if it is).
    pub fn reason(&self) -> Option<&'static str> {
        if self.pq {
            None
        } else if !self.answered {
            Some("no answer")
        } else if self.chosen.is_none() && self.proto != Proto::Ssh {
            Some("resumed / RSA")
        } else if self.client_pq && self.server_pq == Some(true) {
            Some("client prefers classical")
        } else if self.client_pq {
            Some("server has no PQ")
        } else {
            Some("client has no PQ")
        }
    }
    /// Problems worth flagging, beyond not being post-quantum.
    pub fn problems(&self) -> Vec<&'static str> {
        let mut v = vec![];
        for r in &self.risks {
            v.push(match r {
                30 => "cert expired",
                29 => "cert expiring",
                31 => "cert wrong host",
                37 => "self-signed",
                32 => "cert validity too long",
                36 => "old TLS",
                41 => "weak cipher",
                35 => "no SNI",
                25 => "old client cipher",
                26 => "old server cipher",
                _ => continue,
            });
        }
        if self.strict_kex == Some(false) {
            v.push("no strict-kex");
        }
        v
    }
}

// ------------------------------------------------------------------ filters
/// Space-separated terms, all of which must match; `!` negates one. Keywords: tcp, quic, ssh,
/// tls (tcp or quic), pq, risk (has a problem); anything else is a case-insensitive substring of
/// the client, MAC, server (with `:port`), SNI, chosen group or SSH software.
#[derive(Clone, Default, Debug)]
pub struct Filter {
    terms: Vec<(bool, Term)>,
}
#[derive(Clone, Debug)]
enum Term {
    Proto(&'static [Proto]),
    Pq,
    Risk,
    Text(String),
}

impl Filter {
    pub fn new(expr: &str) -> Filter {
        let terms = expr
            .split_whitespace()
            .map(|w| {
                let (neg, w) = match w.strip_prefix('!') {
                    Some(r) => (true, r),
                    None => (false, w),
                };
                let t = match w.to_ascii_lowercase().as_str() {
                    "tcp" => Term::Proto(&[Proto::Tcp]),
                    "quic" => Term::Proto(&[Proto::Quic]),
                    "ssh" => Term::Proto(&[Proto::Ssh]),
                    "tls" => Term::Proto(&[Proto::Tcp, Proto::Quic]),
                    "pq" => Term::Pq,
                    "risk" | "risks" => Term::Risk,
                    s => Term::Text(s.to_string()),
                };
                (neg, t)
            })
            .filter(|(_, t)| !matches!(t, Term::Text(s) if s.is_empty()))
            .collect();
        Filter { terms }
    }
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }
    pub fn matches(&self, r: &Rec) -> bool {
        let mut hay = None;
        self.terms.iter().all(|(neg, t)| {
            let m = match t {
                Term::Proto(p) => p.contains(&r.proto),
                Term::Pq => r.pq,
                Term::Risk => !r.problems().is_empty(),
                Term::Text(s) => hay
                    .get_or_insert_with(|| {
                        format!(
                            "{} {} {}:{} {} {} {}",
                            r.client,
                            r.mac,
                            r.server,
                            r.port,
                            r.sni,
                            r.chosen.as_deref().unwrap_or(""),
                            r.software
                        )
                        .to_ascii_lowercase()
                    })
                    .contains(s.as_str()),
            };
            m != *neg
        })
    }
}

// ------------------------------------------------------------------ text helpers
pub const GREEN: &str = "32";
pub const YELLOW: &str = "33";
pub const RED: &str = "31";
pub const GRAY: &str = "90";
pub const CYAN: &str = "36";
pub const MAGENTA: &str = "35";
pub const BOLD: &str = "1";

/// Wrap in an ANSI color when colors are on.
pub fn paint(s: &str, code: &str, color: bool) -> String {
    if color {
        format!("\x1b[{}m{}\x1b[0m", code, s)
    } else {
        s.to_string()
    }
}
/// Exactly `n` columns: padded, or cut with an ellipsis.
pub fn pad(s: &str, n: usize) -> String {
    let len = s.chars().count();
    if len < n {
        format!("{}{}", s, " ".repeat(n - len))
    } else {
        let mut o: String = s.chars().take(n.saturating_sub(2)).collect();
        o.push_str(if n >= 2 { "… " } else { "" });
        o
    }
}
/// Right-aligned number in `n` columns.
pub fn num(v: usize, n: usize) -> String {
    format!("{:>w$}", v, w = n)
}
/// Cut a line (which may hold color codes) to `w` visible columns.
pub fn fit(s: &str, w: usize) -> String {
    let mut out = String::new();
    let mut n = 0;
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            out.push(c);
            for d in it.by_ref() {
                out.push(d);
                if d.is_ascii_alphabetic() {
                    break;
                }
            }
        } else if n < w {
            out.push(c);
            n += 1;
        }
    }
    out
}
/// A bar of `w` cells for `part` of `whole`, green on gray.
pub fn bar(part: usize, whole: usize, w: usize, color: bool) -> String {
    let full = (part * w + whole / 2).checked_div(whole).unwrap_or(0);
    format!("{}{}", paint(&"█".repeat(full), GREEN, color), paint(&"░".repeat(w - full), GRAY, color))
}
pub fn pct(part: usize, whole: usize) -> String {
    match (part * 100 + whole / 2).checked_div(whole) {
        Some(p) => format!("{:>3}%", p),
        None => "  - ".into(),
    }
}

/// Local time; `fmt` 0 = "HH:MM:SS", 1 = "YYYY-mm-dd HH:MM".
#[allow(deprecated)]
pub fn clock(t: f64, fmt: u8) -> String {
    unsafe {
        let tt = t as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&tt, &mut tm);
        if fmt == 0 {
            format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
        } else {
            format!("{:04}-{:02}-{:02} {:02}:{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min)
        }
    }
}

/// One connection as one line: time, PQ badge, protocol, client, target, chosen, notes.
pub fn line(r: &Rec, color: bool) -> String {
    let mut s = String::new();
    s.push_str(&paint(&clock(r.t, 0), GRAY, color));
    s.push(' ');
    s.push_str(&if r.pq { paint(" PQ ", "1;30;42", color) } else { paint(" -- ", "1;30;43", color) });
    s.push(' ');
    let pc = match r.proto {
        Proto::Quic => CYAN,
        Proto::Ssh => MAGENTA,
        Proto::Tcp => GRAY,
    };
    s.push_str(&paint(&pad(r.proto.name(), 6), pc, color));
    s.push_str(&pad(&r.client, 15));
    s.push_str(&pad(&r.target(), 28));
    s.push_str(&paint(&pad(r.chosen.as_deref().unwrap_or("-"), 22), if r.pq { GREEN } else { YELLOW }, color));
    if r.proto == Proto::Ssh && !r.software.is_empty() {
        s.push_str(&paint(&r.software, GRAY, color));
        s.push(' ');
    }
    if let Some(why) = r.reason() {
        s.push_str(&paint(why, if r.answered { YELLOW } else { GRAY }, color));
        s.push(' ');
    }
    if r.hrr {
        s.push_str(&paint("hrr ", GRAY, color));
    }
    for p in r.problems() {
        s.push_str(&paint(p, RED, color));
        s.push(' ');
    }
    s.trim_end().to_string()
}

// ------------------------------------------------------------------ aggregates
const REASONS: [&str; 6] = ["no answer", "resumed / RSA", "client prefers classical", "server has no PQ", "client has no PQ", ""];

/// Counts for one device, server, group, reason or problem.
#[derive(Default)]
pub struct Group {
    pub n: usize,
    pub pq: usize,
    pub offers_pq: bool,
    pub last_t: f64,
    pub info: String,   // device: last IP; server: protocol; ssh: software; problem: last client
    pub chosen: String, // most recent
    why: [usize; 6],
    pub flags: Vec<&'static str>, // problems seen
}
impl Group {
    fn add(&mut self, r: &Rec, info: &str) {
        self.n += 1;
        self.pq += r.pq as usize;
        self.offers_pq |= r.client_pq;
        if r.t >= self.last_t {
            self.last_t = r.t;
            if !info.is_empty() {
                self.info = info.to_string();
            }
            if let Some(c) = &r.chosen {
                self.chosen = c.clone();
            }
        }
        if let Some(w) = r.reason() {
            self.why[REASONS.iter().position(|x| *x == w).unwrap_or(5)] += 1;
        }
        for p in r.problems() {
            if !self.flags.contains(&p) {
                self.flags.push(p);
            }
        }
    }
    fn top_reason(&self) -> &'static str {
        let (i, n) = self.why.iter().enumerate().max_by_key(|(_, n)| **n).unwrap_or((5, &0));
        if *n == 0 { "" } else { REASONS[i] }
    }
}

type Groups = Vec<(String, Group)>;

/// Largest first by `key`, then by name. (One non-generic sort keeps the binary small.)
fn sorted(m: std::collections::HashMap<String, Group>, key: fn(&Group) -> usize) -> Groups {
    let mut v: Groups = m.into_iter().collect();
    v.sort_unstable_by(|a, b| key(&b.1).cmp(&key(&a.1)).then(b.1.n.cmp(&a.1.n)).then(a.0.cmp(&b.0)));
    v
}

#[derive(Default)]
pub struct Stats {
    pub n: usize,
    pub pq: usize,
    pub with_problems: usize,
    pub t0: f64,
    pub t1: f64,
    pub proto: [(usize, usize); 3],
    pub chosen: Groups,
    pub why: Groups,
    pub devices: Groups,
    pub servers: Groups,
    pub ssh: Groups,
    pub problems: Groups, // key "problem\ttarget", info = last client
}

impl Stats {
    pub fn new(recs: &[&Rec]) -> Stats {
        let mut s = Stats { t0: f64::MAX, ..Default::default() };
        let mut m: [HashMap<String, Group>; 6] = Default::default(); // chosen, why, devices, servers, ssh, problems
        for &r in recs {
            s.n += 1;
            s.pq += r.pq as usize;
            s.t0 = s.t0.min(r.t);
            s.t1 = s.t1.max(r.t);
            let p = &mut s.proto[r.proto as usize];
            p.0 += 1;
            p.1 += r.pq as usize;
            let mut add = |i: usize, k: String, info: &str| m[i].entry(k).or_default().add(r, info);
            if let Some(c) = &r.chosen {
                add(0, c.clone(), "");
            }
            if let Some(w) = r.reason() {
                add(1, w.to_string(), "");
            }
            add(2, r.device().to_string(), &r.client);
            if r.proto == Proto::Ssh {
                add(4, r.target(), &r.software);
            } else {
                add(3, r.target(), r.proto.name());
            }
            let probs = r.problems();
            s.with_problems += !probs.is_empty() as usize;
            for p in probs {
                add(5, format!("{}\t{}", p, r.target()), &r.client);
            }
        }
        if s.n == 0 {
            s.t0 = 0.0;
        }
        let [c, w, d, sv, sh, pr] = m;
        let n: fn(&Group) -> usize = |g| g.n;
        let not_pq: fn(&Group) -> usize = |g| g.n - g.pq; // most non-PQ connections first
        s.chosen = sorted(c, n);
        s.why = sorted(w, n);
        s.devices = sorted(d, n);
        s.servers = sorted(sv, not_pq);
        s.ssh = sorted(sh, not_pq);
        s.problems = sorted(pr, n);
        s
    }
}

pub const TABS: [&str; 6] = ["Connections", "Overview", "Devices", "Servers", "SSH", "Problems"];

/// The lines of one report tab (not Connections, which the caller draws from the records).
pub fn tab(s: &Stats, which: usize, color: bool) -> Vec<String> {
    let mut v = vec![];
    let head = |t: &str| paint(t, "1;4", color);
    match which {
        1 => {
            v.push(String::new());
            v.push(format!(
                "  {}  {} {}   {} of {} connections",
                paint("Post-quantum", BOLD, color),
                bar(s.pq, s.n, 40, color),
                pct(s.pq, s.n),
                s.pq,
                s.n
            ));
            for (i, p) in [Proto::Tcp, Proto::Quic, Proto::Ssh].iter().enumerate() {
                let (n, q) = s.proto[i];
                if n > 0 {
                    v.push(format!("    {}    {} {}   {} of {}", pad(p.name(), 8), bar(q, n, 40, color), pct(q, n), q, n));
                }
            }
            v.push(String::new());
            v.push(format!("  {}", head("Negotiated")));
            let top = s.chosen.first().map_or(1, |c| c.1.n).max(1);
            for (c, g) in s.chosen.iter().take(10) {
                let b = "█".repeat((g.n * 30).div_ceil(top));
                v.push(format!("    {} {} {}", pad(c, 34), num(g.n, 7), paint(&b, if g.pq > 0 { GREEN } else { YELLOW }, color)));
            }
            if !s.why.is_empty() {
                v.push(String::new());
                v.push(format!("  {}", head("Not post-quantum, because")));
                for (w, g) in &s.why {
                    v.push(format!("    {} {}", pad(w, 34), num(g.n, 7)));
                }
            }
            v.push(String::new());
            v.push(format!(
                "  {}   {} devices · {} servers · {} SSH servers · {}",
                head("Seen"),
                s.devices.len(),
                s.servers.len(),
                s.ssh.len(),
                if s.with_problems == 0 {
                    paint("no problems flagged", GREEN, color)
                } else {
                    paint(&format!("{} connections with problems (see Problems)", s.with_problems), RED, color)
                }
            ));
        }
        2 => {
            v.push(paint(&format!("  {}  {}  {}  {}  {}", pad("device", 18), pad("last IP", 16), pad("conns", 6), pad("post-quantum", 15), "offers PQ?"), GRAY, color));
            for (d, g) in &s.devices {
                v.push(format!(
                    "  {}  {}  {}  {} {}  {}",
                    pad(d, 18),
                    pad(&g.info, 16),
                    num(g.n, 6),
                    bar(g.pq, g.n, 10, color),
                    pct(g.pq, g.n),
                    if g.offers_pq { paint("offers PQ", GREEN, color) } else { paint("never offers PQ", YELLOW, color) }
                ));
            }
        }
        3 | 4 => {
            let (list, what) = if which == 3 { (&s.servers, "proto") } else { (&s.ssh, "software") };
            v.push(paint(
                &format!("  {}  {}  {}  {}  {}  {}", pad("server", 28), pad(what, 18), pad("conns", 6), pad("post-quantum", 15), pad("last chosen", 22), "why not PQ / problems"),
                GRAY,
                color,
            ));
            for (k, g) in list.iter().take(1000) {
                let mut notes = paint(g.top_reason(), YELLOW, color);
                for f in &g.flags {
                    notes.push(' ');
                    notes.push_str(&paint(f, RED, color));
                }
                v.push(format!(
                    "  {}  {}  {}  {} {}  {}  {}",
                    pad(k, 28),
                    pad(&g.info, 18),
                    num(g.n, 6),
                    bar(g.pq, g.n, 10, color),
                    pct(g.pq, g.n),
                    paint(&pad(&g.chosen, 22), if g.pq == g.n { GREEN } else { YELLOW }, color),
                    notes
                ));
            }
        }
        _ => {
            if s.problems.is_empty() {
                v.push(String::new());
                v.push(format!("  {}", paint("No problems flagged.", GREEN, color)));
            } else {
                v.push(paint(&format!("  {}  {}  {}  {}", pad("problem", 24), pad("server", 40), pad("conns", 6), "last client"), GRAY, color));
            }
            for (k, g) in s.problems.iter().take(1000) {
                let (p, t) = k.split_once('\t').unwrap_or((k, ""));
                v.push(format!("  {}  {}  {}  {}", paint(&pad(p, 24), RED, color), pad(t, 40), num(g.n, 6), g.info));
            }
        }
    }
    v
}

/// The whole report as plain text, every tab one after another (for pipes and files).
pub fn report_text(recs: &[Rec], color: bool) -> String {
    let s = Stats::new(&recs.iter().collect::<Vec<_>>());
    let mut o = String::new();
    let _ = writeln!(o, "pqsniff report: {} connections, {} to {}", s.n, clock(s.t0, 1), clock(s.t1, 1));
    for (i, name) in TABS.iter().enumerate().skip(1) {
        let _ = writeln!(o, "\n{}", paint(&format!("== {} ==", name), BOLD, color));
        for l in tab(&s, i, color) {
            let _ = writeln!(o, "{}", l.trim_end());
        }
    }
    o
}
