//! A full-screen terminal view, without a TUI library: raw keyboard input through termios,
//! drawing with ANSI escape codes. Used for the live dashboard (`--tui`) and `--report`.

use crate::view::{self, paint, Filter, Rec, Stats, BOLD, GRAY, TABS};
use std::collections::VecDeque;
use std::io::Write;

/// Records kept for the dashboard; older ones are dropped (and counted).
const KEEP: usize = 100_000;

pub fn is_tty(fd: i32) -> bool {
    unsafe { libc::isatty(fd) == 1 }
}
pub fn color_ok() -> bool {
    std::env::var_os("NO_COLOR").is_none() && std::env::var("TERM").map_or(true, |t| t != "dumb")
}

/// Raw mode + alternate screen while alive; restored on drop.
struct Term {
    orig: libc::termios,
}
impl Term {
    fn enter() -> Option<Term> {
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 {
                return None;
            }
            let orig = t;
            t.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG | libc::IEXTEN);
            t.c_iflag &= !(libc::IXON | libc::ICRNL);
            t.c_cc[libc::VMIN] = 1;
            t.c_cc[libc::VTIME] = 0;
            libc::tcsetattr(0, libc::TCSANOW, &t);
            print!("\x1b[?1049h\x1b[?25l");
            let _ = std::io::stdout().flush();
            Some(Term { orig })
        }
    }
}
impl Drop for Term {
    fn drop(&mut self) {
        print!("\x1b[?25h\x1b[?1049l");
        let _ = std::io::stdout().flush();
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.orig);
        }
    }
}

fn size() -> (usize, usize) {
    unsafe {
        let mut w: libc::winsize = std::mem::zeroed();
        if libc::ioctl(1, libc::TIOCGWINSZ, &mut w) == 0 && w.ws_col > 0 && w.ws_row > 0 {
            (w.ws_col as usize, w.ws_row as usize)
        } else {
            (80, 24)
        }
    }
}

#[derive(PartialEq, Debug)]
enum Key {
    Ch(char),
    Up,
    Down,
    Left,
    Right,
    PgUp,
    PgDn,
    Home,
    End,
    Enter,
    Esc,
    Back,
    Tab,
    BackTab,
    Quit, // Ctrl-C
    None,
}

/// Wait up to `ms` (-1: forever) for a key.
fn key(ms: i32) -> Key {
    let mut p = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
    if unsafe { libc::poll(&mut p, 1, ms) } <= 0 {
        return Key::None;
    }
    let mut b = [0u8; 16];
    let n = unsafe { libc::read(0, b.as_mut_ptr() as *mut libc::c_void, b.len()) };
    if n <= 0 {
        return Key::Quit; // stdin closed
    }
    let b = &b[..n as usize];
    match b {
        [0x1b] => Key::Esc,
        [0x1b, b'[', b'A', ..] | [0x1b, b'O', b'A', ..] => Key::Up,
        [0x1b, b'[', b'B', ..] | [0x1b, b'O', b'B', ..] => Key::Down,
        [0x1b, b'[', b'C', ..] | [0x1b, b'O', b'C', ..] => Key::Right,
        [0x1b, b'[', b'D', ..] | [0x1b, b'O', b'D', ..] => Key::Left,
        [0x1b, b'[', b'5', b'~', ..] => Key::PgUp,
        [0x1b, b'[', b'6', b'~', ..] => Key::PgDn,
        [0x1b, b'[', b'H', ..] | [0x1b, b'[', b'1', b'~', ..] => Key::Home,
        [0x1b, b'[', b'F', ..] | [0x1b, b'[', b'4', b'~', ..] => Key::End,
        [0x1b, b'[', b'Z', ..] => Key::BackTab,
        [0x1b, ..] => Key::None,
        [b'\r', ..] | [b'\n', ..] => Key::Enter,
        [0x7f, ..] | [8, ..] => Key::Back,
        [b'\t', ..] => Key::Tab,
        [3, ..] => Key::Quit,
        _ => std::str::from_utf8(b).ok().and_then(|s| s.chars().next()).map_or(Key::None, Key::Ch),
    }
}

pub struct Ui {
    recs: VecDeque<Rec>,
    dropped: usize,
    filter_text: String,
    filter: Filter,
    editing: bool,
    tab: usize,
    scroll: [usize; 6],
    title: String,
    pub status: String, // live: packet counters
    pub quit: bool,
    color: bool,
    term: Option<Term>,
    // cache, rebuilt when the records or the filter change
    version: u64,
    cached: u64,
    shown: Vec<usize>,
    stats: Stats,
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")), allow(dead_code))]
    last_draw: f64,
    dirty: bool,
}

impl Ui {
    pub fn new(title: String, filter: &str) -> Ui {
        Ui {
            recs: VecDeque::new(),
            dropped: 0,
            filter_text: filter.to_string(),
            filter: Filter::new(filter),
            editing: false,
            tab: 0,
            scroll: [0; 6],
            title,
            status: String::new(),
            quit: false,
            color: color_ok(),
            term: None,
            version: 1,
            cached: 0,
            shown: vec![],
            stats: Stats::default(),
            last_draw: 0.0,
            dirty: true,
        }
    }
    pub fn start_on(&mut self, tab: usize) {
        self.tab = tab;
    }
    pub fn push(&mut self, r: Rec) {
        if self.recs.len() >= KEEP {
            self.recs.pop_front();
            self.dropped += 1;
        }
        self.recs.push_back(r);
        self.version += 1;
        self.dirty = true;
    }

    fn refresh(&mut self) {
        if self.cached == self.version {
            return;
        }
        let f = &self.filter;
        self.shown = self.recs.iter().enumerate().filter(|(_, r)| f.matches(r)).map(|(i, _)| i).collect();
        self.stats = Stats::new(&self.shown.iter().map(|&i| &self.recs[i]).collect::<Vec<_>>());
        self.cached = self.version;
    }

    fn draw(&mut self) {
        self.refresh();
        let (w, h) = size();
        let c = self.color;
        let mut o = String::from("\x1b[H");
        let mut put = |l: String| {
            o.push_str(&view::fit(&l, w));
            o.push_str("\x1b[K\r\n");
        };
        // header
        let n = self.recs.len() + self.dropped;
        let count = if self.filter.is_empty() {
            format!("{} connections", n)
        } else {
            format!("{} of {} connections match", self.shown.len(), n)
        };
        put(format!(" {}  {}   {}   {}", paint("pqsniff", "1;32", c), self.title, count, paint(&self.status, GRAY, c)));
        let mut tabs = String::from(" ");
        for (i, t) in TABS.iter().enumerate() {
            let label = format!(" {} {} ", i + 1, t);
            tabs.push_str(&if i == self.tab { paint(&label, "1;7", c) } else { label });
            tabs.push(' ');
        }
        put(tabs);
        put(paint(&"─".repeat(w), GRAY, c));
        // body
        let rows = h.saturating_sub(4);
        let body: Vec<String> = if self.tab == 0 {
            let total = self.shown.len();
            let top = self.scroll[0].min(total.saturating_sub(1));
            self.scroll[0] = top;
            (0..rows).filter_map(|i| total.checked_sub(1 + top + i)).map(|k| format!(" {}", view::line(&self.recs[self.shown[k]], c))).collect()
        } else {
            let all = view::tab(&self.stats, self.tab, c);
            let top = self.scroll[self.tab].min(all.len().saturating_sub(1));
            self.scroll[self.tab] = top;
            let head = if self.tab >= 2 { 1 } else { 0 }; // keep the column header on screen
            let mut v: Vec<String> = all.iter().take(head).cloned().collect();
            v.extend(all.into_iter().skip(head + top).take(rows - head));
            v
        };
        let used = body.len();
        for l in body {
            put(l);
        }
        for _ in used..rows {
            put(String::new());
        }
        // footer
        let foot = if self.editing {
            format!(" {} {}█   {}", paint("filter:", "1;33", c), self.filter_text, paint("Enter keep · Esc clear · e.g. ssh !pq · tls risk · 192.168.1.23", GRAY, c))
        } else {
            let f = if self.filter.is_empty() { String::new() } else { format!("{} {}   ", paint("filter:", "1;33", c), self.filter_text) };
            format!(" {}{}", f, paint("/ filter   1-6 ←→ tabs   ↑↓ PgUp PgDn scroll   q quit", GRAY, c))
        };
        o.push_str(&view::fit(&foot, w));
        o.push_str("\x1b[K");
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(o.as_bytes());
        let _ = out.flush();
        self.dirty = false;
    }

    /// Handle one key; true = quit.
    fn handle(&mut self, k: Key) -> bool {
        let page = size().1.saturating_sub(6).max(1);
        if self.editing {
            match k {
                Key::Enter => self.editing = false,
                Key::Esc => {
                    self.editing = false;
                    self.filter_text.clear();
                }
                Key::Back => {
                    self.filter_text.pop();
                }
                Key::Ch(ch) if !ch.is_control() => self.filter_text.push(ch),
                Key::Quit => return true,
                _ => return false,
            }
            self.filter = Filter::new(&self.filter_text);
            self.version += 1;
            self.scroll = [0; 6];
            self.dirty = true;
            return false;
        }
        let s = &mut self.scroll[self.tab];
        match k {
            Key::Ch('q') | Key::Ch('Q') | Key::Quit => return true,
            Key::Ch('/') => self.editing = true,
            Key::Esc => {
                self.filter_text.clear();
                self.filter = Filter::new("");
                self.version += 1;
            }
            Key::Ch(d @ '1'..='6') => self.tab = d as usize - '1' as usize,
            Key::Right | Key::Tab | Key::Ch('l') => self.tab = (self.tab + 1) % TABS.len(),
            Key::Left | Key::BackTab | Key::Ch('h') => self.tab = (self.tab + TABS.len() - 1) % TABS.len(),
            Key::Down | Key::Ch('j') => *s += 1,
            Key::Up | Key::Ch('k') => *s = s.saturating_sub(1),
            Key::PgDn | Key::Ch(' ') => *s += page,
            Key::PgUp => *s = s.saturating_sub(page),
            Key::Home | Key::Ch('g') => *s = 0,
            Key::End | Key::Ch('G') => *s = usize::MAX / 2,
            Key::None => return false,
            _ => {}
        }
        self.dirty = true;
        false
    }

    /// Live mode: called often from the capture loop. Reads keys without blocking and redraws
    /// a few times a second. Returns true when the user quits.
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")), allow(dead_code))]
    pub fn tick(&mut self, now: f64) -> bool {
        if self.term.is_none() {
            self.term = Term::enter();
            self.dirty = true;
        }
        loop {
            match key(0) {
                Key::None => break,
                k => {
                    if self.handle(k) {
                        self.quit = true;
                        self.term = None;
                        return true;
                    }
                }
            }
        }
        if self.dirty && now - self.last_draw >= 0.25 {
            self.last_draw = now;
            self.draw();
        }
        false
    }

    /// Interactive until the user quits (report mode, or after a capture file is read).
    pub fn run(&mut self) {
        if self.term.is_none() {
            self.term = Term::enter();
        }
        let mut last = (0, 0);
        loop {
            if self.dirty || size() != last {
                last = size();
                self.draw();
            }
            match key(500) {
                Key::None => {}
                k => {
                    if self.handle(k) {
                        break;
                    }
                }
            }
        }
        self.term = None;
    }

    pub fn records(&self) -> Vec<Rec> {
        let f = &self.filter;
        self.recs.iter().filter(|r| f.matches(r)).cloned().collect()
    }
}

/// Colored header for plain-text live lines (non-TUI), printed once.
pub fn legend(color: bool) -> String {
    use crate::view::pad;
    // same columns as view::line: time 9, badge 4 + 1, proto 6, client 15, target 28, chosen 22
    let l = format!("{} PQ? proto {}{}{}notes", pad("time", 9), pad("client", 15), pad("to", 28), pad("chosen", 22));
    paint(&l, BOLD, color)
}
