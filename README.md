# pqsniff

[![crates.io](https://img.shields.io/crates/v/pqsniff.svg)](https://crates.io/crates/pqsniff)
[![ci](https://github.com/xydac/pqsniff/actions/workflows/ci.yml/badge.svg)](https://github.com/xydac/pqsniff/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**See which TLS, QUIC and SSH connections on your network use post-quantum key exchange.**

`pqsniff` is a small passive handshake logger for Linux routers (OpenWrt included) and any
Linux box that can see your traffic. It reads the parts of every TLS and QUIC handshake that
are still sent in the clear and writes one JSON line per connection: which key-exchange groups
the device offered, which one the server picked, and whether that connection is protected by
a post-quantum hybrid like `X25519MLKEM768`. SSH gets the same treatment: from the two
cleartext KEXINIT messages it works out the key exchange both sides settled on, such as
`mlkem768x25519-sha256`.

One static binary, about 490 KB, no libpcap, no tcpdump. On a home router it used **0.15% of
one CPU core and about 0.5 MB of memory**.

![pqsniff on a home router: share of post-quantum connections, and the live view](https://raw.githubusercontent.com/xydac/pqsniff/main/docs/pqsniff.png)

Each connection is one JSON line:

```json
{
  "t": 1796354566.106,
  "proto": "quic",
  "mac": "02:00:00:00:00:0a",
  "client": "192.0.2.10",
  "server": "198.51.100.20",
  "port": 443,
  "sni": "www.example.com",
  "ja4": "q13d0311h3_55b375c5d22e_f2a83c8e78ae",
  "offered": ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1", "secp521r1"],
  "key_share": ["X25519MLKEM768", "x25519"],
  "client_pq": true,
  "alpn": ["h3"],
  "tls": "1.3",
  "cipher": "0x1302",
  "chosen": "X25519MLKEM768",
  "pq": true,
  "risks": []
}
```

(Pretty-printed here; the real output is one object per line.)

An SSH connection looks like this (`chosen` and `pq` mean the same as for TLS):

```json
{
  "t": 1797146368.949,
  "proto": "ssh",
  "mac": "02:00:00:00:00:0a",
  "client": "192.0.2.10",
  "server": "198.51.100.20",
  "port": 22,
  "client_banner": "SSH-2.0-OpenSSH_10.5",
  "server_banner": "SSH-2.0-OpenSSH_10.2",
  "hassh_server": "6265f9aee49a3276c8e013e4a4d43eb5",
  "offered": ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ecdh-sha2-nistp256"],
  "client_pq": true,
  "server_pq": true,
  "chosen": "mlkem768x25519-sha256",
  "pq": true,
  "host_key": "ssh-ed25519",
  "cipher": "chacha20-poly1305@openssh.com",
  "strict_kex": true,
  "risks": []
}
```

## Why

"Harvest now, decrypt later" means today's recorded traffic matters once large quantum
computers exist. Browsers, Apple and Google platforms, and big CDNs already negotiate hybrid
ML-KEM key exchange, but older stacks, IoT gadgets and plenty of servers don't. Server scanners
tell you what a site *supports*. `pqsniff` tells you what your devices *actually negotiated*,
connection by connection, including QUIC/HTTP/3, which is often a large share of home traffic
and invisible to most flow tools.

## What it reports

| Field | Meaning |
|---|---|
| `proto` | `tcp` or `quic` (TLS); `ssh` (fields below) |
| `client`, `server`, `port`, `mac` | endpoints; `mac` is the client's Ethernet address |
| `sni`, `alpn`, `ech` | hostname asked for, application protocols, Encrypted Client Hello used |
| `ja4` | [JA4](https://github.com/FoxIO-LLC/ja4) client fingerprint |
| `offered` | groups the client supports, in its order of preference (GREASE removed) |
| `key_share` | groups it actually sent keys for |
| `client_pq` | the client offered a post-quantum group |
| `chosen` | group the server picked (`null`: RSA key exchange or resumed TLS 1.2 session) |
| `pq` | **this connection uses post-quantum key exchange** |
| `tls`, `cipher` | negotiated version and cipher suite |
| `hrr` | the server asked the client to retry with a different group (HelloRetryRequest) |
| `issuer_dn`, `subject_dn`, `server_cn`, `fingerprint`, `not_before`, `not_after` | server certificate (TLS 1.2 and older only; TLS 1.3 encrypts it) |
| `risks` | numbered like nDPI/netifyd: 29 certificate expires within 30 days, 30 expired, 31 hostname mismatch, 32 validity over 398 days, 35 no SNI, 36 TLS older than 1.2, 37 self-signed, 41 weak cipher (no forward secrecy, RC4, 3DES) |
| `server_hello: false` | the server never answered |

Post-quantum groups recognised: `X25519MLKEM768` (0x11EC), `SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`, pure `MLKEM512/768/1024`, and the pre-standard `X25519Kyber768Draft00`
(0x6399, still seen on older stacks; named separately).

For SSH (`proto: "ssh"`), on any port:

| Field | Meaning |
|---|---|
| `client`, `server`, `port`, `mac` | as above; who is the client comes from the KEXINIT (`ext-info-c`, `kex-strict-c-…`), else port 22, else the lower port is the server |
| `client_banner`, `server_banner` | the version lines, e.g. `SSH-2.0-OpenSSH_10.5` |
| `offered` | key exchanges the client supports, in its order of preference (extension markers removed) |
| `client_pq`, `server_pq` | the client / the server offers a post-quantum key exchange |
| `chosen`, `pq` | the key exchange both sides use (the first on the client's list that the server also lists); `null` if they have none in common |
| `host_key`, `cipher`, `hmac` | negotiated host key type, client-to-server cipher, and MAC (only for non-AEAD ciphers) |
| `strict_kex` | both sides use strict key exchange, the fix for the Terrapin attack |
| `hassh`, `hassh_server` | [HASSH](https://github.com/salesforce/hassh) fingerprints (left out when that side's KEXINIT was cut, see [Limits](#limits)) |
| `risks` | 25 client offers an obsolete cipher (arcfour, 3DES, Blowfish, CAST) or speaks SSH 1, 26 the same for the server |
| `client_kexinit` / `server_kexinit: false` | that side's KEXINIT was never seen |

Post-quantum SSH key exchanges recognised: `mlkem768x25519-sha256` (OpenSSH 9.9+, the default
since 10.0), `sntrup761x25519-sha512` (OpenSSH 8.5+, the default from 9.0), and any other
ML-KEM, NTRU Prime or Kyber hybrid.

## Install

### 1. Get the binary

**With Rust installed** (any Linux, or macOS for reading pcap files):

```sh
cargo install pqsniff
```

**Or a prebuilt static binary**, the easy route on routers and Raspberry Pis. Pick the build
for your CPU (`uname -m`):

| `uname -m` | file |
|---|---|
| `aarch64` | `pqsniff-aarch64-unknown-linux-musl` |
| `armv7l` | `pqsniff-armv7-unknown-linux-musleabihf` |
| `armv6l` (Raspberry Pi 1, Zero, Zero W) | `pqsniff-arm-unknown-linux-musleabihf` |
| `x86_64` | `pqsniff-x86_64-unknown-linux-musl` |
| `mips`, `mipsel` | build from source, see [Build](#build) |

```sh
T=aarch64-unknown-linux-musl
curl -LO https://github.com/xydac/pqsniff/releases/latest/download/pqsniff-$T
curl -LO https://github.com/xydac/pqsniff/releases/latest/download/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && chmod +x pqsniff-$T && mv pqsniff-$T pqsniff
```

They are static binaries: no libraries to install. Routers without `curl` or HTTPS tools:
download on your computer and copy it over (`scp -O pqsniff root@router:/usr/bin/`).

### 2. Pick the interface

Use the interface that carries your LAN traffic, usually the one holding your LAN address
(`ip -br addr`):

- a Linux box on a switch mirror (SPAN) port, or a Linux firewall: `eth0` (or `enp1s0`, …)
- **OpenWrt: `br-lan`**, the LAN bridge. There `eth0` is often the raw switch port, whose
  frames carry switch tags pqsniff can't read.

It has to sit where the traffic passes. A laptop on Wi-Fi only sees its own connections.
pqsniff puts the interface into promiscuous mode for its own socket (undone when it exits),
so a mirror port works without extra setup. On a router, which already sees what it forwards,
`--no-promisc` skips that (the OpenWrt service does).

### 3. Try it

Run it for a minute and watch the handshakes go by. The raw output is JSON; this one command
adds a small jq program that prints each connection as one colored line (needs `jq`:
`apt install jq`, or `opkg install jq` / `apk add jq` on OpenWrt, where you'd also use
`-i br-lan` and no `sudo`):

```sh
sudo ./pqsniff -i eth0 -s 60 | jq -r --unbuffered '
  def pad(n): tostring | if length < n then . + (" " * (n - length)) else .[:n-2] + "… " end;
  def c(x): "\u001b[" + x + "m";
  (if .pq then c("1;30;42") + " PQ " else c("1;30;43") + " -- " end) + c("0") + "  "
  + (if .proto == "quic" then c("36") elif .proto == "ssh" then c("35") else c("90") end) + (.proto | pad(5)) + c("0")
  + (.client | pad(15)) + ((.sni // .server) | pad(30))
  + (if .pq then c("32") else c("33") end) + ((.chosen // "-") | pad(15)) + c("0")
  + (if .hrr then c("90") + " hrr" + c("0") else "" end)
  + (if (.risks | index(30)) then c("31") + " cert expired" + c("0")
     elif (.risks | index(29)) then c("31") + " cert expiring" + c("0")
     elif .tls == "1.2" then c("31") + " TLS 1.2" + c("0")
     else "" end)'
```

Open a few websites on another device. Within seconds you should see something like:

```
 PQ   quic 192.0.2.15     www.example.com               X25519MLKEM768
 PQ   tcp  192.0.2.15     api.example.com               X25519MLKEM768
 --   tcp  192.0.2.12     mail.example.org              secp384r1       hrr
 PQ   quic 192.0.2.23     video.example.net             X25519MLKEM768
 --   tcp  192.0.2.31     cloud.camera.example          secp256r1       cert expiring
 --   tcp  192.0.2.40     telemetry.example.net         x25519
 --   tcp  192.0.2.44     plug.iot.example              secp256r1       TLS 1.2
```

Green `PQ` = post-quantum key exchange, amber `--` = not; the notes flag a retry (`hrr`), a bad
certificate or TLS 1.2. Nothing at all means the wrong interface, or this machine doesn't see
the traffic. Without jq, drop the pipe and you get the JSON lines.

**Just SSH?** This one shows only SSH connections, with the server's software and why a
connection isn't post-quantum:

```sh
sudo ./pqsniff -i eth0 -s 60 | jq -r --unbuffered '
  select(.proto == "ssh")
  | def pad(n): tostring | if length < n then . + (" " * (n - length)) else .[:n-2] + "… " end;
    def c(x): "\u001b[" + x + "m";
  (if .pq then c("1;30;42") + " PQ " else c("1;30;43") + " -- " end) + c("0") + "  "
  + (.client | pad(15)) + ("\(.server):\(.port)" | pad(22))
  + (if .pq then c("32") else c("33") end) + ((.chosen // "-") | pad(24)) + c("0")
  + ((.server_banner // "?" | sub("^SSH-[^-]*-"; "")) | pad(18))
  + (if .server_kexinit == false then c("90") + " no answer" + c("0")
     elif (.pq | not) and .client_pq and (.server_pq | not) then c("33") + " server has no PQ" + c("0")
     elif (.pq | not) and .server_pq and (.client_pq | not) then c("33") + " client has no PQ" + c("0")
     else "" end)
  + (if .strict_kex == false then c("31") + " no strict-kex" + c("0") else "" end)
  + (if (.risks | length) > 0 then c("31") + " old cipher" + c("0") else "" end)'
```

Then `ssh` somewhere from a device on the network:

```
 PQ   192.0.2.15     140.82.112.4:22       mlkem768x25519-sha256   9f29bbba
 --   192.0.2.12     198.51.100.7:22       curve25519-sha256       OpenSSH_7.4        server has no PQ no strict-kex old cipher
 --   192.0.2.31     192.0.2.5:2222        curve25519-sha256       dropbear_2025.88   client has no PQ
 --   192.0.2.40     203.0.113.9:22        -                       ?                  no answer
```

"server has no PQ" means the client offered post-quantum but the server doesn't support it,
usually OpenSSH older than 8.5. "client has no PQ" is the reverse, e.g. an old PuTTY. "no
strict-kex" means no Terrapin fix on one side, and "old cipher" is risk 25/26. If the screen
stays empty, check the client really goes through this machine (see [Limits](#limits) for SSH
inside the LAN).

Happy with what you see? Then make it permanent:

### 4. Keep it running

**OpenWrt** (procd; hourly files in `/tmp/pqsniff`, i.e. RAM, nothing written to flash):

```sh
scp -O pqsniff root@192.168.1.1:/usr/bin/pqsniff
scp -O contrib/openwrt/pqsniff.init root@192.168.1.1:/etc/init.d/pqsniff
scp -O contrib/openwrt/cleanup.sh root@192.168.1.1:/usr/bin/pqsniff-cleanup.sh
ssh root@192.168.1.1 '
  chmod +x /usr/bin/pqsniff /usr/bin/pqsniff-cleanup.sh /etc/init.d/pqsniff
  echo "7 * * * * /usr/bin/pqsniff-cleanup.sh" >> /etc/crontabs/root && /etc/init.d/cron restart
  /etc/init.d/pqsniff enable && /etc/init.d/pqsniff start'
```

The init script watches `br-lan`; change `IFACE` at its top for anything else.
A firmware upgrade wipes `/usr/bin` and `/etc/init.d`, so repeat this after upgrading.

**systemd** (runs as an unprivileged user with only `CAP_NET_RAW`; files in `/var/log/pqsniff`):

```sh
sudo install -m 755 pqsniff /usr/local/bin/
sudo install -m 644 contrib/systemd/pqsniff.service /etc/systemd/system/
sudo sed -i 's/-i eth0/-i YOUR_INTERFACE/' /etc/systemd/system/pqsniff.service   # if not eth0
sudo systemctl daemon-reload && sudo systemctl enable --now pqsniff
```

**Raspberry Pi** (Raspberry Pi OS uses systemd, so it's the steps above with the right binary):

| Pi and OS | `uname -m` | file |
|---|---|---|
| Pi 3, 4, 5, Zero 2 W with 64-bit Raspberry Pi OS | `aarch64` | `pqsniff-aarch64-unknown-linux-musl` |
| Pi 2, 3, 4 with 32-bit Raspberry Pi OS | `armv7l` | `pqsniff-armv7-unknown-linux-musleabihf` |
| Pi 1, Zero, Zero W | `armv6l` | `pqsniff-arm-unknown-linux-musleabihf` |

A Pi only sees your traffic in one of these setups:

- **The Pi is your router or Wi-Fi access point** (hostapd, a travel-router build): watch its LAN
  bridge or Wi-Fi interface, e.g. `br0` or `wlan0`.
- **The Pi is on a switch mirror port**: on a managed switch, mirror the port that goes to your
  router onto the Pi's port and watch `eth0`. If the switch won't let the Pi use a mirrored port
  for its own traffic, add a USB Ethernet adapter for the mirror and watch that one (`eth1`).
- A Pi that only runs Pi-hole sees DNS, not TLS, so pqsniff has nothing to read there unless the
  Pi is also the router.

```sh
uname -m                                   # pick the file from the table
T=aarch64-unknown-linux-musl
curl -LO https://github.com/xydac/pqsniff/releases/latest/download/pqsniff-$T
curl -LO https://github.com/xydac/pqsniff/releases/latest/download/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && chmod +x pqsniff-$T && mv pqsniff-$T pqsniff
sudo ./pqsniff -i eth0 -s 30               # browse on another device; lines should appear
sudo install -m 755 pqsniff /usr/local/bin/
curl -LO https://raw.githubusercontent.com/xydac/pqsniff/main/contrib/systemd/pqsniff.service
sudo install -m 644 pqsniff.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now pqsniff
```

Even a Pi Zero keeps up: only handshake packets reach pqsniff, not the traffic itself.

**Offline**, on any OS, from a capture file:

```sh
pqsniff -r capture.pcap > handshakes.jsonl
```

Classic pcap with Ethernet framing (`tcpdump -w` writes it). Wireshark's pcapng:
`editcap -F pcap in.pcapng out.pcap` first.

### Options

```
-i, --interface <name>   interface to watch (Linux, root or CAP_NET_RAW)
-r, --read <file>        read a pcap file instead
-o, --output <file>      append JSON lines to <file> (default: standard output)
-d, --dir <dir>          write <dir>/tls-YYYYmmdd-HH.jsonl, one file per local hour (TZ from the environment; SSH lines too)
-s, --seconds <n>        stop after <n> seconds
-P, --no-promisc         leave promiscuous mode off (routers)
-v, --verbose            packet and handshake counters on stderr every minute
```

## Questions jq can answer

The output is plain JSON lines, so [jq](https://jqlang.github.io/jq/) does the rest (it's
`opkg install jq` / `apk add jq` on OpenWrt). Point `L` at your logs, e.g.
`L=/tmp/pqsniff/*.jsonl` on OpenWrt or `L=/var/log/pqsniff/*.jsonl` with systemd.

**How much of my traffic is post-quantum?**

```sh
jq -s 'map(select(.tls)) | {connections: length, post_quantum: (map(select(.pq)) | length)}
       | .percent = (100 * .post_quantum / .connections | round)' $L
```
```json
{
  "connections": 855,
  "post_quantum": 667,
  "percent": 78
}
```

**HTTP/3 or plain TCP?**

```sh
jq -rs 'map(select(.tls)) | group_by(.proto)[]
        | "\(.[0].proto)\t\(length) connections\t\(100 * (map(select(.pq)) | length) / length | round)% post-quantum"' $L
```
```
quic	367 connections	95% post-quantum
tcp	488 connections	65% post-quantum
```

**Which devices are behind?** (connections, % post-quantum, whether it ever offers it)

```sh
jq -rs 'group_by(.mac)[] | [length, (100 * (map(select(.pq)) | length) / length | round | tostring + "%"),
        (if any(.[]; .client_pq) then "offers PQ" else "never offers PQ" end), .[0].client, .[0].mac] | @tsv' $L | sort -rn
```
```
389	82%	offers PQ	192.0.2.15	02:00:00:00:00:15
50	42%	offers PQ	192.0.2.12	02:00:00:00:00:12
12	0%	never offers PQ	192.0.2.31	02:00:00:00:00:31
```

**Which servers turn down a post-quantum offer?**

```sh
jq -r 'select(.client_pq and .tls == "1.3" and (.pq | not)) | "\(.sni // .server)\t\(.chosen)"' $L | sort | uniq -c | sort -rn
```
```
   3 mail.example.com	secp384r1
   2 telemetry.example.net	x25519
```

**What gets negotiated?**

```sh
jq -r '.chosen // "none"' $L | sort | uniq -c | sort -rn
```
```
 667 X25519MLKEM768
 151 x25519
  18 secp256r1
  10 secp384r1
   8 none
```

**Any certificate problems?** (TLS 1.2 and older only)

```sh
jq -r 'select(.risks | any(. == 29 or . == 30 or . == 31 or . == 32 or . == 37))
       | [(.sni // .server), (.risks | map({"29":"expiring","30":"expired","31":"wrong-host","32":"too-long","37":"self-signed"}[tostring] // empty) | join(",")), .issuer_dn] | @tsv' $L | sort -u
```
```
198.51.100.9	expiring,wrong-host	C=CN, O=Example CA Limited, CN=Example RSA OV SSL CA 2
```
(That one is a real pattern: a security camera calling its vendor's cloud by bare IP.)

**Old TLS or weak ciphers?**

```sh
jq -r 'select(.risks | any(. == 36 or . == 41)) | [.client, (.sni // .server), .tls, .cipher] | @tsv' $L | sort | uniq -c
```

**Which SSH connections aren't post-quantum, and why?**

```sh
jq -r 'select(.proto == "ssh" and (.pq | not))
       | [.client, .server, .port, .chosen, (if .client_pq then "client offers PQ" else "client has no PQ" end),
          (if .server_pq then "server offers PQ" else "server has no PQ" end), .server_banner] | @tsv' $L | sort | uniq -c
```

**SSH without the Terrapin fix:** `jq -r 'select(.strict_kex == false) | [.client, .server, .server_banner] | @tsv' $L | sort -u`

**Watch live:** the jq program from [Try it](#3-try-it) works on stored logs too: put the log
files after it in place of the pipe.

## Build

```sh
cargo test
cargo build --release --target aarch64-unknown-linux-musl     # also armv7-/arm-unknown-linux-musleabihf, x86_64-unknown-linux-musl
```

Static musl binaries link with the bundled `rust-lld` (`.cargo/config.toml`), so no cross C
toolchain is needed: `rustup target add <target>` is enough. MIPS routers: Rust's MIPS targets
are tier 3, so build with nightly and `-Zbuild-std`.

## How it works

- **Capture**: a Linux `AF_PACKET` socket with a classic BPF filter in the kernel. It passes TCP on
  common TLS ports (443, 853, 993, 995, 465, 5223, 8443, 8883, 9443, 4433, 10443, 5061, 6443), the
  first segment of a TLS handshake on any other port, the SSH banner and the cleartext SSH
  KEXINIT on any port (IPv4 and IPv6), and only QUIC *long-header* packets on UDP 443. Video
  streams, `scp` transfers and other bulk data never reach userspace. The filter is generated by
  `contrib/gen-filter.sh`.
- **TCP**: each direction is reassembled from the first handshake record (a post-quantum
  ClientHello is about 1.8 KB, so it spans two segments). The record layer is stripped; parsing
  stops at the first encrypted record.
- **QUIC**: Initial packets are protected with keys derived from the client's first connection
  ID and a public salt ([RFC 9001 §5.2](https://www.rfc-editor.org/rfc/rfc9001#section-5.2)), so
  they can be decrypted by anyone on the path. `pqsniff` removes header protection, decrypts with
  AES-128-GCM and reassembles CRYPTO frames by offset (browsers deliberately send them out of
  order). QUIC v1 and v2; Retry handled.
- **Hellos**: from the ClientHello: SNI, supported groups, key shares, versions, ALPN, ECH,
  cipher and extension lists for JA4. From the ServerHello: the selected group (TLS 1.3
  `key_share`), version, cipher, HelloRetryRequest. On TLS 1.2 and older also the certificate and
  the ECDHE curve from ServerKeyExchange. Certificates are parsed by a small DER reader; there is
  no signature or chain validation, only what was on the wire.
- **SSH**: each side's banner and KEXINIT are read from the start of the connection. The key
  exchange, host key, cipher and MAC are worked out as both ends do (RFC 4253 §7.1: the first
  algorithm on the client's list that the server also supports). The filter does not keep
  state, so a KEXINIT longer than one segment arrives cut short; the key-exchange list comes
  first, so the result is still known, and lists that didn't arrive whole are left out.
- **Then it forgets**: once the ServerHello (and on TLS 1.2 the certificate) is read, the
  connection's buffers are dropped. Nothing past the handshake is stored or written.

## Checked against

- **Unit and end-to-end tests** (`cargo test`): the QUIC Initial key vectors from
  [RFC 9001 Appendix A](https://www.rfc-editor.org/rfc/rfc9001#appendix-A), a JA4 known answer,
  X.509 parsing with a fixed test certificate, and synthetic packets run through the sniffer: a
  post-quantum ClientHello split across two segments, a HelloRetryRequest, a TLS 1.2 certificate
  that is expired, self-signed and for the wrong host, and an encrypted QUIC Initial with
  out-of-order CRYPTO frames.
- **Live, on an OpenWrt-based router**, against OpenSSL 3.6's own reports: `-groups X25519MLKEM768:X25519`
  → `X25519MLKEM768`; `-groups X25519` → `x25519`; `-groups X25519:X25519MLKEM768` →
  `hrr: true`, then `X25519MLKEM768`. Phones and browsers over HTTP/3 → `X25519MLKEM768`.
- **Certificates** against [badssl.com](https://badssl.com): `expired` → 30; `self-signed` → 32, 37;
  `wrong.host` → 31 (OpenSSL's `s_client` says "verify ok" there, because it doesn't check hostnames
  unless asked).
- **JA4** matched netifyd's on the same connections, apart from netifyd writing the ALPN part as
  the first two characters (`ht` for `http/1.1`) where the spec takes the first and last (`h1`).

- **SSH** against OpenSSH 10.5 talking to GitHub, recorded through a relay and replayed with
  and without the kernel filter, over IPv4 and IPv6: `mlkem768x25519-sha256`, `ssh-ed25519`,
  `chacha20-poly1305@openssh.com`, as `ssh -v` reported. The tests also cover a classical
  server with an obsolete cipher, a client that never got an answer, port 2222, and a cut KEXINIT.

## Limits

- Live capture is Linux only. It reads Ethernet interfaces (with one optional VLAN tag), not
  VPN or PPP ones.
- Routers with hardware flow offload normally still pass the first packets of a connection to
  the CPU, so handshakes are seen, but this depends on the chip.
- Certificates are only visible on TLS 1.2 and older, and only on the listed ports (elsewhere
  only the first segment passes the filter).
- QUIC over IPv6 is handled but less tested than IPv4. pcapng and Linux "any"-interface captures
  aren't read directly.
- SSH: the filter only passes segments that *start* a KEXINIT. A modern OpenSSH client's
  KEXINIT is about 1.7 KB, so its second segment is dropped and the client's `hassh` is
  usually missing; the key exchange is still known. Only the first key exchange is seen
  (rekeys are encrypted), and SSH inside a VPN or a TLS tunnel isn't visible as SSH. Between
  two devices inside the LAN it only sees SSH whose packets pass through the machine it runs
  on: on a router usually wired ↔ Wi-Fi and between subnets/VLANs, but not between two ports
  of the router's switch chip or two Wi-Fi clients on the same radio. To cover those, run it
  on the SSH servers themselves.
- TLS 1.0 and weak-cipher flags are covered by tests but were not seen live (public test servers
  refuse modern clients).

## Privacy

This records which sites every device on the network connects to, and when. That's the point,
and it's also a surveillance tool. Run it only on networks you own or administer, keep the logs
local and short-lived, and tell the people who use the network.

## Citing

If you use pqsniff in research or reporting, please cite it. GitHub's "Cite this repository"
button (from `CITATION.cff`) gives APA and BibTeX; the BibTeX is:

```bibtex
@software{seth_pqsniff_2026,
  author  = {Seth, Deepak},
  title   = {pqsniff: passive post-quantum TLS and QUIC handshake logger},
  year    = {2026},
  version = {0.1.1},
  license = {MIT},
  url     = {https://github.com/xydac/pqsniff}
}
```

## License

MIT
