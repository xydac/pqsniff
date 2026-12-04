# Changelog

## 0.1.1 — 2026-12-03

- The interface is put into promiscuous mode for pqsniff's own socket, so a switch mirror
  port works (frames addressed to other machines were dropped by the NIC). Undone on exit.
  `--no-promisc` / `-P` skips it; the OpenWrt service uses it.
- armv6 build (`arm-unknown-linux-musleabihf`) for Raspberry Pi 1, Zero and Zero W.
- README: Raspberry Pi install, `cargo install`, citation (`CITATION.cff`).
- Published on crates.io.

## 0.1.0 — 2026-12-03

First release: TLS and QUIC handshake logging with offered / key-share / chosen groups and
post-quantum detection, QUIC Initial decryption, JA4, TLS 1.2 certificate checks and risk
flags, hourly output files, OpenWrt and systemd service files.
