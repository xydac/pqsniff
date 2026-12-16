
### Downloads

Linux builds are static, no dependencies. Pick by `uname -m`:

| `uname -m` | file |
|---|---|
| `aarch64` | `pqsniff-aarch64-unknown-linux-musl` |
| `armv7l` | `pqsniff-armv7-unknown-linux-musleabihf` |
| `armv6l` (Raspberry Pi 1, Zero, Zero W) | `pqsniff-arm-unknown-linux-musleabihf` |
| `x86_64` | `pqsniff-x86_64-unknown-linux-musl` |
| `amd64` on FreeBSD (OPNsense, pfSense) | `pqsniff-x86_64-unknown-freebsd` |
| `arm64` / `x86_64` on macOS | `pqsniff-aarch64-apple-darwin` / `pqsniff-x86_64-apple-darwin` |

```sh
T=aarch64-unknown-linux-musl
curl -LO https://github.com/xydac/pqsniff/releases/download/TAG/pqsniff-$T
curl -LO https://github.com/xydac/pqsniff/releases/download/TAG/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && chmod +x pqsniff-$T
sudo ./pqsniff-$T -i eth0 -s 30      # OpenWrt: -i br-lan --no-promisc
```

Or with Rust: `cargo install pqsniff`. Full install steps are in the [README](https://github.com/xydac/pqsniff#install).
