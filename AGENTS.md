# Zephyr — Agent Development Guide

Zephyr is a standalone, 100% pure Rust userspace MS-SSTP VPN client with an embedded `smoltcp` TCP/IP stack and a dual local SOCKS5 + HTTP CONNECT proxy (`127.0.0.1:1095`), engineered for heavily censored networks.

---

## Non-Negotiable Invariants

1. **100% Pure Rust & Zero System C Dependencies**: Never introduce OpenSSL or system-linked C libraries. TLS uses `tokio-rustls` + `rustls` (`ring`, `tls12`) and HTTP fetching uses `ureq`. Every change must preserve cross-compilation across all 12 CI targets (Linux glibc/musl, macOS arm64/x86_64, Windows x86_64, Android NDK r26d arm64/armv7/x86_64).
2. **100% Userspace (Zero Root / Zero TUN)**: Never require `sudo`/root, create kernel `tun`/`tap` devices, or modify OS routing tables, DNS, or proxy settings.
3. **MS-SSTP & PPP Keepalive Compliance**: The inbound loop in `src/sstp.rs` MUST answer SSTP `ECHO_REQUEST` (msg `8`) with `ECHO_RESPONSE` (`9`) and PPP LCP `Echo-Request` (code `9`) with `Echo-Reply` (code `10`). Without these, SoftEther/VPNGate servers drop connections after 2–3 minutes.
4. **Censorship & DNS Poisoning Bypass**: Direct IP connections MUST still pass the DDNS hostname (`*.opengw.net`) as TLS SNI and the SSTP HTTP `Host:` header. Sinkhole IPs (`10.10.34.34`, `10.10.34.35`, `127.0.0.1`, `0.0.0.0`) must be rejected during reachability checks.
5. **Cross-Language Schema Parity**: `SSTPServer` in `src/models.rs` and the JSON emitted by `.github/scripts/sync_vpngate.py` MUST keep identical field names and types, because Tier 1 fetching deserializes the `data` branch's `servers.json` directly.
6. **Installer Portability**: `zephyr.sh` runs on Linux, macOS (BSD tools), and Android Termux. Honor `$TMPDIR` (never assume `/tmp` is writable) and `$PREFIX/bin` on Termux, and keep archive names synchronized with `.github/workflows/release.yml`.

---

## Repository Map

| Path | Role |
| :--- | :--- |
| `Cargo.toml` | Crate manifest (`zephyr`, Rust 2021, GPL-3.0-or-later, LTO + stripped release profile). |
| `src/main.rs` | Clap CLI (`list`/`ls`, `check`, `connect`/`c`, `disconnect`/`stop`, `status`/`info`), session lifecycle, stats ticker, `Ctrl+C` shutdown. |
| `src/models.rs` | `SSTPServer` data model (serde JSON schema) and `country_to_flag()`. |
| `src/fetcher.rs` | 4-tier server list fetcher (CDN `servers.json` -> CDN `mirrors.json` + mirror CSV -> official VPNGate CSV -> expired local cache), CSV/OpenVPN-TCP port parser, 4-hour cache next to executable, filter & sort. |
| `src/checker.rs` | Concurrent Tokio TCP reachability prober (direct IP + DDNS with DNS sinkhole filtering, or tunneled via `--upstream`). |
| `src/upstream.rs` | Pure-Rust upstream proxy dialer (`--upstream` / `-u`) supporting `socks5://`, `socks5h://` (RFC 1928/1929 auth), and `http://` CONNECT (Basic auth) with redacted logging. |
| `src/mschap.rs` | Pure-Rust MS-CHAPv2 (RFC 2759), CHAP-MD5 (RFC 1994), MPPE key derivation (RFC 3079), and MS-SSTP CryptoBinding CMK/CMAC schedule. |
| `src/sstp.rs` | Pure Rust MS-SSTP over TLS or plaintext HTTP (`--verify-cert`, `--ca-cert`, `--sni`, `--http-host`, `--no-tls`, or `NoCertVerifier` for self-signed certs), `SSTP_DUPLEX_POST` with `SSTPCORRELATIONID`, `CALL_CONNECT_REQUEST` retries, `ATTR_STATUS_INFO` decoding, full PPP state machine (LCP without Magic option for SoftEther 1-RTT savings / EAP-TLS `0xc227:13` with `--client-cert`+`--client-key` / EAP-MSCHAPv2 `0xc227:26` / CHAP-MSCHAPv2 `0xc223:81` / CHAP-MD5 `0xc223:05` / PAP `0xc023` / IPCP+static-IP+DNS / `Protocol-Reject` / LCP `Identification` ignore / dead-peer watchdog), coalesced 16 KB outbound writes & dual 10s SSTP+LCP Echo keepalives. |
| `src/stack.rs` | `smoltcp` 0.14 userspace IPv4 TCP+UDP stack over in-memory `QueueDevice` (configurable MTU <= 1400, 1 MB RX / 512 KB TX window-scaled buffers, RFC 1035 remote DNS-over-tunnel resolver + TTL cache, event-driven `Notify` wakeups + `poll_delay`, ephemeral ports 40000–65000). |
| `src/proxy.rs` | Dual local proxy listener (`127.0.0.1:1095`) detecting SOCKS5 (`0x05`) vs HTTP `CONNECT`, resolving hostnames 100% remotely via `UserspaceStackHandle::resolve_ipv4()`, piping streams to `UserspaceStackHandle`, tracking atomic `ProxyMetrics`. |
| `src/ui.rs` | ANSI terminal banner, server/reachability table, connection card, interactive selector, `format_bytes()`. |
| `zephyr.sh` | Cross-platform installer and CLI wrapper (Linux, macOS, Termux). |
| `.github/workflows/release.yml` | 12-target release matrix (desktop, Linux glibc/armv7/musl via `cross`, Android NDK r26d) + SHA-256 checksums + GitHub Release. |
| `.github/workflows/sync-data.yml` | Bi-hourly workflow syncing `servers.json` and `mirrors.json` to the orphan `data` branch. |
| `.github/scripts/sync_vpngate.py` | Python 3 stdlib scraper for VPNGate mirrors & CSV -> compact JSON. |
| `README.md`, `README.fa.md`, `Docs/` | Bilingual (English & Persian) documentation (`DOCS.{en,fa}.md`, `TERMUX.{en,fa}.md`). |

---

## Runtime Architecture & Data Flow

```text
Client App (SOCKS5 / HTTP CONNECT on 127.0.0.1:1095)
  -> proxy.rs   (protocol detect, target addr, ProxyMetrics)
  -> stack.rs   (UserspaceStackHandle::dial -> smoltcp TcpSocket -> QueueDevice IPv4 packets)
  -> sstp.rs    (PPP 0x0021 framing -> SSTP Data frames -> tokio-rustls TLS 1.2/1.3)
  -> Remote MS-SSTP Server (SoftEther / VPNGate)
```

Shutdown propagates via `tokio::sync::broadcast::Sender<()>` (`SstpSession::shutdown_tx`) across `sstp.rs`, `stack.rs`, `proxy.rs`, and `main.rs`.

---

## Development & Verification Commands

Run these checks before considering a change complete:

```bash
# Rust compilation, lints, formatting, and tests
cargo check
cargo clippy --all-targets
cargo test
cargo fmt --check

# Release build sanity check (when touching Cargo.toml, profiles, or hot paths)
cargo build --release

# Installer script syntax check (when editing zephyr.sh)
bash -n zephyr.sh

# Sync script syntax check (when editing .github/scripts/sync_vpngate.py)
python3 -m py_compile .github/scripts/sync_vpngate.py
```

---

## Conventions & Workflow Rules

- **Commits**: Follow the repository's Conventional Commits style (`feat:`, `fix(sstp):`, `fix(installer):`, `chore:`, `docs:`).
- **Branch Safety**: Never force-push `main`, and never push directly to the `data` branch (managed exclusively by `.github/workflows/sync-data.yml`).
- **Documentation Parity**: When changing CLI flags, subcommands, default ports, or release archive names, update both English and Persian docs (`README.md` / `README.fa.md`, `Docs/DOCS.en.md` / `Docs/DOCS.fa.md`, and `Docs/TERMUX.en.md` / `Docs/TERMUX.fa.md` if Termux behavior changes).
- **Project Skills**: Load the relevant skill in `.agents/skills/` before specialized work:
  - `sstp-stack-dev` for `src/sstp.rs`, `src/stack.rs`, `src/proxy.rs`, or `src/checker.rs`.
  - `release-and-installer` for `Cargo.toml` releases, `.github/workflows/release.yml`, or `zephyr.sh`.
  - `vpngate-data-sync` for `.github/scripts/sync_vpngate.py`, `.github/workflows/sync-data.yml`, `src/models.rs`, or `src/fetcher.rs`.

---

## Known Technical Debt & Gotchas

Be aware of these existing quirks when touching nearby code:

- **Ring provider deprecation note in `rustls` 0.23.49+**: `rustls::crypto::ring::default_provider()` is marked deprecated upstream for lacking post-quantum ML-KEM, and is intentionally retained with `#[allow(deprecated)]` in `src/sstp.rs` and `src/fetcher.rs` to keep cross-compilation free of `aws-lc-sys`/CMake/NASM across Android NDK and Linux musl.
