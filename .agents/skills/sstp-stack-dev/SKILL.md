---
name: sstp-stack-dev
description: >-
  Guides development, debugging, and testing of Zephyr's MS-SSTP protocol engine,
  smoltcp userspace TCP/IP stack, dual SOCKS5/HTTP proxy, and reachability prober.
  Use when modifying src/sstp.rs, src/stack.rs, src/proxy.rs, or src/checker.rs.
---

# Zephyr SSTP, smoltcp Stack & Proxy Development

Use this runbook whenever changing protocol framing, TLS/SNI handling, PPP negotiation, `smoltcp` packet pumping, or local proxy behavior.

## Protocol & Layer Contracts

### 1. Reachability & Censorship Bypass (`src/checker.rs`)
- Probe direct IPv4 (`server.ip:port`) and DDNS (`*.opengw.net:port`) per server.
- Reject known DNS sinkhole responses (`10.10.34.34`, `10.10.34.35`, `127.0.0.1`, `0.0.0.0`).
- Always preserve `sni` as the DDNS hostname even when `preferred_endpoint` falls back to the direct IPv4 address.

### 2. MS-SSTP & PPP State Machine (`src/sstp.rs`)
- **TLS**: Uses `tokio-rustls` + `rustls` (`ring`, `tls12`) with `NoCertVerifier` because VPNGate/SoftEther relays present self-signed certificates. Peer certificate DER is still extracted for MS-SSTP CryptoBinding.
- **Handshake sequence** (strict order):
  1. HTTP duplex request: `SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1` with `Host: <sni>` and `Content-Length: 18446744073709551615`, expecting HTTP `200`.
  2. `CALL_CONNECT_REQUEST` (`1`) with `ATTR_ENCAPSULATED_PROTOCOL = PPP (1)` -> read `CALL_CONNECT_ACK` (`2`), extract `ATTR_CRYPTO_BINDING_REQ` (`4`) 32-byte nonce and hash protocol (`2` = SHA-256, `1` = SHA-1).
  3. PPP LCP (`0xc021`): send `CONF_REQ` (MRU 1500), NAK non-PAP auth requests back to PAP (`0xc023`), ACK server's `CONF_REQ`.
  4. PPP PAP (`0xc023`): authenticate (`vpn` / `vpn` for VPNGate) and await `CONF_ACK`.
  5. SSTP `CALL_CONNECTED` (`4`) with `ATTR_CRYPTO_BINDING` (`3`) containing cert hash + HMAC Compound MAC derived from 32-byte zero HLAK (`"SSTP inner method derived CMK"`).
  6. PPP IPCP (`0x8021`): negotiate client `assigned_ip` via `CONF_REQ` -> `CONF_NAK` -> `CONF_REQ` -> `CONF_ACK`, and record `gateway_ip` from server `CONF_REQ`.
- **Keepalives (critical for stability)**:
  - Outbound task sends SSTP `ECHO_REQUEST` (`8`) every 15 seconds.
  - Inbound task MUST respond to SSTP `ECHO_REQUEST` (`8`) with `ECHO_RESPONSE` (`9`), and PPP LCP `Echo-Request` (code `9`) with `Echo-Reply` (code `10`, matching ID, zeroed client magic number, preserved trailing payload).
  - Handle SSTP `CALL_DISCONNECT` (`6`), `CALL_ABORT` (`5`), and LCP `Terminate-Request` (code `5` -> reply `Terminate-Ack` code `6`) by broadcasting on `shutdown_tx`.

### 3. Userspace TCP/IP Stack (`src/stack.rs`)
- `smoltcp` runs on `Medium::Ip` with `QueueDevice` (MTU `1400`) and a `/24` IPv4 interface plus default route to `gateway_ip`.
- Note `Cargo.toml` enables only `smoltcp` features `["std", "medium-ip", "proto-ipv4", "socket-tcp"]`. If adding UDP/DNS-over-tunnel support, explicitly enable `socket-udp` (and `proto-dns` if needed) and verify binary size and cross-target builds.
- Watch for channel backpressure (`try_send` on `to_client_tx`) and socket cleanup on `State::Closed` / `State::TimeWait` so sockets do not leak in `SocketSet`.

### 4. Dual Proxy (`src/proxy.rs`)
- Single TCP listener (`127.0.0.1:1095` by default) peeks the first byte: `0x05` routes to SOCKS5; anything else buffers up to `\r\n\r\n` (8 KB cap) and routes `CONNECT` (returning `501 Not Implemented` for plain HTTP).
- Keep `ProxyMetrics` (`bytes_sent`, `bytes_recv`, `active_conns`) updated accurately with `Ordering::Relaxed` for counters and `Ordering::SeqCst` for active connection count.
- Ensure `shutdown_rx` cleanly stops accepting connections and unbinds the port on `Ctrl+C` or tunnel drop.

## Validation Steps

1. Run static checks and tests:
   ```bash
   cargo check && cargo clippy --all-targets && cargo test && cargo fmt --check
   ```
2. Add or update unit tests for any pure packet/framing helpers touched (`encode_sstp_control`, `encode_sstp_data`, `encode_ppp`, `encode_ppp_control`, `crypto_binding`, `read_sstp_packet` over `tokio::io::duplex`).
3. Verify no forbidden native/C dependencies were introduced in `Cargo.lock` (no `openssl-sys`, `libz-sys`, etc.).
4. If testing live connectivity (only when requested and network allows):
   ```bash
   cargo run -- check --limit 5
   cargo run -- status
   ```
