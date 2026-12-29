---
name: vpngate-data-sync
description: >-
  Guides maintenance of Zephyr's VPNGate server list sync pipeline, mirror scraper,
  orphan data branch contract, and Rust 4-tier fetcher/cache. Use when modifying
  .github/scripts/sync_vpngate.py, .github/workflows/sync-data.yml, src/models.rs,
  or src/fetcher.rs.
---

# VPNGate Data Sync & 4-Tier Fetcher Workflow

Use this runbook whenever changing server scraping, JSON schema, mirror discovery, or local caching.

## 1. Architecture & Orphan `data` Branch Contract

- `.github/workflows/sync-data.yml` runs every 2 hours (`0 */2 * * *`), runs `.github/scripts/sync_vpngate.py /tmp/vpngate_out`, and force-pushes `servers.json` and `mirrors.json` to the orphan `data` branch.
- Never commit `servers.json` to `main` (it is in `.gitignore`), and never push manually to the `data` branch.
- `src/fetcher.rs` resolves servers in 4 tiers:
  1. **Tier 1**: Pre-built `servers.json` from `haliyari/zephyr@data` via `cdn.jsdelivr.net`, `fastly.jsdelivr.net`, and `raw.githubusercontent.com`.
  2. **Tier 2**: `mirrors.json` from the same 3 CDN endpoints -> direct IP mirror CSV (`/api/iphone/`).
  3. **Tier 3**: Official `vpngate.net/api/iphone/` HTTP/HTTPS endpoints.
  4. **Tier 4**: Expired local cache (`<executable_dir>/servers.json`, default TTL 4 hours).

## 2. Schema Parity (Python <-> Rust)

`SSTPServer` in `src/models.rs` and the dictionaries produced by `parse_servers()` in `.github/scripts/sync_vpngate.py` MUST stay strictly synchronized:

| Field | Rust Type (`src/models.rs`) | Python Source (`sync_vpngate.py`) |
| :--- | :--- | :--- |
| `hostname` | `String` | `parts[0]` |
| `ddns_hostname` | `String` | `f"{hostname}.opengw.net"` |
| `ip` | `String` | `parts[1]` |
| `port` | `u16` | OpenVPN TCP `remote <host> <port>` from base64 `parts[14]` |
| `country_long` | `String` | `parts[5]` |
| `country_short` | `String` | `parts[6]` |
| `ping_ms` | `u32` | `int(parts[3])` |
| `speed_bps` | `u64` | `int(parts[4])` |
| `score` | `u64` | `int(parts[2])` |
| `num_sessions` | `u32` | `int(parts[7])` |
| `uptime_sec` | `u64` | `int(parts[8])` |
| `total_users` | `u64` | `int(parts[9])` |
| `operator` | `String` | `parts[12]` stripped of `"'s owner"` |

`mirrors.json` MUST contain a top-level `"mirrors": ["http://<ip>:<port>/", ...]` array (`MirrorList` in `src/fetcher.rs`).

## 3. Dependency & Parsing Constraints

- `.github/scripts/sync_vpngate.py` MUST use **Python 3 standard library only** (no `pip install` step in `sync-data.yml`).
- Keep the safety guard `if len(servers) < 5: sys.exit(1)` so broken scrapes never overwrite the `data` branch with an empty file.
- Both `sync_vpngate.py::parse_ovpn_tcp_port` and `src/fetcher.rs::parse_csv_servers` extract the SSTP port from the base64-encoded OpenVPN config (`proto tcp` + `remote <host> <port>`). Keep both parsers aligned if VPNGate's CSV format changes.

## 4. Validation Steps

1. Check Python syntax:
   ```bash
   python3 -m py_compile .github/scripts/sync_vpngate.py
   ```
2. Check Rust build & tests:
   ```bash
   cargo check && cargo test
   ```
3. To test the sync script end-to-end without polluting the repo (requires internet access to VPNGate):
   ```bash
   python3 .github/scripts/sync_vpngate.py /tmp/vpngate_test
   python3 -c "import json; s=json.load(open('/tmp/vpngate_test/servers.json')); print(len(s), list(s[0].keys()))"
   rm -rf /tmp/vpngate_test
   ```
