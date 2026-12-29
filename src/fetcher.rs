use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use base64::prelude::*;
use serde::Deserialize;
use crate::models::SSTPServer;
use crate::upstream::UpstreamProxy;

const DEFAULT_CACHE_TTL_SECS: u64 = 4 * 3600; // 4 hours
const REQUEST_TIMEOUT_SECS: u64 = 6;
const MAX_CSV_BODY_BYTES: u64 = 25 * 1024 * 1024; // 25 MB
const ZEPHYR_USER_AGENT: &str = concat!("Mozilla/5.0 Zephyr/", env!("CARGO_PKG_VERSION"));

fn build_http_agent(upstream: Option<&UpstreamProxy>) -> ureq::Agent {
    // Intentionally use `ring` instead of `aws-lc-rs` to keep builds pure-Rust
    // and cross-compilable across Android NDK and Linux musl without CMake/NASM.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_config = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider)
        .build();

    let mut cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(REQUEST_TIMEOUT_SECS)))
        .tls_config(tls_config);

    if let Some(proxy) = upstream {
        if let Ok(ureq_proxy) = ureq::Proxy::new(proxy.as_ureq_url()) {
            cfg = cfg.proxy(Some(ureq_proxy));
        }
    }

    cfg.build().new_agent()
}

#[derive(Debug, Deserialize)]
struct MirrorList {
    #[serde(default)]
    mirrors: Vec<String>,
}

pub fn get_executable_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            return parent.to_path_buf();
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn get_cache_file() -> PathBuf {
    get_executable_dir().join("servers.json")
}

pub fn is_cache_valid(ttl_secs: u64) -> bool {
    let file = get_cache_file();
    if !file.exists() {
        return false;
    }
    if let Ok(metadata) = fs::metadata(&file) {
        if let Ok(modified) = metadata.modified() {
            if let Ok(elapsed) = SystemTime::now().duration_since(modified) {
                return elapsed.as_secs() < ttl_secs;
            }
        }
    }
    false
}

pub fn load_from_cache() -> Option<Vec<SSTPServer>> {
    let file = get_cache_file();
    if !file.exists() {
        return None;
    }
    if let Ok(content) = fs::read_to_string(file) {
        if let Ok(servers) = serde_json::from_str::<Vec<SSTPServer>>(&content) {
            if !servers.is_empty() {
                return Some(servers);
            }
        }
    }
    None
}

pub fn save_to_cache(servers: &[SSTPServer]) {
    let file = get_cache_file();
    if let Ok(content) = serde_json::to_string_pretty(servers) {
        let tmp_file = file.with_extension("json.tmp");
        if fs::write(&tmp_file, &content).is_ok() {
            if fs::rename(&tmp_file, &file).is_err() {
                let _ = fs::remove_file(&tmp_file);
                let _ = fs::write(&file, &content);
            }
        } else {
            let _ = fs::write(&file, &content);
        }
    }
}

/// Tier 1: Try to fetch pre-built, lightweight JSON (~30 KB) directly from GitHub CDN
fn fetch_servers_json(upstream: Option<&UpstreamProxy>) -> Option<Vec<SSTPServer>> {
    let endpoints = [
        "https://cdn.jsdelivr.net/gh/haliyari/zephyr@data/servers.json",
        "https://fastly.jsdelivr.net/gh/haliyari/zephyr@data/servers.json",
        "https://raw.githubusercontent.com/haliyari/zephyr/data/servers.json",
    ];

    let agent = build_http_agent(upstream);
    for url in endpoints {
        let resp = agent
            .get(url)
            .header("User-Agent", ZEPHYR_USER_AGENT)
            .header("Accept", "application/json")
            .call();

        if let Ok(r) = resp {
            if let Ok(body) = r.into_body().read_to_string() {
                if let Ok(servers) = serde_json::from_str::<Vec<SSTPServer>>(&body) {
                    if !servers.is_empty() {
                        return Some(servers);
                    }
                }
            }
        }
    }
    None
}

/// Tier 2: Try to fetch live mirror endpoints from GitHub CDN
fn fetch_mirrors_list(upstream: Option<&UpstreamProxy>) -> Vec<String> {
    let endpoints = [
        "https://cdn.jsdelivr.net/gh/haliyari/zephyr@data/mirrors.json",
        "https://fastly.jsdelivr.net/gh/haliyari/zephyr@data/mirrors.json",
        "https://raw.githubusercontent.com/haliyari/zephyr/data/mirrors.json",
    ];

    let agent = build_http_agent(upstream);
    for url in endpoints {
        let resp = agent
            .get(url)
            .header("User-Agent", ZEPHYR_USER_AGENT)
            .header("Accept", "application/json")
            .call();

        if let Ok(r) = resp {
            if let Ok(body) = r.into_body().read_to_string() {
                if let Ok(data) = serde_json::from_str::<MirrorList>(&body) {
                    if !data.mirrors.is_empty() {
                        return data.mirrors;
                    }
                }
            }
        }
    }
    Vec::new()
}

pub fn fetch_csv_data(mirrors: &[String], upstream: Option<&UpstreamProxy>) -> Option<String> {
    let mut urls = Vec::new();

    // Prioritize mirror direct IP endpoints (bypasses DNS and SNI filtering)
    for m in mirrors {
        let base = m.trim().trim_end_matches('/');
        urls.push(format!("{}/api/iphone/", base));
    }

    // Direct official endpoints as fallback
    urls.push("http://www.vpngate.net/api/iphone/".to_string());
    urls.push("http://vpngate.net/api/iphone/".to_string());
    urls.push("https://www.vpngate.net/api/iphone/".to_string());
    urls.push("https://vpngate.net/api/iphone/".to_string());

    let agent = build_http_agent(upstream);
    for url in urls {
        let resp = agent
            .get(&url)
            .header("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36")
            .header("Accept", "*/*")
            .call();

        if let Ok(r) = resp {
            if let Ok(body) = r
                .into_body()
                .with_config()
                .limit(MAX_CSV_BODY_BYTES)
                .read_to_string()
            {
                if body.contains("*vpn_servers") {
                    return Some(body);
                }
            }
        }
    }
    None
}

pub fn parse_csv_servers(csv_text: &str) -> Vec<SSTPServer> {
    let mut servers = Vec::new();

    for line in csv_text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('*') || line.starts_with('#') {
            continue;
        }

        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() < 15 {
            continue;
        }

        let hostname = parts[0].to_string();
        let ip = parts[1].to_string();
        let score = parts[2].parse::<u64>().unwrap_or(0);
        let ping_ms = parts[3].parse::<u32>().unwrap_or(0);
        let speed_bps = parts[4].parse::<u64>().unwrap_or(0);
        let country_long = parts[5].to_string();
        let country_short = parts[6].to_string();
        let num_sessions = parts[7].parse::<u32>().unwrap_or(0);
        let uptime_sec = parts[8].parse::<u64>().unwrap_or(0);
        let total_users = parts[9].parse::<u64>().unwrap_or(0);
        let operator = if parts.len() > 12 {
            parts[12].replace("'s owner", "").trim().to_string()
        } else {
            String::new()
        };
        // OpenVPN_ConfigData_Base64 is the last CSV column; using `last()` tolerates
        // occasional unquoted commas in Operator/Message columns.
        let ovpn_b64 = parts.last().copied().unwrap_or("");

        // SoftEther runs SSTP on the same TCP port as OpenVPN TCP
        let mut port: Option<u16> = None;
        if let Ok(decoded) = BASE64_STANDARD.decode(ovpn_b64.trim()) {
            if let Ok(ovpn_text) = String::from_utf8(decoded) {
                if ovpn_text.contains("proto tcp") {
                    for ovpn_line in ovpn_text.lines() {
                        let trimmed = ovpn_line.trim();
                        if trimmed.starts_with("remote ") {
                            let rparts: Vec<&str> = trimmed.split_whitespace().collect();
                            if rparts.len() >= 3 {
                                if let Ok(p) = rparts[2].parse::<u16>() {
                                    port = Some(p);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some(p) = port {
            let ddns_hostname = format!("{}.opengw.net", hostname);
            servers.push(SSTPServer {
                hostname,
                ddns_hostname,
                ip,
                port: p,
                country_long,
                country_short,
                ping_ms,
                speed_bps,
                score,
                num_sessions,
                uptime_sec,
                total_users,
                operator,
            });
        }
    }

    servers
}

pub fn get_sstp_servers(force_refresh: bool, upstream: Option<&UpstreamProxy>) -> Vec<SSTPServer> {
    if !force_refresh && is_cache_valid(DEFAULT_CACHE_TTL_SECS) {
        if let Some(cached) = load_from_cache() {
            return cached;
        }
    }

    // Tier 1: Try GitHub CDN pre-parsed, optimized JSON (~30 KB)
    if let Some(servers) = fetch_servers_json(upstream) {
        save_to_cache(&servers);
        return servers;
    }

    // Tier 2: Fetch mirror list and query active mirrors for CSV
    let mirrors = fetch_mirrors_list(upstream);
    if let Some(csv) = fetch_csv_data(&mirrors, upstream) {
        let servers = parse_csv_servers(&csv);
        if !servers.is_empty() {
            save_to_cache(&servers);
            return servers;
        }
    }

    // Tier 3: Direct official fallback without mirrors
    if mirrors.is_empty() {
        if let Some(csv) = fetch_csv_data(&[], upstream) {
            let servers = parse_csv_servers(&csv);
            if !servers.is_empty() {
                save_to_cache(&servers);
                return servers;
            }
        }
    }

    // Tier 4: Fallback to expired cache if network failed
    if let Some(cached) = load_from_cache() {
        return cached;
    }

    Vec::new()
}

pub fn filter_and_sort_servers(
    mut servers: Vec<SSTPServer>,
    country: Option<&str>,
    max_ping: Option<u32>,
    min_speed: Option<u64>,
    sort_by: &str,
) -> Vec<SSTPServer> {
    if let Some(c) = country {
        let cl = c.trim().to_lowercase();
        servers.retain(|s| {
            s.country_short.to_lowercase() == cl || s.country_long.to_lowercase().contains(&cl)
        });
    }

    if let Some(mp) = max_ping {
        servers.retain(|s| s.ping_ms <= mp);
    }

    if let Some(ms) = min_speed {
        servers.retain(|s| s.speed_bps >= ms);
    }

    match sort_by {
        "speed" => servers.sort_by_key(|a| std::cmp::Reverse(a.speed_bps)),
        "ping" => servers.sort_by_key(|a| a.ping_ms),
        "users" => servers.sort_by_key(|a| std::cmp::Reverse(a.num_sessions)),
        _ => servers.sort_by_key(|a| std::cmp::Reverse(a.score)),
    }

    servers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_csv_servers_tcp_udp_and_operator_comma() {
        let tcp_ovpn = BASE64_STANDARD.encode("client\nproto tcp\nremote 1.2.3.4 1443\n");
        let udp_ovpn = BASE64_STANDARD.encode("client\nproto udp\nremote 5.6.7.8 1194\n");

        let csv = format!(
            "*vpn_servers\n\
             #HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n\
             vpn1,1.2.3.4,500,25,10000000,Japan,JP,10,3600,100,0,2weeks,Alice, Inc.'s owner,hi,{tcp_ovpn}\n\
             vpn2,5.6.7.8,900,10,20000000,United States,US,20,3600,200,0,2weeks,Bob,,{udp_ovpn}\n"
        );

        let parsed = parse_csv_servers(&csv);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].hostname, "vpn1");
        assert_eq!(parsed[0].ddns_hostname, "vpn1.opengw.net");
        assert_eq!(parsed[0].port, 1443);
        assert_eq!(parsed[0].country_short, "JP");
    }

    #[test]
    fn test_filter_and_sort_servers() {
        let make = |name: &str, cc: &str, ping: u32, speed: u64, score: u64| SSTPServer {
            hostname: name.to_string(),
            ddns_hostname: format!("{}.opengw.net", name),
            ip: "1.1.1.1".to_string(),
            port: 443,
            country_long: cc.to_string(),
            country_short: cc.to_string(),
            ping_ms: ping,
            speed_bps: speed,
            score,
            num_sessions: 1,
            uptime_sec: 100,
            total_users: 10,
            operator: String::new(),
        };

        let list = vec![
            make("a", "JP", 80, 10, 100),
            make("b", "JP", 20, 50, 300),
            make("c", "US", 15, 90, 500),
        ];

        let jp_by_ping = filter_and_sort_servers(list.clone(), Some("jp"), None, None, "ping");
        assert_eq!(jp_by_ping.len(), 2);
        assert_eq!(jp_by_ping[0].hostname, "b");

        let by_speed = filter_and_sort_servers(list, None, None, None, "speed");
        assert_eq!(by_speed[0].hostname, "c");
    }
}
