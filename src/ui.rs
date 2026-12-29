use crate::checker::ReachabilityResult;
use crate::models::SSTPServer;
use crate::upstream::UpstreamProxy;
use std::collections::HashMap;
use std::io::{self, Write};

#[allow(dead_code)]
pub mod color {
    pub const RESET: &str = "\x1b[0m";
    pub const BOLD: &str = "\x1b[1m";
    pub const DIM: &str = "\x1b[2m";
    pub const RED: &str = "\x1b[31m";
    pub const GREEN: &str = "\x1b[32m";
    pub const YELLOW: &str = "\x1b[33m";
    pub const BLUE: &str = "\x1b[34m";
    pub const MAGENTA: &str = "\x1b[35m";
    pub const CYAN: &str = "\x1b[36m";
    pub const WHITE: &str = "\x1b[37m";
}

use color::*;

pub fn print_server_table(
    servers: &[SSTPServer],
    reachability: Option<&HashMap<String, ReachabilityResult>>,
    limit: usize,
) {
    if servers.is_empty() {
        println!("{}No servers found.{}", DIM, RESET);
        return;
    }

    let count = if limit > 0 && limit < servers.len() {
        limit
    } else {
        servers.len()
    };

    let has_reach = reachability.is_some();
    let rule = "─".repeat(if has_reach { 96 } else { 92 });

    println!();
    if has_reach {
        println!(
            "{}{:>2}  {:<17} {:<32} {:<5}  {:<10} {:>7}  {:>11}{}",
            BOLD, "#", "Country", "Host", "Port", "Status", "RTT", "Speed", RESET
        );
    } else {
        println!(
            "{}{:>2}  {:<17} {:<32} {:<5}  {:>7}  {:>11}  {:>6}{}",
            BOLD, "#", "Country", "Host", "Port", "Ping", "Speed", "Users", RESET
        );
    }
    println!("{}{}{}", DIM, rule, RESET);

    let mut reachable_count = 0usize;

    for (i, s) in servers.iter().take(count).enumerate() {
        let country_name = truncate_chars(&s.country_long, 14);
        let host_disp = truncate_chars(s.endpoint(), 32);

        if let Some(reach_map) = reachability {
            let (badge_colored, rtt_str) = if let Some(r) = reach_map.get(&s.target()) {
                if r.reachable {
                    reachable_count += 1;
                    (
                        format!("{}{:<10}{}", GREEN, r.badge(), RESET),
                        format!("{} ms", r.rtt_ms),
                    )
                } else {
                    (
                        format!("{}{:<10}{}", RED, r.badge(), RESET),
                        "-".to_string(),
                    )
                }
            } else {
                (
                    format!("{}{:<10}{}", DIM, "untested", RESET),
                    "-".to_string(),
                )
            };

            println!(
                "{:>2}  {} {:<14} {:<32} {:<5}  {} {:>7}  {:>11}",
                i + 1,
                s.flag(),
                country_name,
                host_disp,
                s.port,
                badge_colored,
                rtt_str,
                s.speed_formatted()
            );
        } else {
            println!(
                "{:>2}  {} {:<14} {:<32} {:<5}  {:>4} ms  {:>11}  {:>6}",
                i + 1,
                s.flag(),
                country_name,
                host_disp,
                s.port,
                s.ping_ms,
                s.speed_formatted(),
                s.num_sessions
            );
        }
    }

    println!("{}{}{}", DIM, rule, RESET);
    if has_reach {
        println!(
            "{}Showing {} of {} ({} reachable){}",
            DIM, count, servers.len(), reachable_count, RESET
        );
    } else {
        println!("{}Showing {} of {}{}", DIM, count, servers.len(), RESET);
    }
}

pub struct ConnectionCardInfo<'a> {
    pub server: &'a SSTPServer,
    pub dial_target: &'a str,
    pub proxy_listen: &'a str,
    pub assigned_ip: [u8; 4],
    pub dns1: [u8; 4],
    pub dns2: [u8; 4],
    pub mtu: u16,
    pub auth_method: &'a str,
    pub tls_info: Option<&'a str>,
    pub reconnect: u32,
    pub reconnect_delay: u64,
    pub upstream: Option<&'a UpstreamProxy>,
}

fn fmt_ipv4(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

pub fn print_connection_card(info: &ConnectionCardInfo<'_>) {
    println!("\n{}✓ Connected{}", GREEN, RESET);
    println!(
        "  {}Server{}     {} {} ({}:{})",
        DIM,
        RESET,
        info.server.flag(),
        info.server.country_long,
        info.server.endpoint(),
        info.server.port
    );
    if info.dial_target != info.server.endpoint() {
        println!(
            "  {}Endpoint{}   {}:{}",
            DIM, RESET, info.dial_target, info.server.port
        );
    }
    if let Some(up) = info.upstream {
        println!("  {}Upstream{}   {}", DIM, RESET, up.redacted_display());
    }
    if let Some(tls) = info.tls_info {
        println!("  {}TLS{}        {}", DIM, RESET, tls);
    }
    println!(
        "  {}Tunnel{}     {} {}(MTU {}, {}){}",
        DIM,
        RESET,
        fmt_ipv4(info.assigned_ip),
        DIM,
        info.mtu,
        info.auth_method,
        RESET
    );
    let dns_list: Vec<String> = [info.dns1, info.dns2]
        .into_iter()
        .filter(|ip| *ip != [0, 0, 0, 0])
        .map(fmt_ipv4)
        .collect();
    let dns_display = if dns_list.is_empty() {
        "1.1.1.1, 8.8.8.8".to_string()
    } else {
        dns_list.join(", ")
    };
    println!(
        "  {}DNS{}        {} {}(tunneled){}",
        DIM, RESET, dns_display, DIM, RESET
    );
    println!(
        "  {}Proxy{}      {} {}(SOCKS5 / HTTP){}",
        DIM, RESET, info.proxy_listen, DIM, RESET
    );
    if info.reconnect > 0 {
        println!(
            "  {}Reconnect{}  up to {} retries ({}s delay)",
            DIM, RESET, info.reconnect, info.reconnect_delay
        );
    }
    println!("\n{}Press Ctrl+C to disconnect.{}", DIM, RESET);
}

pub fn prompt_server_selection(servers: &[SSTPServer]) -> Option<SSTPServer> {
    print!(
        "\n{}Select server [1-{}] (q to cancel):{} ",
        YELLOW,
        servers.len(),
        RESET
    );
    let _ = io::stdout().flush();

    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_err() {
        return None;
    }
    let choice = input.trim();
    if choice.eq_ignore_ascii_case("q") || choice.is_empty() {
        return None;
    }

    if let Ok(idx) = choice.parse::<usize>() {
        if idx >= 1 && idx <= servers.len() {
            return Some(servers[idx - 1].clone());
        }
    }

    eprintln!("{}error: invalid selection{}", RED, RESET);
    None
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut chars = s.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let shortened: String = prefix.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{}…", shortened)
    } else {
        prefix
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

pub fn format_duration(secs: u64) -> String {
    let hours = secs / 3600;
    let minutes = (secs % 3600) / 60;
    let seconds = secs % 60;
    format!("{:02}:{:02}:{:02}", hours, minutes, seconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_truncate_chars_unicode_safe() {
        assert_eq!(truncate_chars("Japan", 14), "Japan");
        assert_eq!(truncate_chars("Côte d'Ivoire Republic", 14), "Côte d'Ivoire…");
        assert_eq!(truncate_chars("ایران و جهان بزرگ", 6), "ایران…");
        assert_eq!(truncate_chars("abc", 3), "abc");
        assert_eq!(truncate_chars("abcd", 3), "ab…");
    }

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
    }

    #[test]
    fn test_format_duration() {
        assert_eq!(format_duration(0), "00:00:00");
        assert_eq!(format_duration(65), "00:01:05");
        assert_eq!(format_duration(3661), "01:01:01");
    }
}
