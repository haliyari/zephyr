mod checker;
mod fetcher;
mod models;
mod mschap;
mod proxy;
mod sstp;
mod stack;
mod ui;
mod upstream;

use clap::{Args, Parser, Subcommand};
use std::collections::HashMap;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use checker::{check_servers_reachability, ReachabilityResult};
use fetcher::{filter_and_sort_servers, get_sstp_servers, is_cache_valid};
use models::SSTPServer;
use sstp::{AuthMode, SstpOptions, DEFAULT_KEEPALIVE_SECS, DEFAULT_TUNNEL_MTU};
use ui::color::*;
use ui::*;
use upstream::UpstreamProxy;

#[derive(Parser)]
#[command(
    name = "zephyr",
    version = env!("CARGO_PKG_VERSION"),
    about = "Userspace MS-SSTP VPN client with local SOCKS5/HTTP proxy"
)]
struct Cli {
    #[arg(
        short = 'u',
        long,
        global = true,
        value_name = "URL",
        help = "Upstream proxy (socks5://[user:pass@]host:port, socks5h://..., http://...) [env: ZEPHYR_UPSTREAM]"
    )]
    upstream: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    #[command(name = "list", visible_alias = "ls", about = "List available servers")]
    List(ListArgs),

    #[command(name = "check", about = "Probe server reachability")]
    Check(CheckArgs),

    #[command(name = "connect", visible_alias = "c", about = "Connect to an MS-SSTP server")]
    Connect(Box<ConnectArgs>),

    #[command(name = "disconnect", visible_alias = "stop", about = "Disconnect active session")]
    Disconnect,

    #[command(name = "status", visible_alias = "info", about = "Check local proxy status")]
    Status(StatusArgs),
}

#[derive(Args)]
struct ListArgs {
    #[arg(short, long, value_name = "CODE", help = "Filter by country (e.g. JP, US, KR)")]
    country: Option<String>,

    #[arg(short, long, default_value_t = 20, value_name = "N", help = "Max servers to show")]
    limit: usize,

    #[arg(
        short,
        long,
        default_value = "score",
        value_name = "FIELD",
        help = "Sort order: score, speed, ping, users"
    )]
    sort: String,

    #[arg(long, help = "Probe reachability before displaying")]
    check: bool,

    #[arg(short, long, help = "Refresh server list")]
    refresh: bool,

    #[arg(long, help = "Output raw JSON")]
    json: bool,
}

#[derive(Args)]
struct CheckArgs {
    #[arg(short, long, default_value_t = 15, value_name = "N", help = "Number of servers to probe")]
    limit: usize,

    #[arg(short, long, value_name = "CODE", help = "Filter by country (e.g. JP, US, KR)")]
    country: Option<String>,

    #[arg(short, long, default_value_t = 2.0, value_name = "SECS", help = "Timeout per server")]
    timeout: f64,

    #[arg(long, help = "Only show reachable servers")]
    only_reachable: bool,

    #[arg(short, long, help = "Refresh server list")]
    refresh: bool,
}

#[derive(Args)]
struct ConnectArgs {
    #[arg(help = "Server index or host[:port]")]
    target: Option<String>,

    #[arg(short, long, help_heading = "Server", help = "Connect to the lowest-latency reachable server")]
    auto: bool,

    #[arg(short, long, value_name = "CODE", help_heading = "Server", help = "Filter by country (e.g. JP, US, KR)")]
    country: Option<String>,

    #[arg(short, long, default_value_t = 443, value_name = "PORT", help_heading = "Server", help = "Default SSTP port")]
    port: u16,

    #[arg(short, long, help_heading = "Server", help = "Refresh server list")]
    refresh: bool,

    #[arg(
        long,
        visible_alias = "user",
        default_value = "vpn",
        value_name = "USER",
        help_heading = "Authentication",
        help = "SSTP username (supports DOMAIN\\user or user@HUB)"
    )]
    username: String,

    #[arg(
        long,
        value_name = "HUB",
        help_heading = "Authentication",
        help = "SoftEther Virtual Hub name (appends @HUB to username)"
    )]
    hub: Option<String>,

    #[arg(
        long,
        visible_alias = "pass",
        default_value = "vpn",
        value_name = "PASS",
        help_heading = "Authentication",
        help = "SSTP password [env: ZEPHYR_PASSWORD]"
    )]
    password: String,

    #[arg(
        long,
        default_value = "auto",
        value_name = "MODE",
        help_heading = "Authentication",
        help = "Auth protocol: auto, eap-tls, eap, mschapv2, chap-md5, pap"
    )]
    auth: String,

    #[arg(
        long,
        value_name = "PEM",
        help_heading = "Authentication",
        help = "Client certificate chain (PEM) for EAP-TLS"
    )]
    client_cert: Option<PathBuf>,

    #[arg(
        long,
        value_name = "PEM",
        help_heading = "Authentication",
        help = "Client private key (PEM) for EAP-TLS"
    )]
    client_key: Option<PathBuf>,

    #[arg(long, value_name = "HOST", help_heading = "TLS", help = "Override TLS SNI (and HTTP Host unless --http-host is set)")]
    sni: Option<String>,

    #[arg(long, value_name = "HOST", help_heading = "TLS", help = "Override SSTP HTTP Host header separately from TLS SNI")]
    http_host: Option<String>,

    #[arg(long, help_heading = "TLS", help = "Disable TLS (plaintext HTTP SSTP for reverse-proxied/accel-ppp endpoints)")]
    no_tls: bool,

    #[arg(long, help_heading = "TLS", help = "Verify server TLS certificate against WebPKI roots")]
    verify_cert: bool,

    #[arg(long, value_name = "PEM", help_heading = "TLS", help = "Trust custom CA certificate file (PEM)")]
    ca_cert: Option<PathBuf>,

    #[arg(
        short,
        long,
        default_value = "127.0.0.1:1095",
        value_name = "ADDR",
        help_heading = "Tunnel & Proxy",
        help = "Local SOCKS5/HTTP proxy listen address"
    )]
    listen: String,

    #[arg(
        long,
        default_value_t = DEFAULT_TUNNEL_MTU,
        value_name = "BYTES",
        help_heading = "Tunnel & Proxy",
        help = "Tunnel MTU/MRU (576-1500)"
    )]
    mtu: u16,

    #[arg(
        long,
        value_name = "IPV4",
        help_heading = "Tunnel & Proxy",
        help = "Request static tunnel IPv4 address via IPCP"
    )]
    static_ip: Option<Ipv4Addr>,

    #[arg(
        long,
        value_name = "IPV4",
        help_heading = "Tunnel & Proxy",
        help = "Override remote DNS server routed through tunnel"
    )]
    dns: Option<Ipv4Addr>,

    #[arg(
        long,
        default_value_t = DEFAULT_KEEPALIVE_SECS,
        value_name = "SECS",
        help_heading = "Resilience",
        help = "SSTP echo keepalive interval in seconds (0 = passive)"
    )]
    keepalive: u64,

    #[arg(
        long,
        default_value_t = 0,
        value_name = "N",
        help_heading = "Resilience",
        help = "Auto-reconnect attempts on drop (0 = disabled)"
    )]
    reconnect: u32,

    #[arg(
        long,
        default_value_t = 3,
        value_name = "SECS",
        help_heading = "Resilience",
        help = "Delay between reconnect attempts"
    )]
    reconnect_delay: u64,
}

#[derive(Args)]
struct StatusArgs {
    #[arg(short, long, default_value = "127.0.0.1:1095", value_name = "ADDR", help = "Local proxy listen address")]
    listen: String,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    let raw_upstream = cli
        .upstream
        .or_else(|| std::env::var("ZEPHYR_UPSTREAM").ok().filter(|v| !v.trim().is_empty()));

    let upstream = match raw_upstream.as_deref() {
        Some(raw) => match UpstreamProxy::parse(raw) {
            Ok(proxy) => Some(proxy),
            Err(err) => {
                eprintln!("{}error:{} {}", RED, RESET, err);
                std::process::exit(1);
            }
        },
        None => None,
    };

    match cli.command {
        Commands::List(args) => handle_list(args, upstream.as_ref()).await,
        Commands::Check(args) => handle_check(args, upstream.as_ref()).await,
        Commands::Connect(args) => handle_connect(*args, upstream.as_ref()).await,
        Commands::Disconnect => handle_disconnect(),
        Commands::Status(args) => handle_status(args).await,
    }
}

async fn load_servers(
    refresh: bool,
    upstream: Option<&UpstreamProxy>,
    quiet: bool,
) -> Vec<SSTPServer> {
    if !quiet && (refresh || !is_cache_valid(4 * 3600)) {
        if let Some(up) = upstream {
            eprintln!("{}Fetching servers via {}...{}", DIM, up.redacted_display(), RESET);
        } else {
            eprintln!("{}Fetching servers...{}", DIM, RESET);
        }
    }

    let up_clone = upstream.cloned();
    tokio::task::spawn_blocking(move || get_sstp_servers(refresh, up_clone.as_ref()))
        .await
        .unwrap_or_default()
}

fn print_probing(count: usize, upstream: Option<&UpstreamProxy>) {
    if let Some(up) = upstream {
        eprintln!(
            "{}Probing {} servers via {}...{}",
            CYAN,
            count,
            up.redacted_display(),
            RESET
        );
    } else {
        eprintln!("{}Probing {} servers...{}", CYAN, count, RESET);
    }
}

async fn handle_list(args: ListArgs, upstream: Option<&UpstreamProxy>) {
    let servers = load_servers(args.refresh, upstream, args.json).await;
    let mut filtered = filter_and_sort_servers(
        servers,
        args.country.as_deref(),
        None,
        None,
        &args.sort,
    );

    let mut reach_map: Option<HashMap<String, ReachabilityResult>> = None;

    if args.check && !filtered.is_empty() {
        let check_count = if args.limit > 0 { args.limit } else { 20 };
        let candidates: Vec<SSTPServer> = filtered.iter().take(check_count).cloned().collect();
        if !args.json {
            print_probing(candidates.len(), upstream);
        }

        let results =
            check_servers_reachability(&candidates, Duration::from_secs_f64(2.0), upstream).await;
        let mut map = HashMap::new();
        for r in results {
            map.insert(r.server.target(), r);
        }

        filtered.sort_by_key(|s| {
            if let Some(r) = map.get(&s.target()) {
                if r.reachable {
                    (0, r.rtt_ms)
                } else {
                    (1, 9999)
                }
            } else {
                (2, 9999)
            }
        });

        reach_map = Some(map);
    }

    if args.json {
        if let Ok(json) = serde_json::to_string_pretty(&filtered) {
            println!("{}", json);
        }
        return;
    }

    print_server_table(&filtered, reach_map.as_ref(), args.limit);
}

async fn handle_check(args: CheckArgs, upstream: Option<&UpstreamProxy>) {
    let servers = load_servers(args.refresh, upstream, false).await;
    let filtered = filter_and_sort_servers(
        servers,
        args.country.as_deref(),
        None,
        None,
        "score",
    );

    if filtered.is_empty() {
        eprintln!("{}error:{} no servers matched", RED, RESET);
        return;
    }

    let candidates: Vec<SSTPServer> = filtered.iter().take(args.limit).cloned().collect();
    print_probing(candidates.len(), upstream);

    let results =
        check_servers_reachability(&candidates, Duration::from_secs_f64(args.timeout), upstream)
            .await;
    let mut map = HashMap::new();
    let mut display_servers = Vec::new();

    for r in results {
        if !args.only_reachable || r.reachable {
            display_servers.push(r.server.clone());
        }
        map.insert(r.server.target(), r);
    }

    display_servers.sort_by_key(|s| {
        if let Some(r) = map.get(&s.target()) {
            if r.reachable {
                (0, r.rtt_ms)
            } else {
                (1, 9999)
            }
        } else {
            (2, 9999)
        }
    });

    print_server_table(&display_servers, Some(&map), args.limit);
}

async fn handle_connect(args: ConnectArgs, upstream: Option<&UpstreamProxy>) {
    let chosen_server: SSTPServer;
    let mut preferred_endpoint: Option<String> = None;
    let mut tls_sni: Option<String> = None;

    // Only load server list if needed (auto, interactive, or numeric index target)
    let needs_server_list = match args.target.as_deref().map(str::trim) {
        None => true,
        Some(t) => t.parse::<usize>().is_ok(),
    };

    let filtered = if needs_server_list {
        let servers = load_servers(args.refresh, upstream, false).await;
        filter_and_sort_servers(servers, args.country.as_deref(), None, None, "score")
    } else {
        Vec::new()
    };

    if let Some(ref target) = args.target {
        let t = target.trim();
        if let Ok(idx) = t.parse::<usize>() {
            if idx >= 1 && idx <= filtered.len() {
                chosen_server = filtered[idx - 1].clone();
            } else {
                eprintln!(
                    "{}error:{} server index {} out of range (1-{})",
                    RED,
                    RESET,
                    idx,
                    filtered.len()
                );
                return;
            }
        } else {
            let (host, p) = if let Some((h, port_str)) = t.rsplit_once(':') {
                if let Ok(parsed_port) = port_str.parse::<u16>() {
                    (h.to_string(), parsed_port)
                } else {
                    (t.to_string(), args.port)
                }
            } else {
                (t.to_string(), args.port)
            };

            chosen_server = SSTPServer {
                hostname: host.split('.').next().unwrap_or("custom").to_string(),
                ddns_hostname: host.clone(),
                ip: host,
                port: p,
                country_long: "Custom".to_string(),
                country_short: "??".to_string(),
                ping_ms: 0,
                speed_bps: 0,
                score: 0,
                num_sessions: 0,
                uptime_sec: 0,
                total_users: 0,
                operator: String::new(),
            };
        }
    } else {
        if filtered.is_empty() {
            eprintln!(
                "{}error:{} no servers matched (try --refresh or another --country)",
                RED, RESET
            );
            return;
        }

        let candidate_count = if args.auto { 8 } else { 15 };
        let candidates: Vec<SSTPServer> = filtered.iter().take(candidate_count).cloned().collect();
        print_probing(candidates.len(), upstream);

        let mut results =
            check_servers_reachability(&candidates, Duration::from_secs_f64(2.0), upstream).await;
        results.sort_by_key(|r| {
            if r.reachable {
                (0u8, r.rtt_ms)
            } else {
                (1u8, u64::MAX)
            }
        });

        let mut map = HashMap::new();
        for r in &results {
            map.insert(r.server.target(), r.clone());
        }

        let ordered_servers: Vec<SSTPServer> = results.iter().map(|r| r.server.clone()).collect();

        if args.auto {
            let reachable: Vec<&ReachabilityResult> =
                results.iter().filter(|r| r.reachable).collect();
            if reachable.is_empty() {
                eprintln!(
                    "{}error:{} no reachable servers found (try --country or pass host:port)",
                    RED, RESET
                );
                return;
            }
            let best = reachable[0];
            chosen_server = best.server.clone();
            preferred_endpoint = Some(best.preferred_endpoint.clone());
            tls_sni = Some(best.sni.clone());
        } else {
            print_server_table(&ordered_servers, Some(&map), 20);
            if let Some(srv) = prompt_server_selection(&ordered_servers) {
                if let Some(r) = map.get(&srv.target()) {
                    preferred_endpoint = Some(r.preferred_endpoint.clone());
                    tls_sni = Some(r.sni.clone());
                }
                chosen_server = srv;
            } else {
                return;
            }
        }
    }

    let auth_mode = match AuthMode::parse(&args.auth) {
        Ok(m) => m,
        Err(err) => {
            eprintln!("{}error:{} {}", RED, RESET, err);
            std::process::exit(1);
        }
    };
    if !(576..=1500).contains(&args.mtu) {
        eprintln!("{}error:{} --mtu must be between 576 and 1500", RED, RESET);
        std::process::exit(1);
    }

    let server = chosen_server;
    let dial_target = preferred_endpoint.unwrap_or_else(|| server.ip.clone());
    let sni = args.sni.clone().unwrap_or_else(|| {
        tls_sni.unwrap_or_else(|| {
            if !server.ddns_hostname.is_empty() {
                server.ddns_hostname.clone()
            } else {
                server.ip.clone()
            }
        })
    });

    let username = match args.hub.as_deref() {
        Some(hub)
            if !hub.is_empty()
                && !args.username.contains('@')
                && !args.username.contains('\\') =>
        {
            format!("{}@{}", args.username, hub)
        }
        _ => args.username.clone(),
    };

    let password = if args.password == "vpn" {
        std::env::var("ZEPHYR_PASSWORD").unwrap_or_else(|_| args.password.clone())
    } else {
        args.password.clone()
    };

    let sstp_options = SstpOptions {
        username,
        password,
        auth_mode,
        mtu: args.mtu,
        static_ip: args.static_ip.map(|ip| ip.octets()),
        http_host: args.http_host.clone(),
        no_tls: args.no_tls,
        verify_cert: args.verify_cert,
        ca_cert: args.ca_cert.clone(),
        client_cert: args.client_cert.clone(),
        client_key: args.client_key.clone(),
        keepalive_secs: args.keepalive,
    };

    let mut remaining_reconnects = args.reconnect;
    loop {
        if let Some(up) = upstream {
            eprintln!(
                "{}Connecting to {} {} ({}:{}) via {}...{}",
                DIM,
                server.flag(),
                server.country_long,
                dial_target,
                server.port,
                up.redacted_display(),
                RESET
            );
        } else {
            eprintln!(
                "{}Connecting to {} {} ({}:{})...{}",
                DIM,
                server.flag(),
                server.country_long,
                dial_target,
                server.port,
                RESET
            );
        }

        let user_cancelled = match sstp::connect_sstp(
            &dial_target,
            server.port,
            &sni,
            &sstp_options,
            upstream,
        )
        .await
        {
            Ok(session) => {
                // Successful connection resets the reconnection budget
                remaining_reconnects = args.reconnect;

                let (dns1, dns2) = if let Some(custom_dns) = args.dns {
                    (custom_dns.octets(), [0, 0, 0, 0])
                } else {
                    (session.dns1, session.dns2)
                };

                let tls_label = if args.no_tls {
                    let host = args.http_host.as_deref().unwrap_or(&sni);
                    Some(format!("disabled / HTTP (Host {})", host))
                } else if args.ca_cert.is_some() {
                    Some(format!("custom CA (SNI {})", sni))
                } else if args.verify_cert {
                    Some(format!("verified (SNI {})", sni))
                } else if args.sni.is_some() || args.http_host.is_some() {
                    match &args.http_host {
                        Some(h) if h != &sni => Some(format!("SNI {}, Host {}", sni, h)),
                        _ => Some(format!("SNI {}", sni)),
                    }
                } else {
                    None
                };

                print_connection_card(&ConnectionCardInfo {
                    server: &server,
                    dial_target: &dial_target,
                    proxy_listen: &args.listen,
                    assigned_ip: session.assigned_ip,
                    dns1,
                    dns2,
                    mtu: session.mtu,
                    auth_method: session.auth_method,
                    tls_info: tls_label.as_deref(),
                    reconnect: args.reconnect,
                    reconnect_delay: args.reconnect_delay,
                    upstream,
                });

                let shutdown_tx = session.shutdown_tx.clone();
                let stack_shutdown_rx = shutdown_tx.subscribe();
                let proxy_shutdown_rx = shutdown_tx.subscribe();

                let stack_handle = stack::spawn_userspace_stack(
                    session.assigned_ip,
                    session.gateway_ip,
                    &[dns1, dns2],
                    session.mtu,
                    session.rx_packets,
                    session.tx_packets,
                    stack_shutdown_rx,
                );

                let metrics = Arc::new(proxy::ProxyMetrics::new());
                let m_clone = metrics.clone();
                let listen_addr = args.listen.clone();
                let proxy_err_shutdown_tx = shutdown_tx.clone();

                let proxy_task = tokio::spawn(async move {
                    if let Err(err) =
                        proxy::run_dual_proxy(&listen_addr, stack_handle, m_clone, proxy_shutdown_rx)
                            .await
                    {
                        eprintln!("\n{}error:{} {}", RED, RESET, err);
                        let _ = proxy_err_shutdown_tx.send(());
                    }
                });

                let started = Instant::now();
                let mut tunnel_shutdown_rx = shutdown_tx.subscribe();
                let mut ticker = tokio::time::interval(Duration::from_secs(1));
                ticker.tick().await;

                let cancelled = loop {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {
                            println!("\r\x1b[K{}Disconnecting...{}", YELLOW, RESET);
                            let _ = shutdown_tx.send(());
                            tokio::time::sleep(Duration::from_millis(150)).await;
                            println!("{}Disconnected.{}", DIM, RESET);
                            break true;
                        }
                        _ = tunnel_shutdown_rx.recv() => {
                            eprintln!("\r\x1b[K{}error:{} tunnel closed by remote peer", RED, RESET);
                            break false;
                        }
                        _ = ticker.tick() => {
                            let sent = metrics.bytes_sent.load(std::sync::atomic::Ordering::Relaxed);
                            let recv = metrics.bytes_recv.load(std::sync::atomic::Ordering::Relaxed);
                            let active = metrics.active_conns.load(std::sync::atomic::Ordering::Relaxed);
                            let uptime = format_duration(started.elapsed().as_secs());
                            print!(
                                "\r\x1b[K  {}{}{}  ·  {} active  ·  ↑ {}  ·  ↓ {}",
                                DIM,
                                uptime,
                                RESET,
                                active,
                                format_bytes(sent),
                                format_bytes(recv),
                            );
                            let _ = std::io::stdout().flush();
                        }
                    }
                };
                let _ = proxy_task.await;
                cancelled
            }
            Err(err) => {
                eprintln!("{}error:{} {}", RED, RESET, err);
                false
            }
        };

        if user_cancelled || remaining_reconnects == 0 {
            break;
        }
        remaining_reconnects -= 1;
        eprintln!(
            "{}Reconnecting in {}s ({} retries left)...{}",
            YELLOW, args.reconnect_delay, remaining_reconnects, RESET
        );
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("{}Cancelled.{}", DIM, RESET);
                break;
            }
            _ = tokio::time::sleep(Duration::from_secs(args.reconnect_delay)) => {}
        }
    }
}

fn handle_disconnect() {
    println!("Stop the running zephyr session (Ctrl+C) to disconnect.");
}

async fn handle_status(args: StatusArgs) {
    let is_open = if let Ok(addr) = args.listen.parse::<SocketAddr>() {
        tokio::net::TcpStream::connect(addr).await.is_ok()
    } else {
        false
    };

    if is_open {
        println!("{}●{} running  {}", GREEN, RESET, args.listen);
    } else {
        println!("{}○{} stopped  {}", DIM, RESET, args.listen);
    }
}
