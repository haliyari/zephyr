use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use crate::models::SSTPServer;
use crate::upstream::{connect_tcp, UpstreamProxy};

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ReachabilityResult {
    pub server: SSTPServer,
    pub reachable: bool,
    pub mode: String,
    pub preferred_endpoint: String,
    pub sni: String,
    pub port: u16,
    pub rtt_ms: u64,
    pub resolved_ip: Option<String>,
}

impl ReachabilityResult {
    pub fn badge(&self) -> &str {
        if !self.reachable {
            "✗ blocked"
        } else {
            match self.mode.as_str() {
                "IP+Domain" => "✓ IP+DNS",
                "IP only" => "✓ IP",
                "Domain only" => "✓ DNS",
                _ => "✓ ok",
            }
        }
    }
}

pub async fn check_single_server(
    server: SSTPServer,
    timeout: Duration,
    upstream: Option<UpstreamProxy>,
) -> ReachabilityResult {
    let port = server.port;
    let domain = if !server.ddns_hostname.is_empty() {
        server.ddns_hostname.clone()
    } else {
        format!("{}.opengw.net", server.hostname)
    };
    let ip = server.ip.clone();

    // Probe direct IP and DDNS domain concurrently so blocked endpoints don't double latency.
    let ip_probe = async {
        let mut ip_ok = false;
        let mut ip_rtt = 9999u64;
        if let Some(ref proxy) = upstream {
            let t0 = Instant::now();
            if connect_tcp(&ip, port, Some(proxy), timeout).await.is_ok() {
                ip_rtt = t0.elapsed().as_millis() as u64;
                ip_ok = true;
            }
        } else {
            let ip_addr_str = format!("{}:{}", ip, port);
            if let Ok(socket_addr) = ip_addr_str.parse::<SocketAddr>() {
                let t0 = Instant::now();
                if let Ok(Ok(_)) = tokio::time::timeout(timeout, TcpStream::connect(socket_addr)).await {
                    ip_rtt = t0.elapsed().as_millis() as u64;
                    ip_ok = true;
                }
            }
        }
        (ip_ok, ip_rtt)
    };

    let dom_probe = async {
        let mut dom_ok = false;
        let mut dom_rtt = 9999u64;
        let mut resolved_ip = None;

        if let Some(ref proxy) = upstream {
            // Domain name is resolved remotely by the upstream proxy (bypasses local DNS poisoning).
            let t1 = Instant::now();
            if connect_tcp(&domain, port, Some(proxy), timeout).await.is_ok() {
                dom_rtt = t1.elapsed().as_millis() as u64;
                dom_ok = true;
            }
        } else {
            let dom_target = format!("{}:{}", domain, port);
            if let Ok(Ok(addrs)) = tokio::time::timeout(timeout, tokio::net::lookup_host(&dom_target)).await {
                if let Some(addr) = addrs.into_iter().find(|a| a.is_ipv4()) {
                    let rip = addr.ip().to_string();
                    // Detect DNS poisoning and sinkhole signatures (e.g. 10.10.34.34, 127.0.0.1, 0.0.0.0)
                    if rip == "10.10.34.34" || rip == "10.10.34.35" || rip == "127.0.0.1" || rip == "0.0.0.0" {
                        dom_ok = false;
                    } else {
                        resolved_ip = Some(rip);
                        let t1 = Instant::now();
                        if let Ok(Ok(_)) = tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
                            dom_rtt = t1.elapsed().as_millis() as u64;
                            dom_ok = true;
                        }
                    }
                }
            };
        }
        (dom_ok, dom_rtt, resolved_ip)
    };

    let ((ip_ok, ip_rtt), (dom_ok, dom_rtt, resolved_ip)) = tokio::join!(ip_probe, dom_probe);

    let (mode, reachable, preferred, rtt) = if ip_ok && dom_ok {
        ("IP+Domain", true, ip, ip_rtt.min(dom_rtt))
    } else if ip_ok {
        ("IP only", true, ip, ip_rtt)
    } else if dom_ok {
        ("Domain only", true, domain.clone(), dom_rtt)
    } else {
        ("Blocked", false, ip, 9999)
    };

    ReachabilityResult {
        server,
        reachable,
        mode: mode.to_string(),
        preferred_endpoint: preferred,
        sni: domain,
        port,
        rtt_ms: rtt,
        resolved_ip,
    }
}

pub async fn check_servers_reachability(
    servers: &[SSTPServer],
    timeout: Duration,
    upstream: Option<&UpstreamProxy>,
) -> Vec<ReachabilityResult> {
    let mut tasks = Vec::new();

    for s in servers {
        let sc = s.clone();
        let up = upstream.cloned();
        tasks.push(tokio::spawn(async move {
            check_single_server(sc, timeout, up).await
        }));
    }

    let mut results = Vec::new();
    for t in tasks {
        if let Ok(r) = t.await {
            results.push(r);
        }
    }

    results
}
