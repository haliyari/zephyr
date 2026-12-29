use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer, State};
use smoltcp::socket::udp::{PacketBuffer as UdpPacketBuffer, PacketMetadata as UdpPacketMetadata, Socket as UdpSocket};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv4Cidr};
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, Notify};

// 1 MB RX / 512 KB TX socket buffers enable RFC 7323 TCP Window Scaling in smoltcp,
// preventing BDP throughput caps on high-RTT (150-350ms) intercontinental VPN relays.
const TCP_RX_BUFFER_BYTES: usize = 1024 * 1024;
const TCP_TX_BUFFER_BYTES: usize = 512 * 1024;
const PENDING_UPLOAD_CAP_BYTES: usize = 512 * 1024;
// 1400-byte MTU (1360 TCP MSS) avoids Path MTU blackholes across PPPoE (1454),
// cellular LTE/5G (1420), and SoftEther SecureNAT relays.
const STACK_MTU: usize = 1400;
const RX_READ_CHUNK_BYTES: usize = 32 * 1024;
const MAX_RX_PACKET_BATCH: usize = 128;

const DNS_LOCAL_PORT: u16 = 53053;
const DNS_RETRY_INTERVAL: Duration = Duration::from_millis(1500);
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(6);

// Memory-backed QueueDevice for smoltcp
pub struct QueueDevice {
    pub rx_queue: VecDeque<Vec<u8>>,
    pub tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl QueueDevice {
    pub fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu: mtu.clamp(576, STACK_MTU),
        }
    }
}

impl Device for QueueDevice {
    type RxToken<'a> = QueueRxToken;
    type TxToken<'a> = QueueTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if let Some(packet) = self.rx_queue.pop_front() {
            Some((
                QueueRxToken { packet },
                QueueTxToken {
                    tx_queue: &mut self.tx_queue,
                },
            ))
        } else {
            None
        }
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(QueueTxToken {
            tx_queue: &mut self.tx_queue,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

pub struct QueueRxToken {
    packet: Vec<u8>,
}

impl RxToken for QueueRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

pub struct QueueTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
}

impl<'a> TxToken for QueueTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.tx_queue.push_back(buf);
        r
    }
}

pub struct ProxyStream {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub wake: Arc<Notify>,
}

pub enum StackCommand {
    Connect {
        dest: SocketAddr,
        reply: oneshot::Sender<Result<ProxyStream, String>>,
    },
    ResolveIpv4 {
        domain: String,
        reply: oneshot::Sender<Result<Ipv4Addr, String>>,
    },
}

struct ActiveConn {
    handle: SocketHandle,
    to_client_tx: Option<mpsc::Sender<Vec<u8>>>,
    from_client_rx: Option<mpsc::Receiver<Vec<u8>>>,
    reply_sender: Option<oneshot::Sender<Result<ProxyStream, String>>>,
    pending_to_send: VecDeque<u8>,
    client_write_closed: bool,
}

struct PendingDnsQuery {
    domain: String,
    query_packet: Vec<u8>,
    waiters: Vec<oneshot::Sender<Result<Ipv4Addr, String>>>,
    started_at: Instant,
    last_sent_at: Instant,
    server_idx: usize,
}

pub struct UserspaceStackHandle {
    pub cmd_tx: mpsc::Sender<StackCommand>,
}

impl UserspaceStackHandle {
    pub async fn dial(&self, dest: SocketAddr) -> Result<ProxyStream, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCommand::Connect {
                dest,
                reply: reply_tx,
            })
            .await
            .map_err(|e| format!("Stack runner channel closed: {}", e))?;
        reply_rx
            .await
            .map_err(|e| format!("Stack connect response dropped: {}", e))?
    }

    /// Resolve a domain name to an IPv4 address via UDP DNS routed 100% through the VPN tunnel.
    pub async fn resolve_ipv4(&self, domain: &str) -> Result<Ipv4Addr, String> {
        if let Ok(ip) = domain.parse::<Ipv4Addr>() {
            return Ok(ip);
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCommand::ResolveIpv4 {
                domain: domain.trim().trim_end_matches('.').to_ascii_lowercase(),
                reply: reply_tx,
            })
            .await
            .map_err(|e| format!("Stack runner channel closed: {}", e))?;
        reply_rx
            .await
            .map_err(|e| format!("DNS resolution response dropped: {}", e))?
    }
}

/// Build an RFC 1035 standard DNS A-record query (RD=1).
fn build_dns_a_query(txid: u16, domain: &str) -> Result<Vec<u8>, String> {
    if domain.is_empty() || domain.len() > 253 {
        return Err(format!("invalid DNS domain '{}'", domain));
    }
    let mut pkt = Vec::with_capacity(32 + domain.len());
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // Standard query, Recursion Desired (RD=1)
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN/NS/AR = 0

    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label in '{}'", domain));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&[0x00, 0x01]); // QTYPE = A (1)
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN (1)
    Ok(pkt)
}

fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0u8;
    loop {
        if offset >= pkt.len() || jumps > 16 {
            return None;
        }
        let len = pkt[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        if (len & 0xc0) == 0xc0 {
            // Compression pointer consumes 2 bytes in the current stream
            if offset + 2 > pkt.len() {
                return None;
            }
            return Some(offset + 2);
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        offset += 1 + (len as usize);
        jumps += 1;
    }
}

/// Parse an RFC 1035 DNS response and return `(txid, Option<(Ipv4Addr, ttl_secs)>)`.
fn parse_dns_a_response(pkt: &[u8]) -> Option<(u16, Option<(Ipv4Addr, u32)>)> {
    if pkt.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return None; // Not a response
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Some((txid, None));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);

    let mut off = 12;
    for _ in 0..qdcount {
        off = skip_dns_name(pkt, off)?;
        if off + 4 > pkt.len() {
            return None;
        }
        off += 4; // QTYPE + QCLASS
    }

    for _ in 0..ancount {
        off = skip_dns_name(pkt, off)?;
        if off + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
        let ttl = u32::from_be_bytes([pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]]);
        let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        if off + rdlen > pkt.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]);
            if !ip.is_unspecified() {
                return Some((txid, Some((ip, ttl))));
            }
        }
        off += rdlen;
    }

    Some((txid, None))
}

fn build_dns_server_list(dns_servers: &[[u8; 4]]) -> Vec<Ipv4Addr> {
    let mut list = Vec::new();
    for raw in dns_servers {
        let ip = Ipv4Addr::from(*raw);
        if !ip.is_unspecified() && !list.contains(&ip) {
            list.push(ip);
        }
    }
    // Reliable public fallbacks (routed inside the encrypted SSTP tunnel)
    for fallback in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
        if !list.contains(&fallback) {
            list.push(fallback);
        }
    }
    list
}

pub fn spawn_userspace_stack(
    assigned_ip: [u8; 4],
    gateway_ip: [u8; 4],
    dns_servers: &[[u8; 4]],
    mtu: u16,
    mut sstp_rx_packets: mpsc::Receiver<Vec<u8>>,
    sstp_tx_packets: mpsc::Sender<Vec<u8>>,
    mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
) -> UserspaceStackHandle {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<StackCommand>(256);
    let wake = Arc::new(Notify::new());
    let stack_wake = wake.clone();
    let dns_list = build_dns_server_list(dns_servers);

    tokio::spawn(async move {
        let mut dev = QueueDevice::new(mtu as usize);
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand_seed();

        let now = SmolInstant::now();
        let mut iface = Interface::new(config, &mut dev, now);
        let client_ip = Ipv4Address::new(
            assigned_ip[0],
            assigned_ip[1],
            assigned_ip[2],
            assigned_ip[3],
        );
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::Ipv4(Ipv4Cidr::new(client_ip, 24)))
                .unwrap();
        });
        let gw = Ipv4Address::new(gateway_ip[0], gateway_ip[1], gateway_ip[2], gateway_ip[3]);
        iface.routes_mut().add_default_ipv4_route(gw).unwrap();

        let mut sockets = SocketSet::new(vec![]);

        // Dedicated UDP socket for remote DNS-over-tunnel resolution
        let udp_rx = UdpPacketBuffer::new(vec![UdpPacketMetadata::EMPTY; 32], vec![0; 16384]);
        let udp_tx = UdpPacketBuffer::new(vec![UdpPacketMetadata::EMPTY; 32], vec![0; 16384]);
        let mut dns_socket = UdpSocket::new(udp_rx, udp_tx);
        let _ = dns_socket.bind(DNS_LOCAL_PORT);
        let dns_handle = sockets.add(dns_socket);

        let mut active_conns: HashMap<u64, ActiveConn> = HashMap::new();
        let mut dns_cache: HashMap<String, (Ipv4Addr, Instant)> = HashMap::new();
        let mut pending_dns: HashMap<u16, PendingDnsQuery> = HashMap::new();
        let mut next_dns_txid = (rand_seed() & 0xffff) as u16;
        let mut conn_counter = 0u64;
        let mut ephemeral_port = 40000u16;
        let mut rx_scratch = vec![0u8; RX_READ_CHUNK_BYTES];
        let mut dns_rx_buf = [0u8; 2048];

        loop {
            let poll_wait = iface
                .poll_delay(SmolInstant::now(), &sockets)
                .map(|d| {
                    Duration::from_micros(d.total_micros())
                        .clamp(Duration::from_millis(1), Duration::from_millis(25))
                })
                .unwrap_or(Duration::from_millis(25));

            tokio::select! {
                _ = shutdown_rx.recv() => {
                    break;
                }
                _ = stack_wake.notified() => {
                    // Event-driven wakeup from proxy client uploads / reads
                }
                Some(in_packet) = sstp_rx_packets.recv() => {
                    dev.rx_queue.push_back(in_packet);
                    for _ in 1..MAX_RX_PACKET_BATCH {
                        match sstp_rx_packets.try_recv() {
                            Ok(pkt) => dev.rx_queue.push_back(pkt),
                            Err(_) => break,
                        }
                    }
                }
                Some(cmd) = cmd_rx.recv() => {
                    match cmd {
                        StackCommand::Connect { dest, reply } => {
                            let ip = match dest.ip() {
                                std::net::IpAddr::V4(v4) => {
                                    let oct = v4.octets();
                                    Ipv4Address::new(oct[0], oct[1], oct[2], oct[3])
                                }
                                std::net::IpAddr::V6(_) => {
                                    let _ = reply.send(Err("IPv6 direct routing not supported over IPv4 SSTP tunnel".to_string()));
                                    continue;
                                }
                            };
                            let remote_endpoint = IpEndpoint::new(IpAddress::Ipv4(ip), dest.port());

                            let rx_buf = SocketBuffer::new(vec![0; TCP_RX_BUFFER_BYTES]);
                            let tx_buf = SocketBuffer::new(vec![0; TCP_TX_BUFFER_BYTES]);
                            let mut tcp_socket = TcpSocket::new(rx_buf, tx_buf);
                            tcp_socket.set_nagle_enabled(false);
                            tcp_socket.set_ack_delay(None);

                            ephemeral_port = if ephemeral_port >= 65000 { 40000 } else { ephemeral_port + 1 };
                            if let Err(e) = tcp_socket.connect(iface.context(), remote_endpoint, ephemeral_port) {
                                let _ = reply.send(Err(format!("smoltcp connect error: {:?}", e)));
                                continue;
                            }

                            let handle = sockets.add(tcp_socket);
                            conn_counter += 1;
                            let cid = conn_counter;

                            let active = ActiveConn {
                                handle,
                                to_client_tx: None,
                                from_client_rx: None,
                                reply_sender: Some(reply),
                                pending_to_send: VecDeque::new(),
                                client_write_closed: false,
                            };
                            active_conns.insert(cid, active);
                        }
                        StackCommand::ResolveIpv4 { domain, reply } => {
                            let now_std = Instant::now();
                            if let Some((ip, expires)) = dns_cache.get(&domain) {
                                if now_std < *expires {
                                    let _ = reply.send(Ok(*ip));
                                    continue;
                                }
                            }
                            // Deduplicate concurrent DNS queries for the same domain
                            if let Some(existing) = pending_dns.values_mut().find(|q| q.domain == domain) {
                                existing.waiters.push(reply);
                                continue;
                            }

                            next_dns_txid = next_dns_txid.wrapping_add(1);
                            if next_dns_txid == 0 {
                                next_dns_txid = 1;
                            }
                            let txid = next_dns_txid;
                            match build_dns_a_query(txid, &domain) {
                                Ok(query_packet) => {
                                    let dns_ip = dns_list[0];
                                    let ep = IpEndpoint::new(
                                        IpAddress::Ipv4(Ipv4Address::from_octets(dns_ip.octets())),
                                        53,
                                    );
                                    let udp = sockets.get_mut::<UdpSocket>(dns_handle);
                                    let _ = udp.send_slice(&query_packet, ep);
                                    pending_dns.insert(
                                        txid,
                                        PendingDnsQuery {
                                            domain,
                                            query_packet,
                                            waiters: vec![reply],
                                            started_at: now_std,
                                            last_sent_at: now_std,
                                            server_idx: 0,
                                        },
                                    );
                                }
                                Err(err) => {
                                    let _ = reply.send(Err(err));
                                }
                            }
                        }
                    }
                }
                _ = tokio::time::sleep(poll_wait) => {
                    // smoltcp timer tick (retransmits, DNS retries, TIME_WAIT cleanup)
                }
            }

            // Inbound: read data from client channels into pending_to_send with backpressure
            for conn in active_conns.values_mut() {
                if let Some(rx) = conn.from_client_rx.as_mut() {
                    while conn.pending_to_send.len() < PENDING_UPLOAD_CAP_BYTES {
                        match rx.try_recv() {
                            Ok(data) => conn.pending_to_send.extend(data),
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                conn.client_write_closed = true;
                                conn.from_client_rx = None;
                                break;
                            }
                        }
                    }
                }
            }

            // Feed pending_to_send into smoltcp sockets, and propagate client EOF
            for conn in active_conns.values_mut() {
                let socket = sockets.get_mut::<TcpSocket>(conn.handle);
                while socket.is_active() && socket.may_send() && !conn.pending_to_send.is_empty() {
                    let (slice1, _) = conn.pending_to_send.as_slices();
                    if slice1.is_empty() {
                        break;
                    }
                    match socket.send_slice(slice1) {
                        Ok(0) | Err(_) => break,
                        Ok(sent) => {
                            conn.pending_to_send.drain(..sent);
                        }
                    }
                }
                if conn.client_write_closed
                    && conn.pending_to_send.is_empty()
                    && socket.may_send()
                {
                    socket.close();
                }
            }

            // Drive smoltcp interface
            let now = SmolInstant::now();
            iface.poll(now, &mut dev, &mut sockets);

            // Process incoming UDP DNS responses and manage DNS retries/timeouts
            let now_std = Instant::now();
            {
                let udp = sockets.get_mut::<UdpSocket>(dns_handle);
                while udp.can_recv() {
                    if let Ok((n, _meta)) = udp.recv_slice(&mut dns_rx_buf) {
                        if let Some((txid, result)) = parse_dns_a_response(&dns_rx_buf[..n]) {
                            if let Some(q) = pending_dns.remove(&txid) {
                                match result {
                                    Some((ip, ttl)) => {
                                        let clamped_ttl = ttl.clamp(30, 300) as u64;
                                        dns_cache.insert(
                                            q.domain,
                                            (ip, now_std + Duration::from_secs(clamped_ttl)),
                                        );
                                        for w in q.waiters {
                                            let _ = w.send(Ok(ip));
                                        }
                                    }
                                    None => {
                                        for w in q.waiters {
                                            let _ = w.send(Err(format!(
                                                "DNS lookup returned no IPv4 record for {}",
                                                q.domain
                                            )));
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        break;
                    }
                }

                let mut expired_dns = Vec::new();
                for (txid, q) in pending_dns.iter_mut() {
                    if now_std.duration_since(q.started_at) >= DNS_QUERY_TIMEOUT {
                        expired_dns.push(*txid);
                    } else if now_std.duration_since(q.last_sent_at) >= DNS_RETRY_INTERVAL {
                        q.server_idx = (q.server_idx + 1) % dns_list.len();
                        let dns_ip = dns_list[q.server_idx];
                        let ep = IpEndpoint::new(
                            IpAddress::Ipv4(Ipv4Address::from_octets(dns_ip.octets())),
                            53,
                        );
                        let _ = udp.send_slice(&q.query_packet, ep);
                        q.last_sent_at = now_std;
                    }
                }
                for txid in expired_dns {
                    if let Some(q) = pending_dns.remove(&txid) {
                        for w in q.waiters {
                            let _ = w.send(Err(format!(
                                "DNS lookup timed out for {}",
                                q.domain
                            )));
                        }
                    }
                }
            }

            // Check connection status & drain all available RX data from smoltcp to clients
            let mut to_remove = Vec::new();
            let mut need_repoll = !pending_dns.is_empty();
            for (cid, conn) in active_conns.iter_mut() {
                let socket = sockets.get_mut::<TcpSocket>(conn.handle);

                if let Some(reply) = conn.reply_sender.take() {
                    if socket.is_active() && socket.state() == State::Established {
                        let (to_client_tx, to_client_rx) = mpsc::channel::<Vec<u8>>(128);
                        let (from_client_tx, from_client_rx) = mpsc::channel::<Vec<u8>>(128);
                        conn.to_client_tx = Some(to_client_tx);
                        conn.from_client_rx = Some(from_client_rx);
                        let _ = reply.send(Ok(ProxyStream {
                            tx: from_client_tx,
                            rx: to_client_rx,
                            wake: stack_wake.clone(),
                        }));
                    } else if socket.state() == State::Closed || socket.state() == State::TimeWait {
                        let _ = reply.send(Err("smoltcp connection rejected by remote".to_string()));
                        to_remove.push(*cid);
                        continue;
                    } else {
                        conn.reply_sender = Some(reply);
                    }
                }

                if socket.is_active() && socket.may_recv() {
                    let mut client_rx_closed = false;
                    if let Some(tx) = conn.to_client_tx.as_ref() {
                        while socket.can_recv() {
                            match tx.try_reserve() {
                                Ok(permit) => match socket.recv_slice(&mut rx_scratch) {
                                    Ok(n) if n > 0 => {
                                        permit.send(rx_scratch[..n].to_vec());
                                        need_repoll = true;
                                    }
                                    _ => break,
                                },
                                Err(mpsc::error::TrySendError::Full(())) => {
                                    break;
                                }
                                Err(mpsc::error::TrySendError::Closed(())) => {
                                    client_rx_closed = true;
                                    break;
                                }
                            }
                        }
                    }
                    if client_rx_closed {
                        conn.to_client_tx = None;
                        socket.close();
                        need_repoll = true;
                    }
                } else if !socket.may_recv() && conn.to_client_tx.is_some() {
                    conn.to_client_tx = None;
                }

                if socket.state() == State::Closed || socket.state() == State::TimeWait {
                    to_remove.push(*cid);
                }
            }

            if need_repoll {
                iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            }

            while let Some(out_packet) = dev.tx_queue.pop_front() {
                if sstp_tx_packets.send(out_packet).await.is_err() {
                    break;
                }
            }

            for cid in to_remove {
                if let Some(conn) = active_conns.remove(&cid) {
                    sockets.remove(conn.handle);
                }
            }
        }
    });

    UserspaceStackHandle { cmd_tx }
}

fn rand_seed() -> u64 {
    use std::time::SystemTime;
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(123456789)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_query_and_response_codec() {
        let q = build_dns_a_query(0x1234, "example.com").unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[12..25], b"\x07example\x03com\x00");

        // Build a synthetic compressed RFC 1035 A-record reply -> 93.184.216.34 (TTL 120)
        let mut resp = q.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[7] = 1; // ANCOUNT=1
        resp.extend_from_slice(&[
            0xc0, 0x0c, // pointer to offset 12 ("example.com")
            0x00, 0x01, // TYPE A
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x00, 0x78, // TTL = 120
            0x00, 0x04, // RDLENGTH = 4
            93, 184, 216, 34,
        ]);

        let (txid, ans) = parse_dns_a_response(&resp).unwrap();
        assert_eq!(txid, 0x1234);
        assert_eq!(ans, Some((Ipv4Addr::new(93, 184, 216, 34), 120)));
    }

    #[tokio::test]
    async fn test_userspace_stack_bulk_transfer_integrity_and_speed() {
        let (to_client_stack_tx, to_client_stack_rx) = mpsc::channel::<Vec<u8>>(2048);
        let (from_client_stack_tx, mut from_client_stack_rx) = mpsc::channel::<Vec<u8>>(2048);
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(4);

        let stack = spawn_userspace_stack(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            &[[10, 0, 0, 1]],
            1400,
            to_client_stack_rx,
            from_client_stack_tx,
            shutdown_rx,
        );

        let total_bytes: usize = 4 * 1024 * 1024; // 4 MB
        let mut peer_shutdown_rx = shutdown_tx.subscribe();

        tokio::spawn(async move {
            let mut dev = QueueDevice::new(STACK_MTU);
            let mut config = Config::new(HardwareAddress::Ip);
            config.random_seed = 42;
            let mut iface = Interface::new(config, &mut dev, SmolInstant::now());
            iface.update_ip_addrs(|addrs| {
                addrs
                    .push(IpCidr::Ipv4(Ipv4Cidr::new(
                        Ipv4Address::new(10, 0, 0, 1),
                        24,
                    )))
                    .unwrap();
            });

            let mut sockets = SocketSet::new(vec![]);
            let mut server_sock = TcpSocket::new(
                SocketBuffer::new(vec![0; TCP_RX_BUFFER_BYTES]),
                SocketBuffer::new(vec![0; TCP_TX_BUFFER_BYTES]),
            );
            server_sock.set_nagle_enabled(false);
            server_sock.set_ack_delay(None);
            server_sock.listen(8080).unwrap();
            let handle = sockets.add(server_sock);

            let mut sent_bytes = 0usize;
            let chunk = vec![0xABu8; 32 * 1024];

            loop {
                tokio::select! {
                    _ = peer_shutdown_rx.recv() => break,
                    Some(pkt) = from_client_stack_rx.recv() => {
                        dev.rx_queue.push_back(pkt);
                        for _ in 1..MAX_RX_PACKET_BATCH {
                            match from_client_stack_rx.try_recv() {
                                Ok(p) => dev.rx_queue.push_back(p),
                                Err(_) => break,
                            }
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(2)) => {}
                }

                iface.poll(SmolInstant::now(), &mut dev, &mut sockets);

                let sock = sockets.get_mut::<TcpSocket>(handle);
                if sock.state() == State::Established {
                    while sent_bytes < total_bytes && sock.can_send() {
                        let rem = (total_bytes - sent_bytes).min(chunk.len());
                        match sock.send_slice(&chunk[..rem]) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => sent_bytes += n,
                        }
                    }
                    if sent_bytes >= total_bytes {
                        sock.close();
                    }
                }

                iface.poll(SmolInstant::now(), &mut dev, &mut sockets);

                while let Some(out_pkt) = dev.tx_queue.pop_front() {
                    if to_client_stack_tx.send(out_pkt).await.is_err() {
                        return;
                    }
                }
            }
        });

        let t0 = Instant::now();
        let mut stream = stack
            .dial("10.0.0.1:8080".parse().unwrap())
            .await
            .expect("dial peer smoltcp server");

        let mut received = 0usize;
        while let Some(data) = stream.rx.recv().await {
            assert!(data.iter().all(|&b| b == 0xAB));
            received += data.len();
            if stream.rx.len() >= 64 {
                stream.wake.notify_one();
            }
        }
        let elapsed = t0.elapsed();
        let _ = shutdown_tx.send(());

        assert_eq!(received, total_bytes, "must receive exact 4 MB without drops");
        let mbps = (received as f64 * 8.0) / elapsed.as_secs_f64() / 1_000_000.0;
        eprintln!(
            "Local userspace smoltcp stack transfer: {} bytes in {:.3}s ({:.1} Mbps)",
            received,
            elapsed.as_secs_f64(),
            mbps
        );
    }
}
