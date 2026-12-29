//! Pure-Rust async MS-SSTP protocol engine + userspace PPP state machine.
//!
//! Supports full MS-SSTP features across SoftEther/VPNGate, MikroTik, and Windows RRAS:
//! - TLS 1.2/1.3 with optional system/WebPKI verification, custom CA PEM, and custom SNI
//! - `SSTP_DUPLEX_POST` with `SSTPCORRELATIONID`
//! - `CALL_CONNECT_REQUEST` retries, `ATTR_STATUS_INFO` decoding, SHA-256 / SHA-1 CryptoBinding
//! - PPP LCP (MRU, Magic Number, CONF_NAK/CONF_REJ, Echo, Terminate, Code-Reject, Protocol-Reject)
//! - PPP Authentication: EAP-MSCHAPv2 (`0xc227` Type 26), CHAP-MSCHAPv2 (`0xc223`), and PAP (`0xc023`)
//! - PPP IPCP (dynamic or static IPv4 request, peer gateway, primary/secondary DNS)
//! - Coalesced 16 KB zero-alloc outbound TLS writes, 64 KB buffered reads, and dead-peer watchdog
//!
//! Protocol state machine & EAP-MSCHAPv2 flows informed by `kittoku/Open-SSTP-Client` (MIT)
//! and `darojatun/sstp-client` (MIT).

use crate::mschap;
use crate::upstream::{connect_tcp, UpstreamProxy};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError, ProtocolVersion,
    SignatureScheme,
};
use std::collections::VecDeque;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

const SSTP_URI: &str = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/";
const SSTP_VERSION: u8 = 0x10;
pub const DEFAULT_TUNNEL_MTU: u16 = 1400;
// SoftEther SSTP/PPP servers enforce a 20s idle timeout (`SSTP_TIMEOUT` / `PPP_DATA_TIMEOUT`);
// 10s keepalives leave safe margin on congested high-RTT links.
pub const DEFAULT_KEEPALIVE_SECS: u64 = 10;

// MS-SSTP control message types
const MSG_CONNECT_REQUEST: u16 = 1;
const MSG_CONNECT_ACK: u16 = 2;
const MSG_CONNECT_NAK: u16 = 3;
const MSG_CONNECTED: u16 = 4;
const MSG_ABORT: u16 = 5;
const MSG_DISCONNECT: u16 = 6;
const MSG_DISCONNECT_ACK: u16 = 7;
const MSG_ECHO_REQUEST: u16 = 8;
const MSG_ECHO_RESPONSE: u16 = 9;

// MS-SSTP attribute IDs
const ATTR_ENCAP_PROTO: u8 = 1;
const ATTR_STATUS_INFO: u8 = 2;
const ATTR_CRYPTO_BINDING: u8 = 3;
const ATTR_CRYPTO_BINDING_REQ: u8 = 4;
const PROTOCOL_PPP: u8 = 1;

// PPP protocol IDs
const PPP_LCP: u16 = 0xc021;
const PPP_PAP: u16 = 0xc023;
const PPP_CHAP: u16 = 0xc223;
const PPP_EAP: u16 = 0xc227;
const PPP_IPCP: u16 = 0x8021;
const PPP_IP: u16 = 0x0021;

// EAP codes and types (RFC 3748 + EAP-MSCHAPv2)
const EAP_CODE_REQUEST: u8 = 1;
const EAP_CODE_RESPONSE: u8 = 2;
const EAP_CODE_SUCCESS: u8 = 3;
const EAP_CODE_FAILURE: u8 = 4;

const EAP_TYPE_IDENTITY: u8 = 1;
const EAP_TYPE_NOTIFICATION: u8 = 2;
const EAP_TYPE_NAK: u8 = 3;
const EAP_TYPE_TLS: u8 = 13;
const EAP_TYPE_MSCHAPV2: u8 = 26;

// RFC 5216 EAP-TLS flags (matches SoftEther `Proto_PPP.h`)
const EAP_TLS_FLAG_LENGTH: u8 = 1 << 7;
const EAP_TLS_FLAG_MORE: u8 = 1 << 6;
const EAP_TLS_FLAG_START: u8 = 1 << 5;

const LCP_IDX: usize = 0;
const IPCP_IDX: usize = 1;

type PppOpt = (u8, Vec<u8>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    /// Accept EAP-TLS (when client cert provided), EAP-MSCHAPv2, CHAP-MSCHAPv2, CHAP-MD5, or PAP.
    Auto,
    EapTls,
    EapMsChapV2,
    MsChapV2,
    ChapMd5,
    Pap,
}

impl AuthMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(AuthMode::Auto),
            "eap-tls" | "tls" => Ok(AuthMode::EapTls),
            "eap" | "eap-mschapv2" => Ok(AuthMode::EapMsChapV2),
            "mschapv2" | "chap" | "chap-mschapv2" => Ok(AuthMode::MsChapV2),
            "chap-md5" | "md5" => Ok(AuthMode::ChapMd5),
            "pap" => Ok(AuthMode::Pap),
            other => Err(format!(
                "unsupported auth mode '{}': expected auto, eap-tls, eap, mschapv2, chap-md5, or pap",
                other
            )),
        }
    }

    fn allows_eap(self) -> bool {
        matches!(self, AuthMode::Auto | AuthMode::EapTls | AuthMode::EapMsChapV2)
    }

    fn allows_mschapv2(self) -> bool {
        matches!(self, AuthMode::Auto | AuthMode::MsChapV2)
    }

    fn allows_chap_md5(self) -> bool {
        matches!(self, AuthMode::Auto | AuthMode::ChapMd5)
    }

    fn allows_pap(self) -> bool {
        matches!(self, AuthMode::Auto | AuthMode::Pap)
    }
}

#[derive(Debug, Clone)]
pub struct SstpOptions {
    pub username: String,
    pub password: String,
    pub auth_mode: AuthMode,
    pub mtu: u16,
    pub static_ip: Option<[u8; 4]>,
    pub http_host: Option<String>,
    pub no_tls: bool,
    pub verify_cert: bool,
    pub ca_cert: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    pub keepalive_secs: u64,
}

impl Default for SstpOptions {
    fn default() -> Self {
        Self {
            username: "vpn".to_string(),
            password: "vpn".to_string(),
            auth_mode: AuthMode::Auto,
            mtu: DEFAULT_TUNNEL_MTU,
            static_ip: None,
            http_host: None,
            no_tls: false,
            verify_cert: false,
            ca_cert: None,
            client_cert: None,
            client_key: None,
            keepalive_secs: DEFAULT_KEEPALIVE_SECS,
        }
    }
}

#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

pub struct SstpSession {
    pub assigned_ip: [u8; 4],
    pub gateway_ip: [u8; 4],
    pub dns1: [u8; 4],
    pub dns2: [u8; 4],
    pub mtu: u16,
    pub auth_method: &'static str,
    pub tx_packets: mpsc::Sender<Vec<u8>>,
    pub rx_packets: mpsc::Receiver<Vec<u8>>,
    pub shutdown_tx: tokio::sync::broadcast::Sender<()>,
}

/// Cross-platform cryptographic random bytes via `ring` (Linux, Android, macOS, Windows).
fn fill_random(buf: &mut [u8]) {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    if provider.secure_random.fill(buf).is_ok() {
        return;
    }
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    let mut x = (t as u64) | 1;
    for b in buf.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
}

fn uuid_v4() -> String {
    let mut b = [0u8; 16];
    fill_random(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

pub fn encode_sstp_control(msg: u16, attrs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut total_len = 8;
    for (_, val) in attrs {
        total_len += 4 + val.len();
    }
    let mut buf = Vec::with_capacity(total_len);
    buf.push(SSTP_VERSION);
    buf.push(1); // Control
    buf.extend_from_slice(&((total_len as u16) & 0x0fff).to_be_bytes());
    buf.extend_from_slice(&msg.to_be_bytes());
    buf.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    for (attr_id, val) in attrs {
        buf.push(0);
        buf.push(*attr_id);
        let attr_len = (4 + val.len()) as u16;
        buf.extend_from_slice(&attr_len.to_be_bytes());
        buf.extend_from_slice(val);
    }
    buf
}

pub fn encode_sstp_data(payload: &[u8]) -> Vec<u8> {
    let total_len = 4 + payload.len();
    let mut buf = Vec::with_capacity(total_len);
    buf.push(SSTP_VERSION);
    buf.push(0); // Data
    buf.extend_from_slice(&((total_len as u16) & 0x0fff).to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

#[inline]
fn append_sstp_ipv4_frame(buf: &mut Vec<u8>, ipv4_packet: &[u8]) {
    // 4-byte SSTP data header + 4-byte PPP IPv4 header (0xff 0x03 0x00 0x21)
    let total_len = ((8 + ipv4_packet.len()) as u16) & 0x0fff;
    let [len_hi, len_lo] = total_len.to_be_bytes();
    buf.extend_from_slice(&[SSTP_VERSION, 0, len_hi, len_lo, 0xff, 0x03, 0x00, 0x21]);
    buf.extend_from_slice(ipv4_packet);
}

pub fn encode_ppp(proto: u16, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.push(0xff);
    buf.push(0x03);
    buf.extend_from_slice(&proto.to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

pub fn encode_ppp_control(code: u8, id: u8, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.push(code);
    buf.push(id);
    let len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

fn enc_opts(opts: &[PppOpt]) -> Vec<u8> {
    let mut out = Vec::new();
    for (t, v) in opts {
        out.push(*t);
        out.push((v.len() + 2) as u8);
        out.extend_from_slice(v);
    }
    out
}

fn dec_opts(b: &[u8]) -> Option<Vec<PppOpt>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if i + 2 > b.len() {
            return None;
        }
        let l = b[i + 1] as usize;
        if l < 2 || i + l > b.len() {
            return None;
        }
        out.push((b[i], b[i + 2..i + l].to_vec()));
        i += l;
    }
    Some(out)
}

fn parse_sstp_attrs(p: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut v = Vec::new();
    let mut i = 0;
    while i + 4 <= p.len() {
        let id = p[i + 1];
        let l = (((p[i + 2] & 0x0f) as usize) << 8) | p[i + 3] as usize;
        if l < 4 || i + l > p.len() {
            break;
        }
        v.push((id, p[i + 4..i + l].to_vec()));
        i += l;
    }
    v
}

/// Decode MS-SSTP `ATTR_STATUS_INFO` (section 2.2.7 / accel-ppp `sstp_prot.h`).
fn decode_status_info(attrs: &[(u8, Vec<u8>)]) -> Option<String> {
    let (_, val) = attrs.iter().find(|(id, v)| *id == ATTR_STATUS_INFO && v.len() >= 8)?;
    let target_attr = val[3];
    let status = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
    let label = match status {
        0 => "NO_ERROR",
        1 => "DUPLICATE_ATTRIBUTE",
        2 => "UNRECOGNIZED_ATTRIBUTE",
        3 => "INVALID_ATTRIB_VALUE_LENGTH",
        4 => "VALUE_NOT_SUPPORTED",
        5 => "UNACCEPTED_FRAME_RECEIVED",
        6 => "RETRY_COUNT_EXCEEDED",
        7 => "INVALID_FRAME_RECEIVED",
        8 => "NEGOTIATION_TIMEOUT",
        9 => "ATTRIB_NOT_SUPPORTED_IN_MSG",
        10 => "REQUIRED_ATTRIBUTE_MISSING",
        11 => "STATUS_INFO_NOT_SUPPORTED_IN_MSG",
        _ => "UNKNOWN_STATUS",
    };
    Some(format!("{}(0x{:08x}, attr={})", label, status, target_attr))
}

fn opt_ip(opts: &[PppOpt], t: u8) -> [u8; 4] {
    opts.iter()
        .find(|o| o.0 == t)
        .and_then(|o| <[u8; 4]>::try_from(o.1.as_slice()).ok())
        .unwrap_or([0; 4])
}

fn set_opt(opts: &mut [PppOpt], t: u8, v: Vec<u8>) {
    if let Some(o) = opts.iter_mut().find(|o| o.0 == t) {
        o.1 = v;
    }
}

pub async fn read_sstp_packet<R: AsyncReadExt + Unpin>(
    stream: &mut R,
) -> Result<(bool, Vec<u8>), String> {
    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| e.to_string())?;
    if header[0] != SSTP_VERSION {
        return Err(format!("Invalid SSTP version 0x{:02x}", header[0]));
    }
    let is_control = (header[1] & 1) != 0;
    // Per MS-SSTP 2.2.1, the top 4 bits of the 16-bit length field are reserved.
    let len = u16::from_be_bytes([header[2] & 0x0f, header[3]]) as usize;
    if len < 4 {
        return Err("Packet too short".to_string());
    }
    let mut body = vec![0u8; len - 4];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|e| e.to_string())?;
    Ok((is_control, body))
}

fn load_pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let iter = CertificateDer::pem_file_iter(path)
        .map_err(|e| format!("Failed to read certificate '{}': {}", path.display(), e))?;
    let mut certs = Vec::new();
    for cert_res in iter {
        let cert = cert_res
            .map_err(|e| format!("Failed to parse PEM certificate '{}': {}", path.display(), e))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(format!("No certificates found in '{}'", path.display()));
    }
    Ok(certs)
}

fn build_tls_config(options: &SstpOptions) -> Result<ClientConfig, String> {
    build_tls_config_inner(options, false)
}

fn build_eap_tls_config(options: &SstpOptions) -> Result<Option<Arc<ClientConfig>>, String> {
    match (&options.client_cert, &options.client_key) {
        (Some(_), Some(_)) => Ok(Some(Arc::new(build_tls_config_inner(options, true)?))),
        (Some(_), None) | (None, Some(_)) => Err(
            "Both --client-cert and --client-key must be specified for EAP-TLS".to_string(),
        ),
        (None, None) => {
            if options.auth_mode == AuthMode::EapTls {
                Err("--auth eap-tls requires --client-cert <PEM> and --client-key <PEM>".to_string())
            } else {
                Ok(None)
            }
        }
    }
}

fn build_tls_config_inner(options: &SstpOptions, with_client_auth: bool) -> Result<ClientConfig, String> {
    // Intentionally use `ring` instead of `aws-lc-rs` to preserve pure-Rust
    // cross-compilation across all 12 CI targets (including Android NDK & musl).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed to configure TLS protocol versions: {}", e))?;

    let client_auth_pair = if with_client_auth {
        let cert_path = options
            .client_cert
            .as_deref()
            .ok_or_else(|| "Missing --client-cert for EAP-TLS".to_string())?;
        let key_path = options
            .client_key
            .as_deref()
            .ok_or_else(|| "Missing --client-key for EAP-TLS".to_string())?;
        let certs = load_pem_certs(cert_path)?;
        let key = PrivateKeyDer::from_pem_file(key_path).map_err(|e| {
            format!("Failed to load private key '{}': {}", key_path.display(), e)
        })?;
        Some((certs, key))
    } else {
        None
    };

    let finish_auth =
        |b: rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>| -> Result<ClientConfig, String> {
            match client_auth_pair {
                Some((certs, key)) => b
                    .with_client_auth_cert(certs, key)
                    .map_err(|e| format!("Invalid client certificate/key: {}", e)),
                None => Ok(b.with_no_client_auth()),
            }
        };

    if let Some(ref ca_path) = options.ca_cert {
        let mut root_store = rustls::RootCertStore::empty();
        for cert in load_pem_certs(ca_path)? {
            root_store
                .add(cert)
                .map_err(|e| format!("Invalid CA certificate '{}': {}", ca_path.display(), e))?;
        }
        finish_auth(builder.with_root_certificates(root_store))
    } else if options.verify_cert {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        finish_auth(builder.with_root_certificates(root_store))
    } else {
        let mut cfg = finish_auth(builder.with_root_certificates(rustls::RootCertStore::empty()))?;
        cfg.dangerous()
            .set_certificate_verifier(Arc::new(NoCertVerifier));
        Ok(cfg)
    }
}

struct EapTlsState {
    conn: ClientConnection,
    rx_buf: Vec<u8>,
    tx_queue: VecDeque<u8>,
    tx_total_len: Option<u32>,
    handshake_complete: bool,
}

impl EapTlsState {
    fn new(tls_cfg: Arc<ClientConfig>, sni: &str) -> Result<Self, String> {
        let server_name = ServerName::try_from(sni.to_string())
            .map_err(|e| format!("Invalid EAP-TLS SNI '{}': {}", sni, e))?;
        let conn = ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| format!("Failed to initialize EAP-TLS connection: {}", e))?;
        Ok(Self {
            conn,
            rx_buf: Vec::new(),
            tx_queue: VecDeque::new(),
            tx_total_len: None,
            handshake_complete: false,
        })
    }

    fn drain_outbound(&mut self) -> Result<(), String> {
        let mut out = Vec::new();
        while self.conn.wants_write() {
            self.conn
                .write_tls(&mut out)
                .map_err(|e| format!("EAP-TLS write_tls failed: {}", e))?;
        }
        if !out.is_empty() {
            let total = (self.tx_queue.len() + out.len()) as u32;
            self.tx_queue.extend(out);
            self.tx_total_len = Some(total);
        }
        Ok(())
    }

    fn export_hlak(&self) -> Result<[u8; 32], String> {
        let mut msk = [0u8; 64];
        if self.conn.protocol_version() == Some(ProtocolVersion::TLSv1_3) {
            // RFC 9190 Section 2.3 (EAP-TLS 1.3): label + 1-byte EAP Type (0x0d) context
            self.conn
                .export_keying_material(&mut msk, b"EXPORTER_EAP_TLS_Key_Material", Some(&[EAP_TYPE_TLS]))
                .map_err(|e| format!("EAP-TLS 1.3 key export failed: {}", e))?;
        } else {
            // RFC 5216 Section 2.3 (EAP-TLS 1.2)
            self.conn
                .export_keying_material(&mut msk, b"client EAP encryption", None)
                .map_err(|e| format!("EAP-TLS 1.2 key export failed: {}", e))?;
        }
        let mut hlak = [0u8; 32];
        hlak.copy_from_slice(&msk[..32]);
        Ok(hlak)
    }

    /// Build the next EAP-TLS Response payload (starting with `EAP_TYPE_TLS`).
    fn next_response_payload(&mut self, max_mtu: u16) -> Vec<u8> {
        if self.tx_queue.is_empty() {
            // Empty EAP-TLS ACK
            return vec![EAP_TYPE_TLS, 0x00];
        }
        // SoftEther `Proto_PPP.c:3915` max fragment size: MRU - 14 bytes (PPP+EAP+flags+len)
        let max_frag = (max_mtu as usize).saturating_sub(20).max(256);
        let include_len = self.tx_total_len.take();
        let overhead = if include_len.is_some() { 4 } else { 0 };
        let chunk_len = self.tx_queue.len().min(max_frag.saturating_sub(overhead));
        let more = chunk_len < self.tx_queue.len();

        let mut flags = 0u8;
        if include_len.is_some() {
            flags |= EAP_TLS_FLAG_LENGTH;
        }
        if more {
            flags |= EAP_TLS_FLAG_MORE;
        }

        let mut payload = Vec::with_capacity(2 + overhead + chunk_len);
        payload.push(EAP_TYPE_TLS);
        payload.push(flags);
        if let Some(total) = include_len {
            payload.extend_from_slice(&total.to_be_bytes());
        }
        for _ in 0..chunk_len {
            if let Some(b) = self.tx_queue.pop_front() {
                payload.push(b);
            }
        }
        payload
    }
}

struct ProtoConfig {
    username: String,
    password: String,
    auth_mode: AuthMode,
    mtu: u16,
    static_ip: Option<[u8; 4]>,
    sni: String,
    eap_tls_cfg: Option<Arc<ClientConfig>>,
    cert_sha1: [u8; 20],
    cert_sha256: [u8; 32],
}

#[derive(Debug, Clone)]
struct IpInfo {
    local: [u8; 4],
    peer: [u8; 4],
    dns1: [u8; 4],
    dns2: [u8; 4],
    mtu: u16,
    auth_method: &'static str,
}

#[derive(Debug)]
enum ProtoEvent {
    IpUp(IpInfo),
    Closed(String),
}

struct CpState {
    proto: u16,
    opts: Vec<PppOpt>,
    id: u8,
    local_ok: bool,
    peer_ok: bool,
    open: bool,
    active: bool,
    sent_at: Option<Instant>,
    tries: u32,
    naks: u32,
}

impl CpState {
    fn new(proto: u16) -> Self {
        Self {
            proto,
            opts: Vec::new(),
            id: 0,
            local_ok: false,
            peer_ok: false,
            open: false,
            active: false,
            sent_at: None,
            tries: 0,
            naks: 0,
        }
    }
}

enum Verdict {
    Ack,
    Nak(Vec<PppOpt>),
    Rej(Vec<PppOpt>),
}

/// Pure MS-SSTP + PPP state machine (LCP, EAP-MSCHAPv2 / CHAP-MSCHAPv2 / PAP, IPCP, Protocol-Reject).
struct SstpProto {
    cfg: ProtoConfig,
    tx: Vec<u8>,
    events: Vec<ProtoEvent>,
    ip_out: Vec<Vec<u8>>,
    ip_up: bool,
    closed: bool,
    started: Instant,
    last_rx: Instant,

    sstp_ack_received: bool,
    sstp_req_sent_at: Option<Instant>,
    sstp_req_tries: u32,
    sha256: bool,
    nonce: [u8; 32],

    magic: u32,
    cps: [CpState; 2],
    next_id: u8,
    peer_mru: u16,
    auth_proto: u16,
    chap_algo: u8,
    auth_naks: u32,
    authenticated: bool,
    chap_expected: Option<String>,
    chap_hlak: [u8; 32],
    eap_challenge_id: u8,
    eap_result_acceptable: bool,
    eap_used_tls: bool,
    eap_tls: Option<EapTlsState>,
    peer_ip: [u8; 4],
}

impl SstpProto {
    fn new(cfg: ProtoConfig) -> Self {
        let mut m = [0u8; 4];
        loop {
            fill_random(&mut m);
            if u32::from_be_bytes(m) != 0 {
                break;
            }
        }
        let now = Instant::now();
        Self {
            cfg,
            tx: Vec::new(),
            events: Vec::new(),
            ip_out: Vec::new(),
            ip_up: false,
            closed: false,
            started: now,
            last_rx: now,
            sstp_ack_received: false,
            sstp_req_sent_at: None,
            sstp_req_tries: 0,
            sha256: true,
            nonce: [0; 32],
            magic: u32::from_be_bytes(m),
            cps: [CpState::new(PPP_LCP), CpState::new(PPP_IPCP)],
            next_id: 1,
            peer_mru: 1500,
            auth_proto: 0,
            chap_algo: 0,
            auth_naks: 0,
            authenticated: false,
            chap_expected: None,
            chap_hlak: [0; 32],
            eap_challenge_id: 0,
            eap_result_acceptable: false,
            eap_used_tls: false,
            eap_tls: None,
            peer_ip: [0; 4],
        }
    }

    fn start(&mut self) {
        self.started = Instant::now();
        self.last_rx = self.started;
        self.send_connect_request();
    }

    fn send_connect_request(&mut self) {
        let p = encode_sstp_control(
            MSG_CONNECT_REQUEST,
            &[(ATTR_ENCAP_PROTO, vec![0x00, PROTOCOL_PPP])],
        );
        self.tx.extend_from_slice(&p);
        self.sstp_req_sent_at = Some(Instant::now());
        self.sstp_req_tries += 1;
    }

    fn close(&mut self, why: String) {
        if !self.closed {
            self.closed = true;
            self.events.push(ProtoEvent::Closed(why));
        }
    }

    fn on_packet(&mut self, is_ctrl: bool, body: &[u8]) {
        if self.closed {
            return;
        }
        self.last_rx = Instant::now();
        if is_ctrl {
            self.on_control(body);
        } else {
            self.on_ppp(body);
        }
    }

    fn on_control(&mut self, p: &[u8]) {
        if p.len() < 4 {
            return;
        }
        let msg = u16::from_be_bytes([p[0], p[1]]);
        let attrs = parse_sstp_attrs(&p[4..]);
        match msg {
            MSG_CONNECT_ACK => {
                if self.sstp_ack_received {
                    return;
                }
                self.sstp_ack_received = true;
                self.sstp_req_sent_at = None;
                match attrs
                    .iter()
                    .find(|a| a.0 == ATTR_CRYPTO_BINDING_REQ && a.1.len() >= 36)
                {
                    Some((_, v)) => {
                        let mask = v[3];
                        self.nonce.copy_from_slice(&v[4..36]);
                        if mask & 0x02 != 0 {
                            self.sha256 = true;
                        } else if mask & 0x01 != 0 {
                            self.sha256 = false;
                        } else {
                            self.close(format!(
                                "server offered no supported hash protocol (0x{:02x})",
                                mask
                            ));
                            return;
                        }
                    }
                    None => {
                        self.sha256 = false;
                    }
                }
                self.start_lcp();
            }
            MSG_CONNECT_NAK => {
                let detail = decode_status_info(&attrs)
                    .map(|s| format!(": {}", s))
                    .unwrap_or_default();
                self.close(format!("server rejected SSTP call (CALL_CONNECT_NAK){}", detail));
            }
            MSG_ABORT => {
                let detail = decode_status_info(&attrs)
                    .map(|s| format!(": {}", s))
                    .unwrap_or_default();
                self.close(format!("server aborted SSTP call (CALL_ABORT){}", detail));
            }
            MSG_DISCONNECT => {
                let ack = encode_sstp_control(MSG_DISCONNECT_ACK, &[]);
                self.tx.extend_from_slice(&ack);
                let detail = decode_status_info(&attrs)
                    .map(|s| format!(": {}", s))
                    .unwrap_or_default();
                self.close(format!("server disconnected SSTP call{}", detail));
            }
            MSG_DISCONNECT_ACK => self.close("disconnected".into()),
            MSG_ECHO_REQUEST => {
                let resp = encode_sstp_control(MSG_ECHO_RESPONSE, &[]);
                self.tx.extend_from_slice(&resp);
            }
            _ => {}
        }
    }

    fn send_connected(&mut self) {
        let sha256 = self.sha256;
        let mut val = vec![0u8; 100];
        val[3] = if sha256 { 2 } else { 1 };
        val[4..36].copy_from_slice(&self.nonce);
        if sha256 {
            val[36..68].copy_from_slice(&self.cfg.cert_sha256);
        } else {
            val[36..56].copy_from_slice(&self.cfg.cert_sha1);
        }
        let mut pkt = encode_sstp_control(MSG_CONNECTED, &[(ATTR_CRYPTO_BINDING, val)]);
        debug_assert_eq!(pkt.len(), 112);
        let key = mschap::cmk(&self.chap_hlak, sha256);
        let mac = mschap::cmac(&key, &pkt, sha256);
        pkt[80..80 + mac.len()].copy_from_slice(&mac);
        self.tx.extend_from_slice(&pkt);
    }

    fn send_ppp(&mut self, proto: u16, payload: &[u8]) {
        let frame = encode_ppp(proto, payload);
        let pkt = encode_sstp_data(&frame);
        self.tx.extend_from_slice(&pkt);
    }

    fn send_cp(&mut self, proto: u16, code: u8, id: u8, data: &[u8]) {
        let cp = encode_ppp_control(code, id, data);
        self.send_ppp(proto, &cp);
    }

    fn new_id(&mut self) -> u8 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }

    fn on_ppp(&mut self, frame: &[u8]) {
        let mut f = frame;
        if f.len() >= 2 && f[0] == 0xff && f[1] == 0x03 {
            f = &f[2..];
        }
        if f.is_empty() {
            return;
        }
        // Support both 1-byte compressed PPP protocol field and standard 2-byte field.
        let (proto, payload) = if f[0] & 1 == 1 {
            (f[0] as u16, &f[1..])
        } else if f.len() >= 2 {
            (u16::from_be_bytes([f[0], f[1]]), &f[2..])
        } else {
            return;
        };

        match proto {
            PPP_LCP => self.cp_input(LCP_IDX, payload),
            PPP_PAP => self.pap_input(payload),
            PPP_CHAP => self.chap_input(payload),
            PPP_EAP => self.eap_input(payload),
            PPP_IPCP => {
                if self.authenticated {
                    self.cp_input(IPCP_IDX, payload);
                }
            }
            PPP_IP => {
                if self.ip_up {
                    self.ip_out.push(payload.to_vec());
                }
            }
            p if p >= 0x8000 && self.cps[LCP_IDX].open => {
                // Reject unsupported NCPs (IPv6CP 0x8057, CCP/MPPE 0x80fd, etc.) per RFC 1661.
                let mut d = p.to_be_bytes().to_vec();
                d.extend_from_slice(&payload[..payload.len().min(64)]);
                let id = self.new_id();
                self.send_cp(PPP_LCP, 8, id, &d);
            }
            _ => {}
        }
    }

    fn start_lcp(&mut self) {
        let mru = self.cfg.mtu;
        // SoftEther's `PPPProcessLCPRequestPacket` only supports MRU (1) and Auth (3)
        // and rejects Magic Number (5); sending only MRU saves a full RTT on VPNGate/SoftEther
        // while keeping `self.magic` for RFC 1661 LCP Echo-Request/Echo-Reply.
        self.cps[LCP_IDX].opts = vec![(1, mru.to_be_bytes().to_vec())];
        self.send_conf_req(LCP_IDX, false);
    }

    fn send_conf_req(&mut self, k: usize, bump: bool) {
        if bump {
            self.cps[k].id = self.cps[k].id.wrapping_add(1);
        }
        let proto = self.cps[k].proto;
        let id = self.cps[k].id;
        let data = enc_opts(&self.cps[k].opts);
        self.cps[k].sent_at = Some(Instant::now());
        self.cps[k].tries += 1;
        self.cps[k].active = true;
        self.send_cp(proto, 1, id, &data);
    }

    fn resend_after_change(&mut self, k: usize) {
        self.cps[k].local_ok = false;
        self.cps[k].tries = 0;
        self.cps[k].naks += 1;
        if self.cps[k].naks > 20 {
            self.close("PPP negotiation failed to converge".into());
            return;
        }
        self.send_conf_req(k, true);
    }

    fn cp_input(&mut self, k: usize, d: &[u8]) {
        if d.len() < 4 {
            return;
        }
        let code = d[0];
        let id = d[1];
        let len = (u16::from_be_bytes([d[2], d[3]]) as usize).min(d.len());
        if len < 4 {
            return;
        }
        let body = d[4..len].to_vec();
        let proto = self.cps[k].proto;

        match code {
            1 => self.conf_req(k, id, &body),
            2 => {
                if id == self.cps[k].id {
                    self.cps[k].local_ok = true;
                    self.cps[k].sent_at = None;
                    self.cps[k].tries = 0;
                    self.cp_check_open(k);
                }
            }
            3 => {
                if id == self.cps[k].id {
                    self.conf_nak(k, &body);
                }
            }
            4 => {
                if id == self.cps[k].id {
                    self.conf_rej(k, &body);
                }
            }
            5 => {
                // Terminate-Request -> reply with Terminate-Ack
                self.send_cp(proto, 6, id, &[]);
                self.close("server terminated the PPP link".into());
            }
            6 => {}
            9 if k == LCP_IDX => {
                // LCP Echo-Request -> MUST reply with Echo-Reply + our magic number
                let mut r = self.magic.to_be_bytes().to_vec();
                if body.len() > 4 {
                    r.extend_from_slice(&body[4..]);
                }
                self.send_cp(PPP_LCP, 10, id, &r);
            }
            7 | 8 | 10 | 11 | 12 => {
                // Code-Reject (7), Protocol-Reject (8), Echo-Reply (10),
                // Discard-Request (11), Identification (12, RFC 1570 / SoftEther): ignore silently.
            }
            _ => {
                if k == LCP_IDX {
                    let r = d[..len.min(64)].to_vec();
                    let nid = self.new_id();
                    self.send_cp(PPP_LCP, 7, nid, &r);
                }
            }
        }
    }

    fn conf_req(&mut self, k: usize, id: u8, body: &[u8]) {
        let opts = match dec_opts(body) {
            Some(o) => o,
            None => return,
        };
        // SoftEther may re-issue LCP CONF_REQ (e.g. falling back from EAP to MS-CHAPv2 after EAP_NAK);
        // allow LCP to re-open cleanly so auth transitions to the newly negotiated protocol.
        if k == LCP_IDX && self.cps[k].open && !self.authenticated {
            self.cps[k].open = false;
        }
        let verdict = if k == LCP_IDX {
            self.lcp_decide(&opts)
        } else {
            self.ipcp_decide(&opts)
        };
        let proto = self.cps[k].proto;
        match verdict {
            Verdict::Ack => {
                self.send_cp(proto, 2, id, body);
                self.cps[k].peer_ok = true;
                self.cp_check_open(k);
            }
            Verdict::Nak(o) => {
                self.send_cp(proto, 3, id, &enc_opts(&o));
                self.cps[k].peer_ok = false;
            }
            Verdict::Rej(o) => {
                self.send_cp(proto, 4, id, &enc_opts(&o));
                self.cps[k].peer_ok = false;
            }
        }
    }

    fn lcp_decide(&mut self, opts: &[PppOpt]) -> Verdict {
        let mut rej = Vec::new();
        let mut nak = Vec::new();
        let mut auth = 0u16;
        let mut chap_algo = 0u8;
        let mut mru = None;
        let mode = self.cfg.auth_mode;

        for (t, v) in opts {
            match *t {
                1 if v.len() == 2 => mru = Some(u16::from_be_bytes([v[0], v[1]])),
                3 => {
                    let offered_eap = v.len() == 2 && v[0] == 0xc2 && v[1] == 0x27;
                    let offered_mschapv2 =
                        v.len() == 3 && v[0] == 0xc2 && v[1] == 0x23 && v[2] == 0x81;
                    let offered_chap_md5 =
                        v.len() == 3 && v[0] == 0xc2 && v[1] == 0x23 && v[2] == 0x05;
                    let offered_pap = v.len() == 2 && v[0] == 0xc0 && v[1] == 0x23;

                    if offered_eap && mode.allows_eap() {
                        auth = PPP_EAP;
                    } else if offered_mschapv2 && mode.allows_mschapv2() {
                        auth = PPP_CHAP;
                        chap_algo = 0x81;
                    } else if offered_chap_md5 && mode.allows_chap_md5() {
                        if mode == AuthMode::ChapMd5 || self.auth_naks >= 1 {
                            auth = PPP_CHAP;
                            chap_algo = 0x05;
                        } else {
                            self.auth_naks += 1;
                            nak.push((3u8, vec![0xc2, 0x23, 0x81]));
                        }
                    } else if offered_pap && mode.allows_pap() {
                        if mode == AuthMode::Pap || self.auth_naks >= 1 {
                            auth = PPP_PAP;
                        } else {
                            self.auth_naks += 1;
                            nak.push((3u8, vec![0xc2, 0x23, 0x81]));
                        }
                    } else {
                        self.auth_naks += 1;
                        if self.auth_naks > 6 {
                            self.close(
                                "server does not support any enabled auth protocol (EAP-MSCHAPv2 / MS-CHAPv2 / CHAP-MD5 / PAP)"
                                    .into(),
                            );
                        }
                        let suggestion = match mode {
                            AuthMode::EapTls | AuthMode::EapMsChapV2 => vec![0xc2, 0x27],
                            AuthMode::MsChapV2 => vec![0xc2, 0x23, 0x81],
                            AuthMode::ChapMd5 => vec![0xc2, 0x23, 0x05],
                            AuthMode::Pap => vec![0xc0, 0x23],
                            AuthMode::Auto => {
                                if self.cfg.eap_tls_cfg.is_some() && self.auth_naks == 1 {
                                    vec![0xc2, 0x27]
                                } else {
                                    match self.auth_naks {
                                        1 => vec![0xc2, 0x23, 0x81],
                                        2 => vec![0xc2, 0x27],
                                        3 => vec![0xc2, 0x23, 0x05],
                                        _ => vec![0xc0, 0x23],
                                    }
                                }
                            }
                        };
                        nak.push((3u8, suggestion));
                    }
                }
                5 if v.len() == 4 => {}
                _ => rej.push((*t, v.clone())),
            }
        }

        if !rej.is_empty() {
            Verdict::Rej(rej)
        } else if !nak.is_empty() {
            Verdict::Nak(nak)
        } else {
            self.auth_proto = auth;
            self.chap_algo = chap_algo;
            if let Some(m) = mru {
                self.peer_mru = m;
            }
            Verdict::Ack
        }
    }

    fn ipcp_decide(&mut self, opts: &[PppOpt]) -> Verdict {
        let mut rej = Vec::new();
        let mut ip = None;
        for (t, v) in opts {
            match *t {
                3 if v.len() == 4 => ip = Some([v[0], v[1], v[2], v[3]]),
                _ => rej.push((*t, v.clone())),
            }
        }
        if !rej.is_empty() {
            return Verdict::Rej(rej);
        }
        if let Some(i) = ip {
            self.peer_ip = i;
        }
        Verdict::Ack
    }

    fn conf_nak(&mut self, k: usize, body: &[u8]) {
        let opts = match dec_opts(body) {
            Some(o) => o,
            None => return,
        };
        for (t, v) in opts {
            if k == LCP_IDX {
                match t {
                    1 if v.len() == 2 => {
                        let suggested = u16::from_be_bytes([v[0], v[1]]);
                        let clamped = suggested.min(self.cfg.mtu).max(576);
                        set_opt(&mut self.cps[k].opts, 1, clamped.to_be_bytes().to_vec());
                    }
                    5 if v.len() == 4 => {
                        self.magic = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
                        set_opt(&mut self.cps[k].opts, 5, v);
                    }
                    _ => {}
                }
            } else if matches!(t, 3 | 0x81 | 0x83) && v.len() == 4 {
                if t == 3 && self.cfg.static_ip.is_some() {
                    self.close("server rejected requested --static-ip address".into());
                    return;
                }
                set_opt(&mut self.cps[k].opts, t, v);
            }
        }
        self.resend_after_change(k);
    }

    fn conf_rej(&mut self, k: usize, body: &[u8]) {
        let opts = match dec_opts(body) {
            Some(o) => o,
            None => return,
        };
        for (t, _) in opts {
            if k == IPCP_IDX && t == 3 {
                self.close("server rejected IPCP IPv4 address option".into());
                return;
            }
            self.cps[k].opts.retain(|o| o.0 != t);
        }
        self.resend_after_change(k);
    }

    fn cp_check_open(&mut self, k: usize) {
        let c = &self.cps[k];
        if c.local_ok && c.peer_ok && !c.open {
            self.cps[k].open = true;
            if k == LCP_IDX {
                self.lcp_opened();
            } else {
                self.ipcp_opened();
            }
        }
    }

    fn lcp_opened(&mut self) {
        match self.auth_proto {
            PPP_PAP => {
                let u = self.cfg.username.as_bytes();
                let p = self.cfg.password.as_bytes();
                let mut d = Vec::with_capacity(2 + u.len() + p.len());
                d.push(u.len() as u8);
                d.extend_from_slice(u);
                d.push(p.len() as u8);
                d.extend_from_slice(p);
                let id = self.new_id();
                self.send_cp(PPP_PAP, 1, id, &d);
            }
            PPP_CHAP | PPP_EAP => {} // Wait for server Challenge / EAP Request
            _ => {
                self.on_authenticated([0u8; 32]);
            }
        }
    }

    fn pap_input(&mut self, d: &[u8]) {
        if d.len() < 4 {
            return;
        }
        match d[0] {
            2 => self.on_authenticated([0u8; 32]),
            3 => self.close("PAP authentication rejected by server".into()),
            _ => {}
        }
    }

    fn build_mschapv2_response_value(&mut self, auth_chal: &[u8; 16]) -> Vec<u8> {
        let mut peer = [0u8; 16];
        fill_random(&mut peer);
        let r = mschap::mschapv2(&self.cfg.username, &self.cfg.password, auth_chal, &peer);

        let mut v = Vec::with_capacity(50 + self.cfg.username.len());
        v.push(49u8); // Value-Size (16 peer + 8 reserved + 24 NT-Response + 1 flags)
        v.extend_from_slice(&peer);
        v.extend_from_slice(&[0u8; 8]);
        v.extend_from_slice(&r.nt_response);
        v.push(0); // Flags
        v.extend_from_slice(self.cfg.username.as_bytes());
        self.chap_expected = Some(r.auth_response);
        self.chap_hlak = r.hlak;
        v
    }

    fn verify_mschapv2_success_msg(&self, body: &[u8]) -> bool {
        let msg = String::from_utf8_lossy(body);
        if let Some(exp) = &self.chap_expected {
            if let Some(pos) = msg.find("S=") {
                let got: String = msg[pos + 2..].chars().take(40).collect();
                return got.eq_ignore_ascii_case(exp);
            }
        }
        true
    }

    fn chap_input(&mut self, d: &[u8]) {
        if d.len() < 4 {
            return;
        }
        let code = d[0];
        let id = d[1];
        let len = (u16::from_be_bytes([d[2], d[3]]) as usize).min(d.len());
        if len < 4 {
            return;
        }
        let body = &d[4..len];
        match code {
            1 => {
                if self.chap_algo == 0x05 {
                    // RFC 1994 CHAP-MD5 Challenge
                    if body.is_empty() {
                        self.close("malformed CHAP-MD5 challenge".into());
                        return;
                    }
                    let chal_len = body[0] as usize;
                    if body.len() < 1 + chal_len {
                        self.close("truncated CHAP-MD5 challenge".into());
                        return;
                    }
                    let digest = mschap::chap_md5_response(
                        id,
                        &self.cfg.password,
                        &body[1..1 + chal_len],
                    );
                    let mut v = Vec::with_capacity(17 + self.cfg.username.len());
                    v.push(16u8);
                    v.extend_from_slice(&digest);
                    v.extend_from_slice(self.cfg.username.as_bytes());
                    self.chap_expected = None;
                    self.chap_hlak = [0u8; 32]; // CHAP-MD5 derives no MPPE HLAK
                    self.send_cp(PPP_CHAP, 2, id, &v);
                } else {
                    if body.len() < 17 || body[0] != 16 {
                        self.close("unsupported CHAP challenge (expected MS-CHAPv2)".into());
                        return;
                    }
                    let mut auth = [0u8; 16];
                    auth.copy_from_slice(&body[1..17]);
                    let v = self.build_mschapv2_response_value(&auth);
                    self.send_cp(PPP_CHAP, 2, id, &v);
                }
            }
            3 => {
                if self.chap_algo != 0x05 && !self.verify_mschapv2_success_msg(body) {
                    self.close("MS-CHAPv2 server authenticator response mismatch".into());
                    return;
                }
                let hlak = self.chap_hlak;
                self.on_authenticated(hlak);
            }
            4 => {
                let msg = String::from_utf8_lossy(body);
                let proto_name = if self.chap_algo == 0x05 {
                    "CHAP-MD5"
                } else {
                    "MS-CHAPv2"
                };
                self.close(format!("{} authentication failed: {}", proto_name, msg.trim()));
            }
            _ => {}
        }
    }

    /// RFC 3748 EAP + EAP-MSCHAPv2 (Type 26) state handler (supports initial auth & re-auth).
    fn eap_input(&mut self, d: &[u8]) {
        if d.len() < 4 {
            return;
        }
        let code = d[0];
        let id = d[1];
        let len = (u16::from_be_bytes([d[2], d[3]]) as usize).min(d.len());
        if len < 4 {
            return;
        }

        match code {
            EAP_CODE_REQUEST => {
                if len < 5 {
                    return;
                }
                let eap_type = d[4];
                let type_data = &d[5..len];
                match eap_type {
                    EAP_TYPE_IDENTITY => {
                        let mut resp_data = Vec::with_capacity(1 + self.cfg.username.len());
                        resp_data.push(EAP_TYPE_IDENTITY);
                        resp_data.extend_from_slice(self.cfg.username.as_bytes());
                        self.send_cp(PPP_EAP, EAP_CODE_RESPONSE, id, &resp_data);
                    }
                    EAP_TYPE_NOTIFICATION => {
                        self.send_cp(PPP_EAP, EAP_CODE_RESPONSE, id, &[EAP_TYPE_NOTIFICATION]);
                    }
                    EAP_TYPE_TLS => {
                        if self.cfg.eap_tls_cfg.is_some()
                            && matches!(self.cfg.auth_mode, AuthMode::Auto | AuthMode::EapTls)
                        {
                            self.eap_tls_request(id, type_data);
                        } else {
                            // No client cert configured: NAK EAP-TLS and ask for EAP-MSCHAPv2 (26)
                            self.send_cp(
                                PPP_EAP,
                                EAP_CODE_RESPONSE,
                                id,
                                &[EAP_TYPE_NAK, EAP_TYPE_MSCHAPV2],
                            );
                        }
                    }
                    EAP_TYPE_MSCHAPV2 => {
                        if self.cfg.auth_mode == AuthMode::EapTls {
                            self.send_cp(
                                PPP_EAP,
                                EAP_CODE_RESPONSE,
                                id,
                                &[EAP_TYPE_NAK, EAP_TYPE_TLS],
                            );
                        } else {
                            self.eap_mschapv2_request(id, type_data);
                        }
                    }
                    _ => {
                        let desired = if self.cfg.auth_mode == AuthMode::EapTls
                            || self.cfg.eap_tls_cfg.is_some()
                        {
                            EAP_TYPE_TLS
                        } else {
                            EAP_TYPE_MSCHAPV2
                        };
                        self.send_cp(
                            PPP_EAP,
                            EAP_CODE_RESPONSE,
                            id,
                            &[EAP_TYPE_NAK, desired],
                        );
                    }
                }
            }
            EAP_CODE_SUCCESS => {
                if self.eap_result_acceptable {
                    let hlak = self.chap_hlak;
                    self.on_authenticated(hlak);
                }
            }
            EAP_CODE_FAILURE => {
                self.close("EAP authentication failed".into());
            }
            _ => {}
        }
    }

    /// RFC 5216 / RFC 9190 EAP-TLS (Type 13) handler compatible with SoftEther `Proto_PPP.c`.
    fn eap_tls_request(&mut self, eap_id: u8, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let flags = data[0];
        let mut body = &data[1..];

        if (flags & EAP_TLS_FLAG_START) != 0 {
            let tls_cfg = match &self.cfg.eap_tls_cfg {
                Some(c) => c.clone(),
                None => {
                    self.close("EAP-TLS requested but no client certificate configured".into());
                    return;
                }
            };
            match EapTlsState::new(tls_cfg, &self.cfg.sni) {
                Ok(mut st) => {
                    if let Err(err) = st.drain_outbound() {
                        self.close(err);
                        return;
                    }
                    self.eap_used_tls = true;
                    self.eap_result_acceptable = false;
                    let resp = st.next_response_payload(self.cfg.mtu);
                    self.eap_tls = Some(st);
                    self.send_cp(PPP_EAP, EAP_CODE_RESPONSE, eap_id, &resp);
                }
                Err(err) => self.close(err),
            }
            return;
        }

        let state = match self.eap_tls.as_mut() {
            Some(s) => s,
            None => {
                self.close("Received EAP-TLS packet before EAP-TLS Start".into());
                return;
            }
        };

        // Server ACK for our pending outbound TLS fragments
        if flags == 0 && body.is_empty() && !state.tx_queue.is_empty() {
            let resp = state.next_response_payload(self.cfg.mtu);
            self.send_cp(PPP_EAP, EAP_CODE_RESPONSE, eap_id, &resp);
            return;
        }

        if (flags & EAP_TLS_FLAG_LENGTH) != 0 {
            if body.len() < 4 {
                self.close("Truncated EAP-TLS length header".into());
                return;
            }
            body = &body[4..];
        }

        state.rx_buf.extend_from_slice(body);
        if (flags & EAP_TLS_FLAG_MORE) != 0 {
            // More fragments coming from server -> send empty EAP-TLS ACK
            self.send_cp(PPP_EAP, EAP_CODE_RESPONSE, eap_id, &[EAP_TYPE_TLS, 0x00]);
            return;
        }

        // Complete TLS record(s) received -> feed into rustls ClientConnection
        let incoming = std::mem::take(&mut state.rx_buf);
        let mut cursor = Cursor::new(&incoming);
        while (cursor.position() as usize) < incoming.len() {
            match state.conn.read_tls(&mut cursor) {
                Ok(0) => break,
                Ok(_) => {
                    if let Err(e) = state.conn.process_new_packets() {
                        self.close(format!("EAP-TLS handshake error: {}", e));
                        return;
                    }
                }
                Err(e) => {
                    self.close(format!("EAP-TLS read error: {}", e));
                    return;
                }
            }
        }

        // Drain any inner plaintext (e.g. TLS 1.3 NewSessionTicket / empty close)
        let mut sink = [0u8; 256];
        let _ = state.conn.reader().read(&mut sink);

        if let Err(err) = state.drain_outbound() {
            self.close(err);
            return;
        }

        if !state.conn.is_handshaking() && !state.handshake_complete {
            match state.export_hlak() {
                Ok(hlak) => {
                    state.handshake_complete = true;
                    self.chap_hlak = hlak;
                    self.eap_result_acceptable = true;
                }
                Err(err) => {
                    self.close(err);
                    return;
                }
            }
        }

        let resp = state.next_response_payload(self.cfg.mtu);
        self.send_cp(PPP_EAP, EAP_CODE_RESPONSE, eap_id, &resp);
    }

    fn eap_mschapv2_request(&mut self, eap_id: u8, data: &[u8]) {
        if data.len() < 4 {
            return;
        }
        let op_code = data[0];
        let inner_id = data[1];
        let inner_len = (u16::from_be_bytes([data[2], data[3]]) as usize).min(data.len());
        if inner_len < 4 {
            return;
        }
        let inner_body = &data[4..inner_len];

        match op_code {
            1 => {
                // EAP-MSCHAPv2 Challenge
                if inner_body.len() < 17 || inner_body[0] != 16 {
                    self.close("invalid EAP-MSCHAPv2 challenge length".into());
                    return;
                }
                self.eap_result_acceptable = false;
                self.eap_challenge_id = inner_id;
                let mut auth = [0u8; 16];
                auth.copy_from_slice(&inner_body[1..17]);
                let val = self.build_mschapv2_response_value(&auth);

                let inner_pkt = encode_ppp_control(2, inner_id, &val);
                let mut resp_data = Vec::with_capacity(1 + inner_pkt.len());
                resp_data.push(EAP_TYPE_MSCHAPV2);
                resp_data.extend_from_slice(&inner_pkt);
                self.send_cp(PPP_EAP, EAP_CODE_RESPONSE, eap_id, &resp_data);
            }
            3 => {
                // EAP-MSCHAPv2 Success Request -> verify S= authenticator & send 1-byte ack [3]
                if inner_id != self.eap_challenge_id {
                    return;
                }
                if !self.verify_mschapv2_success_msg(inner_body) {
                    self.close("EAP-MSCHAPv2 server authenticator response mismatch".into());
                    return;
                }
                self.eap_result_acceptable = true;
                self.send_cp(
                    PPP_EAP,
                    EAP_CODE_RESPONSE,
                    eap_id,
                    &[EAP_TYPE_MSCHAPV2, 3],
                );
            }
            4 => {
                // EAP-MSCHAPv2 Failure Request
                let msg = String::from_utf8_lossy(inner_body);
                self.close(format!(
                    "EAP-MSCHAPv2 authentication failed: {}",
                    msg.trim()
                ));
            }
            _ => {}
        }
    }

    fn on_authenticated(&mut self, hlak: [u8; 32]) {
        if self.authenticated {
            // Mid-session re-authentication completed; keep existing tunnel active.
            return;
        }
        self.authenticated = true;
        self.chap_hlak = hlak;
        self.send_connected();
        let req_ip = self.cfg.static_ip.unwrap_or([0; 4]);
        // Request IPv4 address (3), primary DNS (0x81), and secondary DNS (0x83).
        self.cps[IPCP_IDX].opts = vec![
            (3, req_ip.to_vec()),
            (0x81, vec![0; 4]),
            (0x83, vec![0; 4]),
        ];
        self.send_conf_req(IPCP_IDX, false);
    }

    fn ipcp_opened(&mut self) {
        let o = &self.cps[IPCP_IDX].opts;
        let local = opt_ip(o, 3);
        if local == [0; 4] {
            self.close("server did not assign an IPv4 address in IPCP".into());
            return;
        }
        let peer = if self.peer_ip == [0; 4] {
            let last = if local[3] == 1 { 254 } else { 1 };
            [local[0], local[1], local[2], last]
        } else {
            self.peer_ip
        };
        let mtu = self.cfg.mtu.min(self.peer_mru).max(576);
        let auth_method = match self.auth_proto {
            PPP_EAP if self.eap_used_tls => "EAP-TLS",
            PPP_EAP => "EAP-MSCHAPv2",
            PPP_CHAP if self.chap_algo == 0x05 => "CHAP-MD5",
            PPP_CHAP => "MS-CHAPv2",
            PPP_PAP => "PAP",
            _ => "None",
        };
        self.ip_up = true;
        self.events.push(ProtoEvent::IpUp(IpInfo {
            local,
            peer,
            dns1: opt_ip(o, 0x81),
            dns2: opt_ip(o, 0x83),
            mtu,
            auth_method,
        }));
    }

    fn tick(&mut self) {
        if self.closed {
            return;
        }
        let now = Instant::now();

        // Retry CALL_CONNECT_REQUEST up to 3 times if server hasn't sent CALL_CONNECT_ACK
        if !self.sstp_ack_received {
            if let Some(t) = self.sstp_req_sent_at {
                if now.duration_since(t) >= Duration::from_secs(5) {
                    if self.sstp_req_tries >= 3 {
                        self.close("no CALL_CONNECT_ACK received from SSTP server".into());
                        return;
                    }
                    self.send_connect_request();
                }
            }
        }

        for k in [LCP_IDX, IPCP_IDX] {
            let c = &self.cps[k];
            if c.active && !c.local_ok {
                if let Some(t) = c.sent_at {
                    if now.duration_since(t) >= Duration::from_secs(3) {
                        if c.tries >= 10 {
                            let n = if k == LCP_IDX { "LCP" } else { "IPCP" };
                            self.close(format!("no response to {} configure-request", n));
                            return;
                        }
                        self.send_conf_req(k, false);
                    }
                }
            }
        }
        if !self.ip_up && now.duration_since(self.started) > Duration::from_secs(60) {
            self.close("PPP negotiation timed out".into());
            return;
        }
        if self.ip_up && now.duration_since(self.last_rx) > Duration::from_secs(120) {
            self.close("idle timeout: no packets received from server for 120s".into());
        }
    }
}

pub async fn connect_sstp(
    server: &str,
    port: u16,
    sni: &str,
    options: &SstpOptions,
    upstream: Option<&UpstreamProxy>,
) -> Result<SstpSession, String> {
    let target = format!("{}:{}", server, port);
    let tcp = connect_tcp(server, port, upstream, Duration::from_secs(12)).await?;
    let http_host = options.http_host.as_deref().unwrap_or(sni);

    let eap_tls_cfg = build_eap_tls_config(options)?;

    if options.no_tls {
        // Plaintext HTTP SSTP mode (e.g., accel-ppp `accept=http` behind stunnel/nginx/SSH).
        return negotiate_and_spawn(
            tcp,
            sni,
            http_host,
            [0u8; 20],
            [0u8; 32],
            eap_tls_cfg,
            options,
        )
        .await;
    }

    let client_config = build_tls_config(options)?;
    let connector = TlsConnector::from(Arc::new(client_config));
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|e| format!("Invalid SNI '{}': {}", sni, e))?;

    let tls = tokio::time::timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
        .await
        .map_err(|_| format!("TLS handshake with {} timed out", target))?
        .map_err(|e| format!("TLS handshake with {} failed: {}", target, e))?;

    let cert_der = {
        let (_, conn) = tls.get_ref();
        conn.peer_certificates()
            .and_then(|certs| certs.first())
            .ok_or_else(|| "Server sent no peer certificate".to_string())?
            .as_ref()
            .to_vec()
    };
    let cert_sha1 = mschap::sha1_digest(&cert_der);
    let cert_sha256 = mschap::sha256_digest(&cert_der);

    negotiate_and_spawn(
        tls,
        sni,
        http_host,
        cert_sha1,
        cert_sha256,
        eap_tls_cfg,
        options,
    )
    .await
}

async fn negotiate_and_spawn<S>(
    mut stream: S,
    sni: &str,
    http_host: &str,
    cert_sha1: [u8; 20],
    cert_sha256: [u8; 32],
    eap_tls_cfg: Option<Arc<ClientConfig>>,
    options: &SstpOptions,
) -> Result<SstpSession, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let http_req = format!(
        "SSTP_DUPLEX_POST {} HTTP/1.1\r\nHost: {}\r\nSSTPCORRELATIONID: {{{}}}\r\nContent-Length: 18446744073709551615\r\n\r\n",
        SSTP_URI,
        http_host,
        uuid_v4()
    );
    stream
        .write_all(http_req.as_bytes())
        .await
        .map_err(|e| format!("Failed to send SSTP HTTP handshake: {}", e))?;

    let mut http_resp = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while !http_resp.ends_with(b"\r\n\r\n") && http_resp.len() < 4096 {
        let n = tokio::time::timeout(Duration::from_secs(12), stream.read(&mut byte))
            .await
            .map_err(|_| "Timed out waiting for SSTP HTTP response".to_string())?
            .map_err(|e| format!("Failed to read SSTP HTTP response: {}", e))?;
        if n == 0 {
            break;
        }
        http_resp.push(byte[0]);
    }
    let resp_str = String::from_utf8_lossy(&http_resp);
    let status_line = resp_str.lines().next().unwrap_or("");
    if !status_line.starts_with("HTTP/1.") || !status_line.contains(" 200") {
        return Err(format!("Server rejected SSTP HTTP request: {}", status_line));
    }

    let mut proto = SstpProto::new(ProtoConfig {
        username: options.username.clone(),
        password: options.password.clone(),
        auth_mode: options.auth_mode,
        mtu: options.mtu.clamp(576, 1500),
        static_ip: options.static_ip,
        sni: sni.to_string(),
        eap_tls_cfg,
        cert_sha1,
        cert_sha256,
    });
    proto.start();

    let ip_info = 'handshake: loop {
        if !proto.tx.is_empty() {
            let out = std::mem::take(&mut proto.tx);
            stream.write_all(&out).await.map_err(|e| e.to_string())?;
        }

        if let Some(ev) = proto.events.drain(..).next() {
            match ev {
                ProtoEvent::IpUp(info) => {
                    if !proto.tx.is_empty() {
                        let out = std::mem::take(&mut proto.tx);
                        stream.write_all(&out).await.map_err(|e| e.to_string())?;
                    }
                    break 'handshake info;
                }
                ProtoEvent::Closed(why) => return Err(why),
            }
        }

        match tokio::time::timeout(Duration::from_secs(1), read_sstp_packet(&mut stream)).await {
            Ok(Ok((is_ctrl, body))) => {
                proto.on_packet(is_ctrl, &body);
            }
            Ok(Err(e)) => return Err(format!("SSTP handshake failed: {}", e)),
            Err(_) => {
                proto.tick();
            }
        }
    };

    let (stream_read, mut stream_write) = tokio::io::split(stream);
    let mut stream_read = tokio::io::BufReader::with_capacity(64 * 1024, stream_read);
    let (tx_to_sstp, mut rx_from_stack) = mpsc::channel::<Vec<u8>>(2048);
    let (tx_to_stack, rx_to_stack) = mpsc::channel::<Vec<u8>>(2048);
    let (tx_ctrl_to_sstp, mut rx_ctrl_from_inbound) = mpsc::channel::<Vec<u8>>(128);
    let (shutdown_tx, mut shutdown_rx1) = tokio::sync::broadcast::channel::<()>(4);
    let mut shutdown_rx2 = shutdown_tx.subscribe();
    let shutdown_tx_outbound = shutdown_tx.clone();
    let shutdown_tx_inbound = shutdown_tx.clone();
    let keepalive_secs = options.keepalive_secs;
    let client_magic = proto.magic;

    for early_pkt in proto.ip_out.drain(..) {
        let _ = tx_to_stack.try_send(early_pkt);
    }

    // Outbound Task: stack & control packets -> SSTP stream (zero-alloc framing + coalesced writes)
    tokio::spawn(async move {
        let mut echo_ticker = if keepalive_secs > 0 {
            let mut iv = tokio::time::interval(Duration::from_secs(keepalive_secs));
            iv.tick().await;
            Some(iv)
        } else {
            None
        };
        let mut lcp_echo_id = 1u8;
        let mut write_buf = Vec::with_capacity(32 * 1024);

        loop {
            tokio::select! {
                _ = shutdown_rx1.recv() => {
                    let disc = encode_sstp_control(
                        MSG_DISCONNECT,
                        &[(ATTR_STATUS_INFO, vec![0; 8])],
                    );
                    let _ = stream_write.write_all(&disc).await;
                    let _ = stream_write.shutdown().await;
                    break;
                }
                Some(ctrl_pkt) = rx_ctrl_from_inbound.recv() => {
                    if stream_write.write_all(&ctrl_pkt).await.is_err() {
                        let _ = shutdown_tx_outbound.send(());
                        break;
                    }
                }
                _ = async {
                    match echo_ticker.as_mut() {
                        Some(iv) => { iv.tick().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    // Send both SSTP ECHO_REQUEST and PPP LCP Echo-Request so both SoftEther's
                    // SSTP transport timer and its separate 20s PPP data timer stay refreshed.
                    write_buf.clear();
                    write_buf.extend_from_slice(&encode_sstp_control(MSG_ECHO_REQUEST, &[]));
                    let lcp_echo = encode_ppp(
                        PPP_LCP,
                        &encode_ppp_control(9, lcp_echo_id, &client_magic.to_be_bytes()),
                    );
                    lcp_echo_id = lcp_echo_id.wrapping_add(1);
                    write_buf.extend_from_slice(&encode_sstp_data(&lcp_echo));
                    if stream_write.write_all(&write_buf).await.is_err() {
                        let _ = shutdown_tx_outbound.send(());
                        break;
                    }
                }
                Some(first_pkt) = rx_from_stack.recv() => {
                    write_buf.clear();
                    append_sstp_ipv4_frame(&mut write_buf, &first_pkt);
                    while write_buf.len() < 16 * 1024 {
                        match rx_from_stack.try_recv() {
                            Ok(pkt) => append_sstp_ipv4_frame(&mut write_buf, &pkt),
                            Err(_) => break,
                        }
                    }
                    if stream_write.write_all(&write_buf).await.is_err() {
                        let _ = shutdown_tx_outbound.send(());
                        break;
                    }
                }
            }
        }
    });

    // Inbound Task: SSTP stream -> stack & full PPP/EAP/CHAP/SSTP keepalive/control responder
    tokio::spawn(async move {
        let mut watchdog = tokio::time::interval(Duration::from_secs(10));
        watchdog.tick().await;

        loop {
            tokio::select! {
                _ = shutdown_rx2.recv() => {
                    break;
                }
                _ = watchdog.tick() => {
                    proto.tick();
                    if proto.closed {
                        let _ = shutdown_tx_inbound.send(());
                        break;
                    }
                }
                res = read_sstp_packet(&mut stream_read) => {
                    match res {
                        Ok((is_ctrl, body)) => {
                            proto.on_packet(is_ctrl, &body);

                            if !proto.tx.is_empty() {
                                let ctrl_out = std::mem::take(&mut proto.tx);
                                if tx_ctrl_to_sstp.send(ctrl_out).await.is_err() {
                                    let _ = shutdown_tx_inbound.send(());
                                    break;
                                }
                            }

                            for ipv4_pkt in proto.ip_out.drain(..) {
                                if tx_to_stack.send(ipv4_pkt).await.is_err() {
                                    let _ = shutdown_tx_inbound.send(());
                                    return;
                                }
                            }

                            if proto.closed {
                                let _ = shutdown_tx_inbound.send(());
                                break;
                            }
                        }
                        Err(_) => {
                            let _ = shutdown_tx_inbound.send(());
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok(SstpSession {
        assigned_ip: ip_info.local,
        gateway_ip: ip_info.peer,
        dns1: ip_info.dns1,
        dns2: ip_info.dns2,
        mtu: ip_info.mtu,
        auth_method: ip_info.auth_method,
        tx_packets: tx_to_sstp,
        rx_packets: rx_to_stack,
        shutdown_tx,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg() -> ProtoConfig {
        ProtoConfig {
            username: "User".into(),
            password: "clientPass".into(),
            auth_mode: AuthMode::Auto,
            mtu: 1400,
            static_ip: None,
            sni: "vpn.example.com".into(),
            eap_tls_cfg: None,
            cert_sha1: [7; 20],
            cert_sha256: [9; 32],
        }
    }

    #[test]
    fn test_connect_request_and_echo_layouts() {
        let mut s = SstpProto::new(test_cfg());
        s.start();
        assert_eq!(
            s.tx,
            vec![0x10, 0x01, 0x00, 0x0e, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x06, 0x00, 0x01]
        );
        assert_eq!(
            encode_sstp_control(MSG_ECHO_RESPONSE, &[]),
            vec![0x10, 0x01, 0x00, 0x08, 0x00, 0x09, 0x00, 0x00]
        );
    }

    #[test]
    fn test_connected_packet_layout_and_compound_mac() {
        for sha256 in [true, false] {
            let mut s = SstpProto::new(test_cfg());
            s.sha256 = sha256;
            s.nonce = [0xab; 32];
            s.chap_hlak = [0x11; 32];
            s.send_connected();
            let p = s.tx.clone();
            assert_eq!(p.len(), 112);
            assert_eq!(&p[..8], &[0x10, 0x01, 0x00, 0x70, 0x00, 0x04, 0x00, 0x01]);
            assert_eq!(&p[8..12], &[0x00, 0x03, 0x00, 0x68]);
            assert_eq!(p[15], if sha256 { 2 } else { 1 });
            assert_eq!(&p[16..48], &[0xab; 32]);

            let mac_len = if sha256 { 32 } else { 20 };
            let mut zeroed = p.clone();
            for b in &mut zeroed[80..112] {
                *b = 0;
            }
            let key = mschap::cmk(&[0x11; 32], sha256);
            let mac = mschap::cmac(&key, &zeroed, sha256);
            assert_eq!(&p[80..80 + mac_len], &mac[..]);
            assert!(p[80 + mac_len..].iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn test_eap_mschapv2_full_exchange_and_hlak_binding() {
        let mut s = SstpProto::new(test_cfg());
        s.auth_proto = PPP_EAP;
        s.nonce = [0x33; 32];

        // 1. Server sends EAP Request/Identity (code 1, id 1, type 1)
        let id_req = encode_ppp(PPP_EAP, &encode_ppp_control(EAP_CODE_REQUEST, 1, &[EAP_TYPE_IDENTITY]));
        s.on_packet(false, &id_req);
        assert_eq!(s.tx[8], EAP_CODE_RESPONSE);
        assert_eq!(s.tx[12], EAP_TYPE_IDENTITY);
        assert_eq!(&s.tx[13..17], b"User");
        s.tx.clear();

        // 2. Server sends unsupported EAP type (MD5 = 4) -> client NAKs requesting Type 26
        let md5_req = encode_ppp(PPP_EAP, &encode_ppp_control(EAP_CODE_REQUEST, 2, &[4, 16]));
        s.on_packet(false, &md5_req);
        assert_eq!(s.tx[8], EAP_CODE_RESPONSE);
        assert_eq!(s.tx[12], EAP_TYPE_NAK);
        assert_eq!(s.tx[13], EAP_TYPE_MSCHAPV2);
        s.tx.clear();

        // 3. Server sends EAP-MSCHAPv2 Challenge (outer id 3, inner op 1, inner id 7)
        let auth_chal = [0x5bu8; 16];
        let mut chal_body = vec![16u8];
        chal_body.extend_from_slice(&auth_chal);
        let inner_chal = encode_ppp_control(1, 7, &chal_body);
        let mut eap_payload = vec![EAP_TYPE_MSCHAPV2];
        eap_payload.extend_from_slice(&inner_chal);
        let chal_pkt = encode_ppp(PPP_EAP, &encode_ppp_control(EAP_CODE_REQUEST, 3, &eap_payload));
        s.on_packet(false, &chal_pkt);

        assert_eq!(s.tx[8], EAP_CODE_RESPONSE);
        assert_eq!(s.tx[12], EAP_TYPE_MSCHAPV2);
        assert_eq!(s.tx[13], 2); // inner MS-CHAPv2 Response
        assert_eq!(s.tx[14], 7); // matching inner id
        let expected_auth = s.chap_expected.clone().unwrap();
        assert_ne!(s.chap_hlak, [0u8; 32]);
        s.tx.clear();

        // 4. Server sends EAP-MSCHAPv2 Success Request with S=<expected>
        let success_str = format!("S={}", expected_auth);
        let inner_succ = encode_ppp_control(3, 7, success_str.as_bytes());
        let mut succ_payload = vec![EAP_TYPE_MSCHAPV2];
        succ_payload.extend_from_slice(&inner_succ);
        let succ_pkt = encode_ppp(PPP_EAP, &encode_ppp_control(EAP_CODE_REQUEST, 4, &succ_payload));
        s.on_packet(false, &succ_pkt);
        assert!(s.eap_result_acceptable);
        assert_eq!(s.tx[12], EAP_TYPE_MSCHAPV2);
        assert_eq!(s.tx[13], 3); // 1-byte Success ack
        s.tx.clear();

        // 5. Server sends outer EAP Success (code 3) -> triggers CALL_CONNECTED + IPCP
        let eap_ok = encode_ppp(PPP_EAP, &encode_ppp_control(EAP_CODE_SUCCESS, 5, &[]));
        s.on_packet(false, &eap_ok);
        assert!(s.authenticated);
        // First outbound packet must be SSTP CALL_CONNECTED (112 bytes)
        assert!(s.tx.len() > 112);
        assert_eq!(&s.tx[..8], &[0x10, 0x01, 0x00, 0x70, 0x00, 0x04, 0x00, 0x01]);
    }

    #[test]
    fn test_status_info_decoding() {
        let attrs = vec![(ATTR_STATUS_INFO, vec![0, 0, 0, 3, 0, 0, 0, 9])];
        let decoded = decode_status_info(&attrs).unwrap();
        assert!(decoded.contains("ATTRIB_NOT_SUPPORTED_IN_MSG"));

        let attrs2 = vec![(ATTR_STATUS_INFO, vec![0, 0, 0, 3, 0, 0, 0, 10])];
        assert!(decode_status_info(&attrs2)
            .unwrap()
            .contains("REQUIRED_ATTRIBUTE_MISSING"));
    }

    #[tokio::test]
    async fn test_full_accel_ppp_http_chap_md5_end_to_end_session() {
        let (client_io, mut server_io) = tokio::io::duplex(16384);

        let server_task = tokio::spawn(async move {
            // 1. Read SSTP_DUPLEX_POST HTTP request & verify custom Host header
            let mut http = Vec::new();
            let mut b = [0u8; 1];
            while !http.ends_with(b"\r\n\r\n") {
                server_io.read_exact(&mut b).await.unwrap();
                http.push(b[0]);
            }
            let req = String::from_utf8(http).unwrap();
            assert!(req.starts_with("SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n"));
            assert!(req.contains("Host: accel.internal\r\n"));
            server_io
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n")
                .await
                .unwrap();

            // 2. Read CALL_CONNECT_REQUEST -> send CALL_CONNECT_ACK (SHA256 + nonce)
            let (is_ctrl, body) = read_sstp_packet(&mut server_io).await.unwrap();
            assert!(is_ctrl);
            assert_eq!(u16::from_be_bytes([body[0], body[1]]), MSG_CONNECT_REQUEST);
            let mut req_val = vec![0u8; 36];
            req_val[3] = 0x02; // SHA256
            req_val[4..36].copy_from_slice(&[0x77; 32]);
            let ack = encode_sstp_control(MSG_CONNECT_ACK, &[(ATTR_CRYPTO_BINDING_REQ, req_val)]);
            server_io.write_all(&ack).await.unwrap();

            // 3. LCP: read client CONF_REQ, ACK it, send server CONF_REQ offering CHAP-MD5 (0x05)
            let (_, lcp_req) = read_sstp_packet(&mut server_io).await.unwrap();
            let lcp_id = lcp_req[5];
            let lcp_ack = encode_ppp(PPP_LCP, &encode_ppp_control(2, lcp_id, &lcp_req[8..]));
            server_io.write_all(&encode_sstp_data(&lcp_ack)).await.unwrap();

            let srv_lcp = encode_ppp(
                PPP_LCP,
                &encode_ppp_control(1, 10, &[3, 5, 0xc2, 0x23, 0x05]),
            );
            server_io.write_all(&encode_sstp_data(&srv_lcp)).await.unwrap();
            let (_, lcp_client_ack) = read_sstp_packet(&mut server_io).await.unwrap();
            assert_eq!(lcp_client_ack[4], 2); // CONF_ACK for CHAP-MD5

            // 4. CHAP-MD5 Challenge -> verify MD5(id || pass || chal) -> CHAP Success
            let chal = b"accel-challenge!";
            let mut chal_body = vec![chal.len() as u8];
            chal_body.extend_from_slice(chal);
            let chap_chal = encode_ppp(PPP_CHAP, &encode_ppp_control(1, 9, &chal_body));
            server_io.write_all(&encode_sstp_data(&chap_chal)).await.unwrap();

            let (_, chap_resp) = read_sstp_packet(&mut server_io).await.unwrap();
            assert_eq!(u16::from_be_bytes([chap_resp[2], chap_resp[3]]), PPP_CHAP);
            assert_eq!(chap_resp[4], 2); // Response
            assert_eq!(chap_resp[5], 9); // ID
            assert_eq!(chap_resp[8], 16); // MD5 digest length
            let expected = mschap::chap_md5_response(9, "p4ss", chal);
            assert_eq!(&chap_resp[9..25], &expected);

            let chap_ok = encode_ppp(PPP_CHAP, &encode_ppp_control(3, 9, b"Welcome"));
            server_io.write_all(&encode_sstp_data(&chap_ok)).await.unwrap();

            // 5. Read CALL_CONNECTED (with zero-HLAK CMAC) + IPCP CONF_REQ
            let (is_ctrl, conn_body) = read_sstp_packet(&mut server_io).await.unwrap();
            assert!(is_ctrl);
            assert_eq!(u16::from_be_bytes([conn_body[0], conn_body[1]]), MSG_CONNECTED);

            let (_, ipcp_req1) = read_sstp_packet(&mut server_io).await.unwrap();
            let ipcp_id1 = ipcp_req1[5];
            // NAK with assigned IP 10.77.0.10 and DNS 1.1.1.1, reject DNS2
            let nak = encode_ppp(
                PPP_IPCP,
                &encode_ppp_control(
                    3,
                    ipcp_id1,
                    &[3, 6, 10, 77, 0, 10, 0x81, 6, 1, 1, 1, 1],
                ),
            );
            server_io.write_all(&encode_sstp_data(&nak)).await.unwrap();

            let (_, ipcp_req2) = read_sstp_packet(&mut server_io).await.unwrap();
            let ipcp_id2 = ipcp_req2[5];
            let ipcp_ack = encode_ppp(PPP_IPCP, &encode_ppp_control(2, ipcp_id2, &ipcp_req2[8..]));
            server_io.write_all(&encode_sstp_data(&ipcp_ack)).await.unwrap();

            let srv_ipcp = encode_ppp(PPP_IPCP, &encode_ppp_control(1, 11, &[3, 6, 10, 77, 0, 1]));
            server_io.write_all(&encode_sstp_data(&srv_ipcp)).await.unwrap();
            let (_, srv_ipcp_ack) = read_sstp_packet(&mut server_io).await.unwrap();
            assert_eq!(srv_ipcp_ack[4], 2);

            // 6. Send one IPv4 data packet from server -> verify client receives it
            let sample_ipv4 = [0x45u8, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 17, 0, 0, 1, 1, 1, 1, 10, 77, 0, 10];
            server_io
                .write_all(&encode_sstp_data(&encode_ppp(PPP_IP, &sample_ipv4)))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let opts = SstpOptions {
            username: "alice".into(),
            password: "p4ss".into(),
            auth_mode: AuthMode::ChapMd5,
            mtu: 1400,
            static_ip: None,
            http_host: Some("accel.internal".into()),
            no_tls: true,
            verify_cert: false,
            ca_cert: None,
            client_cert: None,
            client_key: None,
            keepalive_secs: 0,
        };
        let mut sess = negotiate_and_spawn(
            client_io,
            "accel.internal",
            "accel.internal",
            [0; 20],
            [0; 32],
            None,
            &opts,
        )
        .await
        .unwrap();
        assert_eq!(sess.assigned_ip, [10, 77, 0, 10]);
        assert_eq!(sess.gateway_ip, [10, 77, 0, 1]);
        assert_eq!(sess.dns1, [1, 1, 1, 1]);
        assert_eq!(sess.auth_method, "CHAP-MD5");

        let pkt = tokio::time::timeout(Duration::from_secs(2), sess.rx_packets.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pkt[0], 0x45);
        let _ = sess.shutdown_tx.send(());
        server_task.await.unwrap();
    }

    #[test]
    fn test_softether_lcp_no_magic_option_and_identification_ignored() {
        let mut s = SstpProto::new(test_cfg());
        s.start_lcp();
        // LCP CONF_REQ payload must only contain Option 1 (MRU) so SoftEther doesn't reject Option 5
        assert_eq!(s.cps[LCP_IDX].opts.len(), 1);
        assert_eq!(s.cps[LCP_IDX].opts[0].0, 1);
        s.tx.clear();

        // SoftEther LCP Identification (Code 12, RFC 1570) must be silently ignored (no Code-Reject)
        let ident = encode_ppp(PPP_LCP, &encode_ppp_control(12, 5, &[0, 0, 0, 1, b'S', b'E']));
        s.on_packet(false, &ident);
        assert!(s.tx.is_empty());

        // LCP re-negotiation after EAP_NAK: server sends new CONF_REQ switching to PAP
        s.cps[LCP_IDX].local_ok = true;
        s.cps[LCP_IDX].peer_ok = true;
        s.cps[LCP_IDX].open = true;
        s.auth_proto = PPP_EAP;
        s.auth_naks = 1;
        let fallback_lcp = encode_ppp(
            PPP_LCP,
            &encode_ppp_control(1, 20, &[3, 4, 0xc0, 0x23]),
        );
        s.on_packet(false, &fallback_lcp);
        assert_eq!(s.auth_proto, PPP_PAP);
        assert!(s.cps[LCP_IDX].open);
        // Must have sent LCP CONF_ACK + PAP Auth-Request
        assert!(s.tx.len() > 20);
    }

    #[test]
    fn test_eap_tls_fragmentation_and_nak_without_client_cert() {
        // 1. Without a client cert, EAP-TLS Start (type 13, flags 0x20) must be NAKed to EAP-MSCHAPv2 (26)
        let mut s = SstpProto::new(test_cfg());
        s.auth_proto = PPP_EAP;
        let tls_start = encode_ppp(
            PPP_EAP,
            &encode_ppp_control(EAP_CODE_REQUEST, 1, &[EAP_TYPE_TLS, EAP_TLS_FLAG_START]),
        );
        s.on_packet(false, &tls_start);
        assert_eq!(s.tx[8], EAP_CODE_RESPONSE);
        assert_eq!(s.tx[12], EAP_TYPE_NAK);
        assert_eq!(s.tx[13], EAP_TYPE_MSCHAPV2);

        // 2. Test RFC 5216 fragmentation (L|M -> M -> final -> empty ACK)
        let opts = SstpOptions {
            verify_cert: false,
            ..Default::default()
        };
        let cfg = Arc::new(build_tls_config(&opts).unwrap());
        let mut state = EapTlsState::new(cfg, "vpn.example.com").unwrap();
        let data = vec![0xabu8; 1000];
        state.tx_queue.extend(data.iter().copied());
        state.tx_total_len = Some(data.len() as u32);

        let mut reassembled = Vec::new();
        let p1 = state.next_response_payload(300); // max_frag = 280 -> 4 len + 276 payload
        assert_eq!(p1[0], EAP_TYPE_TLS);
        assert_eq!(p1[1], EAP_TLS_FLAG_LENGTH | EAP_TLS_FLAG_MORE);
        assert_eq!(u32::from_be_bytes([p1[2], p1[3], p1[4], p1[5]]), 1000);
        reassembled.extend_from_slice(&p1[6..]);

        loop {
            let p = state.next_response_payload(300);
            assert_eq!(p[0], EAP_TYPE_TLS);
            reassembled.extend_from_slice(&p[2..]);
            if p[1] & EAP_TLS_FLAG_MORE == 0 {
                assert_eq!(p[1], 0x00);
                break;
            }
            assert_eq!(p[1], EAP_TLS_FLAG_MORE);
        }
        assert_eq!(reassembled, data);

        // Drained queue must produce a 2-byte empty EAP-TLS ACK
        assert_eq!(state.next_response_payload(300), vec![EAP_TYPE_TLS, 0x00]);
    }

    #[test]
    fn test_ppp_options_roundtrip_and_malformed() {
        let o = vec![(1u8, vec![5, 120]), (5u8, vec![1, 2, 3, 4])];
        assert_eq!(dec_opts(&enc_opts(&o)).unwrap(), o);
        assert!(dec_opts(&[1, 1]).is_none());
        assert!(dec_opts(&[1, 0]).is_none());
        assert!(dec_opts(&[1, 9, 0]).is_none());
    }

    #[test]
    fn test_protocol_reject_sent_for_ipv6cp_and_ccp() {
        let mut s = SstpProto::new(test_cfg());
        s.cps[LCP_IDX].open = true;
        s.on_packet(false, &[0xff, 0x03, 0x80, 0x57, 0x01, 0x01, 0x00, 0x04]);
        assert!(s.tx.len() >= 14);
        assert_eq!(s.tx[0], SSTP_VERSION);
        assert_eq!(s.tx[1], 0);
        assert_eq!(&s.tx[6..8], &[0xc0, 0x21]);
        assert_eq!(s.tx[8], 8); // Protocol-Reject
        assert_eq!(&s.tx[12..14], &[0x80, 0x57]);
    }

    #[test]
    fn test_lcp_echo_reply_uses_client_magic_number() {
        let mut s = SstpProto::new(test_cfg());
        s.magic = 0x11223344;
        let req = encode_ppp(
            PPP_LCP,
            &encode_ppp_control(9, 42, &[0xaa, 0xbb, 0xcc, 0xdd, 0x99]),
        );
        s.on_packet(false, &req);
        assert_eq!(s.tx[8], 10);
        assert_eq!(s.tx[9], 42);
        assert_eq!(&s.tx[12..16], &[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(s.tx[16], 0x99);
    }

    #[tokio::test]
    async fn test_sstp_packet_roundtrip_and_reserved_length_bits() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let mut frame = encode_sstp_control(
            MSG_CONNECT_REQUEST,
            &[(ATTR_ENCAP_PROTO, vec![0, PROTOCOL_PPP])],
        );
        frame[2] |= 0xf0;
        client.write_all(&frame).await.unwrap();

        let (is_ctrl, body) = read_sstp_packet(&mut server).await.unwrap();
        assert!(is_ctrl);
        assert_eq!(u16::from_be_bytes([body[0], body[1]]), MSG_CONNECT_REQUEST);
    }

    #[test]
    fn test_append_sstp_ipv4_frame_matches_standard_encoding() {
        let ipv4 = [0x45u8, 0x00, 0x00, 0x28, 0x12, 0x34, 0x56, 0x78];
        let expected = encode_sstp_data(&encode_ppp(PPP_IP, &ipv4));

        let mut fast = Vec::new();
        append_sstp_ipv4_frame(&mut fast, &ipv4);
        assert_eq!(fast, expected);
    }
}
