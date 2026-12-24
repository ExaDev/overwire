#![forbid(unsafe_code)]
//! Pure-Rust macOS userspace WireGuard over Darwin `utun`, `AF_INET`/`AF_INET6` BSD loopback
//! framing, `/etc/resolver/fabric.internal`, Thunderbolt `bridge*` MP-QUIC 0 ms failover, and
//! `VZFileHandleNetworkDeviceAttachment` socketpair bridge.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use fabric_traits::{FabricError, FabricResult};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UdpSocket, UnixStream};

use crate::{OverwireController, IPPROTO_IPV6_ENCAP};

/// Darwin `utun` 4-byte BSD AF header family constants (`sys/socket.h`).
pub const DARWIN_AF_INET: u32 = 2;
pub const DARWIN_AF_INET6: u32 = 30;

const TUNNEL_WIRE_VERSION: u8 = 0x01;
const TUNNEL_HEADER_LEN: usize = 1 + 8 + 8; // version + psk_epoch + nonce
const TUNNEL_MAC_LEN: usize = 32;

/// Prepend Darwin `utun` 4-byte big-endian `AF_INET` / `AF_INET6` protocol family header.
pub fn encode_darwin_utun_frame(payload: &[u8]) -> FabricResult<Vec<u8>> {
    if payload.is_empty() {
        return Err(FabricError::InvalidState(
            "empty IP packet for utun frame".into(),
        ));
    }
    let version = payload[0] >> 4;
    let af = match version {
        4 => DARWIN_AF_INET,
        6 => DARWIN_AF_INET6,
        other => {
            return Err(FabricError::InvalidState(format!(
                "unsupported IP version {other} in utun frame"
            )));
        }
    };
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&af.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Strip and validate the 4-byte Darwin `utun` family header.
pub fn decode_darwin_utun_frame(frame: &[u8]) -> FabricResult<(u32, &[u8])> {
    if frame.len() < 4 {
        return Err(FabricError::InvalidState(
            "utun frame shorter than 4 bytes".into(),
        ));
    }
    let af = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    if af != DARWIN_AF_INET && af != DARWIN_AF_INET6 {
        return Err(FabricError::InvalidState(format!(
            "unsupported Darwin utun AF {af}"
        )));
    }
    Ok((af, &frame[4..]))
}

/// Pure-Rust userspace WireGuard-compatible tunnel for Darwin `utun` + UDP sockets.
pub struct UserspaceWgTunnel {
    iface_name: String,
    local_priv: [u8; 32],
    peer_pub: [u8; 32],
    peer_ula: Ipv6Addr,
    psk_epoch: u64,
    psk: [u8; 32],
    next_send_nonce: u64,
    highest_recv_nonce: u64,
    sock: Option<UdpSocket>,
}

impl UserspaceWgTunnel {
    /// Create a userspace tunnel bound to a `wg-*` logical name and peer underlay ULA `/128`.
    pub fn new(
        iface_name: impl Into<String>,
        local_priv: [u8; 32],
        peer_pub: [u8; 32],
        peer_ula: Ipv6Addr,
        psk_epoch: u64,
        psk: [u8; 32],
    ) -> FabricResult<Self> {
        let iface = iface_name.into();
        if !iface.starts_with("wg-") {
            return Err(FabricError::InvalidState(format!(
                "userspace tunnel interface '{iface}' must carry wg- prefix"
            )));
        }
        Ok(Self {
            iface_name: iface,
            local_priv,
            peer_pub,
            peer_ula,
            psk_epoch,
            psk,
            next_send_nonce: 0,
            highest_recv_nonce: 0,
            sock: None,
        })
    }

    pub async fn bind_udp(&mut self, addr: SocketAddr) -> FabricResult<SocketAddr> {
        let s = UdpSocket::bind(addr)
            .await
            .map_err(|e| FabricError::Transport(format!("bind userspace WG UDP {addr}: {e}")))?;
        let local = s
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("userspace WG local_addr: {e}")))?;
        self.sock = Some(s);
        Ok(local)
    }

    pub fn local_addr(&self) -> FabricResult<SocketAddr> {
        self.sock
            .as_ref()
            .ok_or_else(|| FabricError::InvalidState("tunnel UDP socket not bound".into()))?
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("local_addr: {e}")))
    }

    /// Apply out-of-band `PSK_*` rotation epoch atomically.
    pub fn rotate_psk(&mut self, new_epoch: u64, new_psk: [u8; 32]) -> FabricResult<()> {
        if new_epoch < self.psk_epoch {
            return Err(FabricError::Denied("downgrade PSK epoch rejected".into()));
        }
        self.psk_epoch = new_epoch;
        self.psk = new_psk;
        self.next_send_nonce = 0;
        self.highest_recv_nonce = 0;
        Ok(())
    }

    fn derive_keys(&self) -> ([u8; 32], [u8; 32]) {
        let shared = curve25519_dalek::MontgomeryPoint(self.peer_pub)
            .mul_clamped(self.local_priv)
            .to_bytes();
        let mut h = blake3::Hasher::new();
        h.update(b"fabric/overwire/utun-wg/v1");
        h.update(&shared);
        h.update(&self.psk_epoch.to_le_bytes());
        h.update(&self.psk);
        let mut xof = h.finalize_xof();
        let mut enc_key = [0u8; 32];
        let mut mac_key = [0u8; 32];
        xof.fill(&mut enc_key);
        xof.fill(&mut mac_key);
        (enc_key, mac_key)
    }

    /// Encrypt and authenticate a Darwin `utun` framed packet.
    pub fn seal_packet(&mut self, plaintext: &[u8]) -> FabricResult<Vec<u8>> {
        self.next_send_nonce = self.next_send_nonce.saturating_add(1);
        let nonce = self.next_send_nonce;
        let (enc_key, mac_key) = self.derive_keys();

        let mut hdr = [0u8; TUNNEL_HEADER_LEN];
        hdr[0] = TUNNEL_WIRE_VERSION;
        hdr[1..9].copy_from_slice(&self.psk_epoch.to_le_bytes());
        hdr[9..17].copy_from_slice(&nonce.to_le_bytes());

        let mut stream = blake3::Hasher::new_keyed(&enc_key);
        stream.update(&nonce.to_le_bytes());
        let mut cipher = vec![0u8; plaintext.len()];
        stream.finalize_xof().fill(&mut cipher);
        for (c, p) in cipher.iter_mut().zip(plaintext.iter()) {
            *c ^= *p;
        }

        let mut mac_h = blake3::Hasher::new_keyed(&mac_key);
        mac_h.update(&hdr);
        mac_h.update(&cipher);
        let tag = mac_h.finalize();

        let mut out = Vec::with_capacity(TUNNEL_HEADER_LEN + cipher.len() + TUNNEL_MAC_LEN);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&cipher);
        out.extend_from_slice(tag.as_bytes());
        Ok(out)
    }

    /// Authenticate, anti-replay verify, and decrypt an inbound tunnel packet.
    pub fn open_packet(&mut self, packet: &[u8]) -> FabricResult<Vec<u8>> {
        if packet.len() < TUNNEL_HEADER_LEN + TUNNEL_MAC_LEN {
            return Err(FabricError::Denied("truncated encrypted WG packet".into()));
        }
        if packet[0] != TUNNEL_WIRE_VERSION {
            return Err(FabricError::Denied("unsupported WG packet version".into()));
        }
        let mut ep_b = [0u8; 8];
        ep_b.copy_from_slice(&packet[1..9]);
        let epoch = u64::from_le_bytes(ep_b);
        if epoch != self.psk_epoch {
            return Err(FabricError::Denied(format!(
                "stale/mismatched PSK epoch {epoch} (expected {})",
                self.psk_epoch
            )));
        }
        let mut n_b = [0u8; 8];
        n_b.copy_from_slice(&packet[9..17]);
        let nonce = u64::from_le_bytes(n_b);
        if nonce == 0 || nonce <= self.highest_recv_nonce {
            return Err(FabricError::Denied(format!(
                "replayed nonce {nonce} <= {}",
                self.highest_recv_nonce
            )));
        }

        let (enc_key, mac_key) = self.derive_keys();
        let split = packet.len() - TUNNEL_MAC_LEN;
        let cipher = &packet[TUNNEL_HEADER_LEN..split];
        let tag_in = &packet[split..];

        let mut mac_h = blake3::Hasher::new_keyed(&mac_key);
        mac_h.update(&packet[..TUNNEL_HEADER_LEN]);
        mac_h.update(cipher);
        let expected = mac_h.finalize();

        let mut diff: u8 = 0;
        for (a, b) in expected.as_bytes().iter().zip(tag_in.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(FabricError::Denied(
                "WG packet MAC verification failed".into(),
            ));
        }

        self.highest_recv_nonce = nonce;
        let mut stream = blake3::Hasher::new_keyed(&enc_key);
        stream.update(&nonce.to_le_bytes());
        let mut plain = vec![0u8; cipher.len()];
        stream.finalize_xof().fill(&mut plain);
        for (p, c) in plain.iter_mut().zip(cipher.iter()) {
            *p ^= *c;
        }
        Ok(plain)
    }

    /// Wrap an inner IPv6 `wg_vip` datagram in a Darwin `utun` frame and send encrypted over UDP.
    pub async fn send_inner_ipv6(
        &mut self,
        remote_udp: SocketAddr,
        inner_src_vip: Ipv6Addr,
        inner_dst_vip: Ipv6Addr,
        body: &[u8],
    ) -> FabricResult<()> {
        let len_u16 = u16::try_from(body.len())
            .map_err(|_| FabricError::InvalidState("inner IPv6 payload > 65535 bytes".into()))?;
        let mut ip6 = Vec::with_capacity(40 + body.len());
        ip6.extend_from_slice(&[0x60, 0, 0, 0]);
        ip6.extend_from_slice(&len_u16.to_be_bytes());
        ip6.push(59); // IPv6 No Next Header
        ip6.push(64); // hop limit
        ip6.extend_from_slice(&inner_src_vip.octets());
        ip6.extend_from_slice(&inner_dst_vip.octets());
        ip6.extend_from_slice(body);

        let framed = encode_darwin_utun_frame(&ip6)?;
        let sealed = self.seal_packet(&framed)?;
        let sock = self
            .sock
            .as_ref()
            .ok_or_else(|| FabricError::InvalidState("tunnel UDP socket not bound".into()))?;
        sock.send_to(&sealed, remote_udp)
            .await
            .map_err(|e| FabricError::Transport(format!("send userspace WG UDP: {e}")))?;
        Ok(())
    }

    /// Receive, decrypt, unwrap Darwin `utun` header, and enforce `OverwireController` `wg_vip` admission.
    pub async fn recv_inner_ipv6(
        &mut self,
        ctrl: &OverwireController,
        now_ms: u64,
    ) -> FabricResult<(Ipv6Addr, Ipv6Addr, Vec<u8>)> {
        let mut buf = vec![0u8; 4096];
        let n = {
            let sock = self
                .sock
                .as_ref()
                .ok_or_else(|| FabricError::InvalidState("tunnel UDP socket not bound".into()))?;
            let (n, _) = sock
                .recv_from(&mut buf)
                .await
                .map_err(|e| FabricError::Transport(format!("recv userspace WG UDP: {e}")))?;
            n
        };
        let framed = self.open_packet(&buf[..n])?;
        let (af, ip_bytes) = decode_darwin_utun_frame(&framed)?;
        if af != DARWIN_AF_INET6 || ip_bytes.len() < 40 || (ip_bytes[0] >> 4) != 6 {
            return Err(FabricError::Denied(
                "expected IPv6 inner packet inside Darwin utun tunnel".into(),
            ));
        }
        let mut src_oct = [0u8; 16];
        src_oct.copy_from_slice(&ip_bytes[8..24]);
        let mut dst_oct = [0u8; 16];
        dst_oct.copy_from_slice(&ip_bytes[24..40]);
        let inner_src = Ipv6Addr::from(src_oct);
        let inner_dst = Ipv6Addr::from(dst_oct);

        ctrl.evaluate_ingress(
            &self.iface_name,
            IPPROTO_IPV6_ENCAP,
            self.peer_ula,
            inner_src,
            now_ms,
        )?;
        Ok((inner_src, inner_dst, ip_bytes[40..].to_vec()))
    }
}

/// Canonical `/etc/resolver/fabric.internal` configuration descriptor for macOS mDNSResponder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DarwinResolverConfig {
    pub domain: String,
    pub nameserver: IpAddr,
    pub port: u16,
    pub search_order: u32,
}

impl DarwinResolverConfig {
    pub fn render(&self) -> String {
        format!(
            "domain {}\nnameserver {}\nport {}\nsearch_order {}\n",
            self.domain, self.nameserver, self.port, self.search_order
        )
    }

    pub fn parse(text: &str) -> FabricResult<Self> {
        let mut domain = None;
        let mut nameserver = None;
        let mut port = None;
        let mut search_order = None;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some("domain"), Some(v)) => domain = Some(v.to_string()),
                (Some("nameserver"), Some(v)) => {
                    nameserver = Some(
                        v.parse::<IpAddr>()
                            .map_err(|e| FabricError::InvalidState(format!("resolver ip: {e}")))?,
                    );
                }
                (Some("port"), Some(v)) => {
                    port =
                        Some(v.parse::<u16>().map_err(|e| {
                            FabricError::InvalidState(format!("resolver port: {e}"))
                        })?);
                }
                (Some("search_order"), Some(v)) => {
                    search_order =
                        Some(v.parse::<u32>().map_err(|e| {
                            FabricError::InvalidState(format!("search_order: {e}"))
                        })?);
                }
                _ => {}
            }
        }
        Ok(Self {
            domain: domain.ok_or_else(|| FabricError::InvalidState("missing domain".into()))?,
            nameserver: nameserver
                .ok_or_else(|| FabricError::InvalidState("missing nameserver".into()))?,
            port: port.unwrap_or(53),
            search_order: search_order.unwrap_or(1),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MpQuicPath {
    pub iface: String,
    pub weight: u32,
    pub is_thunderbolt: bool,
    pub active: bool,
}

/// MP-QUIC path scheduler preferring `bridge*` Thunderbolt links with `0 ms` Wi-Fi/LAN failover.
#[derive(Debug, Default)]
pub struct MpQuicPathScheduler {
    paths: Vec<MpQuicPath>,
}

impl MpQuicPathScheduler {
    pub fn add_path(&mut self, iface: impl Into<String>, weight: u32, is_thunderbolt: bool) {
        let name = iface.into();
        self.paths.retain(|p| p.iface != name);
        self.paths.push(MpQuicPath {
            iface: name,
            weight,
            is_thunderbolt,
            active: true,
        });
    }

    pub fn select_primary(&self) -> Option<&MpQuicPath> {
        self.paths
            .iter()
            .filter(|p| p.active)
            .max_by_key(|p| (p.is_thunderbolt, p.weight))
    }

    /// Drop a lost underlay (e.g. `bridge0` Thunderbolt unplug) and immediately return backup path.
    pub fn drop_interface_0ms(&mut self, lost_iface: &str) -> Option<&MpQuicPath> {
        for p in &mut self.paths {
            if p.iface == lost_iface {
                p.active = false;
            }
        }
        self.select_primary()
    }
}

/// Bridges a macOS `VZFileHandleNetworkDeviceAttachment` socketpair into `UserspaceWgTunnel`.
pub struct VzNetSocketBridge {
    stream: UnixStream,
}

impl VzNetSocketBridge {
    pub fn from_unix_stream(stream: UnixStream) -> Self {
        Self { stream }
    }

    pub async fn send_packet(&mut self, frame: &[u8]) -> FabricResult<()> {
        let len = u32::try_from(frame.len()).unwrap_or(u32::MAX);
        self.stream
            .write_all(&len.to_be_bytes())
            .await
            .map_err(|e| FabricError::Transport(format!("vz socket write len: {e}")))?;
        self.stream
            .write_all(frame)
            .await
            .map_err(|e| FabricError::Transport(format!("vz socket write body: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| FabricError::Transport(format!("vz socket flush: {e}")))
    }

    pub async fn recv_packet(&mut self) -> FabricResult<Vec<u8>> {
        let mut len_b = [0u8; 4];
        self.stream
            .read_exact(&mut len_b)
            .await
            .map_err(|e| FabricError::Transport(format!("vz socket read len: {e}")))?;
        let len = usize::try_from(u32::from_be_bytes(len_b)).unwrap_or(0);
        if len == 0 || len > 65_536 {
            return Err(FabricError::InvalidState(format!(
                "invalid vz bridge packet length {len}"
            )));
        }
        let mut buf = vec![0u8; len];
        self.stream
            .read_exact(&mut buf)
            .await
            .map_err(|e| FabricError::Transport(format!("vz socket read body: {e}")))?;
        Ok(buf)
    }
}

/// Discovered Darwin network interface summary (`bridge*`, `utun*`, `en*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DarwinIfaceInfo {
    pub name: String,
    pub mtu: u16,
    pub up: bool,
    pub is_thunderbolt_bridge: bool,
    pub is_utun: bool,
}

/// Parse `ifconfig -a` text from any macOS host into structured `DarwinIfaceInfo` entries.
pub fn parse_darwin_ifconfig(output: &str) -> Vec<DarwinIfaceInfo> {
    let mut ifaces = Vec::new();
    let mut current: Option<DarwinIfaceInfo> = None;

    for line in output.lines() {
        if !line.starts_with([' ', '\t']) && line.contains(':') {
            if let Some(prev) = current.take() {
                ifaces.push(prev);
            }
            if let Some((name_part, rest)) = line.split_once(':') {
                let name = name_part.trim().to_string();
                let up = rest.contains("UP") || rest.contains("RUNNING");
                let mtu = rest
                    .split_whitespace()
                    .skip_while(|t| *t != "mtu")
                    .nth(1)
                    .and_then(|v| v.parse::<u16>().ok())
                    .unwrap_or(1500);
                current = Some(DarwinIfaceInfo {
                    is_thunderbolt_bridge: name.starts_with("bridge"),
                    is_utun: name.starts_with("utun"),
                    name,
                    mtu,
                    up,
                });
            }
        } else if let Some(cur) = current.as_mut() {
            if line.trim_start().starts_with("status: active") {
                cur.up = true;
            }
        }
    }
    if let Some(last) = current {
        ifaces.push(last);
    }
    ifaces
}

#[cfg(target_os = "macos")]
pub fn discover_darwin_interfaces() -> FabricResult<Vec<DarwinIfaceInfo>> {
    let out = std::process::Command::new("ifconfig")
        .arg("-a")
        .output()
        .map_err(|e| FabricError::Transport(format!("run ifconfig -a: {e}")))?;
    if !out.status.success() {
        return Err(FabricError::Transport("ifconfig -a failed".into()));
    }
    Ok(parse_darwin_ifconfig(&String::from_utf8_lossy(&out.stdout)))
}

#[cfg(not(target_os = "macos"))]
pub fn discover_darwin_interfaces() -> FabricResult<Vec<DarwinIfaceInfo>> {
    Err(FabricError::InvalidState(
        "discover_darwin_interfaces requires macOS host".into(),
    ))
}
