#![forbid(unsafe_code)]
//! Pure-Rust Linux Netlink (`NETLINK_ROUTE` / `NETLINK_GENERIC` WireGuard) encoder & kernel driver,
//! plus `ip6tnl external`, `MPTCP_PM_TYPE_USERSPACE`, `tc fq_codel` (`P0`-`P5`), and `netns` helpers.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::process::Stdio;
use std::time::{Duration, SystemTime};

use fabric_traits::{FabricError, FabricResult};
use tokio::process::Command;

use crate::ipam::WG_INTERFACE_PREFIX;

pub const NLM_F_REQUEST: u16 = 0x0001;
/// The message is one of several, which `NLMSG_DONE` ends.
pub const NLM_F_MULTI: u16 = 0x0002;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_ROOT: u16 = 0x0100;
pub const NLM_F_MATCH: u16 = 0x0200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLMSG_HDR_LEN: usize = 16;

pub const GENL_ID_CTRL: u16 = 0x10;
pub const GENL_HDR_LEN: usize = 4;
pub const CTRL_CMD_GETFAMILY: u8 = 3;
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_GETLINK: u16 = 18;
pub const IFLA_IFNAME: u16 = 3;

pub const NLA_F_NESTED: u16 = 0x8000;
pub const NLA_TYPE_MASK: u16 = 0x3fff;

pub const WG_GENL_NAME: &str = "wireguard";
pub const WG_GENL_VERSION: u8 = 1;
pub const WG_CMD_GET_DEVICE: u8 = 0;
pub const WG_CMD_SET_DEVICE: u8 = 1;

pub const WGDEVICE_A_IFNAME: u16 = 2;
pub const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
pub const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
pub const WGDEVICE_A_FLAGS: u16 = 5;
pub const WGDEVICE_A_LISTEN_PORT: u16 = 6;
pub const WGDEVICE_A_FWMARK: u16 = 7;
pub const WGDEVICE_A_PEERS: u16 = 8;
pub const WGDEVICE_F_REPLACE_PEERS: u32 = 1 << 0;

pub const WGPEER_A_PUBLIC_KEY: u16 = 1;
pub const WGPEER_A_PRESHARED_KEY: u16 = 2;
pub const WGPEER_A_FLAGS: u16 = 3;
pub const WGPEER_A_ENDPOINT: u16 = 4;
pub const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
pub const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
pub const WGPEER_A_RX_BYTES: u16 = 7;
pub const WGPEER_A_TX_BYTES: u16 = 8;
pub const WGPEER_A_ALLOWEDIPS: u16 = 9;
pub const WGPEER_A_PROTOCOL_VERSION: u16 = 10;
pub const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 1 << 1;

pub const WGALLOWEDIP_A_FAMILY: u16 = 1;
pub const WGALLOWEDIP_A_IPADDR: u16 = 2;
pub const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

pub const AF_INET_U16: u16 = 2;
pub const AF_INET6_U16: u16 = 10;

/// Strict CIDR allowed IP entry for WireGuard `WGPEER_A_ALLOWEDIPS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgAllowedIp {
    pub addr: IpAddr,
    pub cidr_mask: u8,
}

impl WgAllowedIp {
    /// Strict 1:1 Fabric underlay ULA `/128`.
    pub const fn host_ula_128(ula: Ipv6Addr) -> Self {
        Self {
            addr: IpAddr::V6(ula),
            cidr_mask: 128,
        }
    }
}

/// Pure-Rust WireGuard peer spec passed through `NETLINK_GENERIC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgPeerGenlConfig {
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: Option<SocketAddr>,
    pub persistent_keepalive_secs: u16,
    pub allowed_ips: Vec<WgAllowedIp>,
}

/// Pure-Rust WireGuard device configuration applied via `WG_CMD_SET_DEVICE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgDeviceGenlConfig {
    pub ifname: String,
    pub private_key: [u8; 32],
    pub listen_port: u16,
    pub replace_peers: bool,
    pub peers: Vec<WgPeerGenlConfig>,
}

/// Live WireGuard device state queried from the Linux kernel via `WG_CMD_GET_DEVICE`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WgDeviceSnapshot {
    pub ifname: String,
    pub public_key: Option<[u8; 32]>,
    pub listen_port: u16,
    pub peers: Vec<WgPeerSnapshot>,
}

/// Live state of one WireGuard peer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WgPeerSnapshot {
    pub public_key: [u8; 32],
    /// When the newest handshake completed, on the wall clock, or `None` when there never was one.
    pub last_handshake: Option<SystemTime>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub allowed_ips: Vec<WgAllowedIp>,
}

impl WgDeviceSnapshot {
    /// Adds the next message of a dump. The kernel repeats the public key of a peer whose allowed addresses did not fit into the message before, with nothing but the rest of them.
    pub fn append(&mut self, next: Self) {
        for peer in next.peers {
            match self.peers.last_mut() {
                Some(last) if last.public_key == peer.public_key => {
                    last.allowed_ips.extend(peer.allowed_ips);
                }
                _ => self.peers.push(peer),
            }
        }
    }
}

/// One message of a netlink datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NlMessage<'a> {
    pub msg_type: u16,
    pub flags: u16,
    /// Bytes after the `nlmsghdr`.
    pub body: &'a [u8],
}

/// Split a datagram into the netlink messages it holds.
pub fn parse_nlmsgs(mut datagram: &[u8]) -> FabricResult<Vec<NlMessage<'_>>> {
    let mut messages = Vec::new();
    while let Some(([l0, l1, l2, l3, t0, t1, f0, f1], _)) = datagram.split_first_chunk() {
        let len = u32::from_ne_bytes([*l0, *l1, *l2, *l3]);
        let corrupt = || FabricError::Transport(format!("corrupt nlmsghdr len={len}"));
        let len = usize::try_from(len).map_err(|_| corrupt())?;
        messages.push(NlMessage {
            msg_type: u16::from_ne_bytes([*t0, *t1]),
            flags: u16::from_ne_bytes([*f0, *f1]),
            body: datagram.get(NLMSG_HDR_LEN..len).ok_or_else(corrupt)?,
        });
        // The last message need not be padded.
        datagram = datagram.get(nla_align(len)..).unwrap_or_default();
    }
    Ok(messages)
}

/// Derive a WireGuard Curve25519 public key cleanly from a 32-byte private key.
pub fn wireguard_public_key(private_key: &[u8; 32]) -> [u8; 32] {
    curve25519_dalek::MontgomeryPoint::mul_base_clamped(*private_key).to_bytes()
}

/// Parsed generic Netlink attribute slice.
#[derive(Debug, Clone, Copy)]
pub struct NlaSlice<'a> {
    pub raw_type: u16,
    pub kind: u16,
    pub payload: &'a [u8],
}

pub const fn nla_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Append a single aligned Netlink attribute (`u16 len, u16 typ, payload, padding`).
pub fn push_nla(out: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let nla_len = 4usize.saturating_add(payload.len());
    let len_u16 = u16::try_from(nla_len).unwrap_or(u16::MAX);
    out.extend_from_slice(&len_u16.to_ne_bytes());
    out.extend_from_slice(&attr_type.to_ne_bytes());
    out.extend_from_slice(payload);
    let pad = nla_align(nla_len) - nla_len;
    out.resize(out.len() + pad, 0);
}

/// Append a NUL-terminated string attribute.
pub fn push_nla_str(out: &mut Vec<u8>, attr_type: u16, value: &str) {
    let mut bytes = value.as_bytes().to_vec();
    bytes.push(0);
    push_nla(out, attr_type, &bytes);
}

/// Append a nested Netlink attribute whose children were built by `build_children`.
pub fn push_nla_nested<F>(out: &mut Vec<u8>, attr_type: u16, build_children: F)
where
    F: FnOnce(&mut Vec<u8>),
{
    let mut children = Vec::new();
    build_children(&mut children);
    push_nla(out, attr_type | NLA_F_NESTED, &children);
}

/// Parse sequential Netlink attributes from a buffer.
pub fn parse_nlas(mut bytes: &[u8]) -> FabricResult<Vec<NlaSlice<'_>>> {
    let mut attrs = Vec::new();
    while bytes.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([bytes[0], bytes[1]]));
        let raw_type = u16::from_ne_bytes([bytes[2], bytes[3]]);
        if len < 4 || len > bytes.len() {
            return Err(FabricError::InvalidState(format!(
                "invalid nla length {len} (remaining {})",
                bytes.len()
            )));
        }
        attrs.push(NlaSlice {
            raw_type,
            kind: raw_type & NLA_TYPE_MASK,
            payload: &bytes[4..len],
        });
        let step = nla_align(len).min(bytes.len());
        bytes = &bytes[step..];
    }
    Ok(attrs)
}

/// Wrap a Netlink payload in a 16-byte `nlmsghdr`.
pub fn wrap_nlmsg(msg_type: u16, flags: u16, seq: u32, pid: u32, body: &[u8]) -> Vec<u8> {
    let total_len = NLMSG_HDR_LEN + body.len();
    let total_u32 = u32::try_from(total_len).unwrap_or(u32::MAX);
    let mut msg = Vec::with_capacity(nla_align(total_len));
    msg.extend_from_slice(&total_u32.to_ne_bytes());
    msg.extend_from_slice(&msg_type.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&pid.to_ne_bytes());
    msg.extend_from_slice(body);
    let pad = nla_align(msg.len()) - msg.len();
    msg.resize(msg.len() + pad, 0);
    msg
}

/// Build `GENL_ID_CTRL` `CTRL_CMD_GETFAMILY` request for `"wireguard"` or any genl family.
pub fn build_genl_get_family_msg(seq: u32, family_name: &str) -> Vec<u8> {
    let mut body = vec![CTRL_CMD_GETFAMILY, 1, 0, 0];
    push_nla_str(&mut body, CTRL_ATTR_FAMILY_NAME, family_name);
    wrap_nlmsg(GENL_ID_CTRL, NLM_F_REQUEST | NLM_F_ACK, seq, 0, &body)
}

/// Parse `CTRL_ATTR_FAMILY_ID` out of a `CTRL_CMD_NEWFAMILY` Generic Netlink message body (after nlmsghdr).
pub fn parse_genl_family_id(nl_body: &[u8]) -> FabricResult<u16> {
    if nl_body.len() < GENL_HDR_LEN {
        return Err(FabricError::InvalidState("truncated genlmsghdr".into()));
    }
    let attrs = parse_nlas(&nl_body[GENL_HDR_LEN..])?;
    for a in attrs {
        if a.kind == CTRL_ATTR_FAMILY_ID && a.payload.len() >= 2 {
            return Ok(u16::from_ne_bytes([a.payload[0], a.payload[1]]));
        }
    }
    Err(FabricError::NotFound("CTRL_ATTR_FAMILY_ID absent".into()))
}

/// Build a pure-Rust `RTM_GETLINK` dump request over `NETLINK_ROUTE`.
pub fn build_rtm_getlink_dump_msg(seq: u32) -> Vec<u8> {
    // struct ifinfomsg is 16 zero bytes when querying all interfaces (AF_UNSPEC).
    let ifinfo = [0u8; 16];
    wrap_nlmsg(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq, 0, &ifinfo)
}

/// Encode `SocketAddr` into kernel `struct sockaddr_in` (16B) or `struct sockaddr_in6` (28B).
pub fn encode_sockaddr_bytes(addr: SocketAddr) -> Vec<u8> {
    match addr {
        SocketAddr::V4(v4) => {
            let mut buf = [0u8; 16];
            buf[0..2].copy_from_slice(&AF_INET_U16.to_ne_bytes());
            buf[2..4].copy_from_slice(&v4.port().to_be_bytes());
            buf[4..8].copy_from_slice(&v4.ip().octets());
            buf.to_vec()
        }
        SocketAddr::V6(v6) => {
            let mut buf = [0u8; 28];
            buf[0..2].copy_from_slice(&AF_INET6_U16.to_ne_bytes());
            buf[2..4].copy_from_slice(&v6.port().to_be_bytes());
            // flowinfo [4..8] = 0
            buf[8..24].copy_from_slice(&v6.ip().octets());
            buf[24..28].copy_from_slice(&v6.scope_id().to_ne_bytes());
            buf.to_vec()
        }
    }
}

/// Encode a `WG_CMD_SET_DEVICE` `NETLINK_GENERIC` request message for the WireGuard kernel driver.
pub fn build_wg_set_device_msg(
    wg_family_id: u16,
    seq: u32,
    cfg: &WgDeviceGenlConfig,
) -> FabricResult<Vec<u8>> {
    if !cfg.ifname.starts_with(WG_INTERFACE_PREFIX) {
        return Err(FabricError::InvalidState(format!(
            "WireGuard interface '{}' must carry 'wg-' prefix",
            cfg.ifname
        )));
    }
    let mut body = vec![WG_CMD_SET_DEVICE, WG_GENL_VERSION, 0, 0];
    push_nla_str(&mut body, WGDEVICE_A_IFNAME, &cfg.ifname);
    push_nla(&mut body, WGDEVICE_A_PRIVATE_KEY, &cfg.private_key);
    push_nla(
        &mut body,
        WGDEVICE_A_LISTEN_PORT,
        &cfg.listen_port.to_ne_bytes(),
    );
    if cfg.replace_peers {
        push_nla(
            &mut body,
            WGDEVICE_A_FLAGS,
            &WGDEVICE_F_REPLACE_PEERS.to_ne_bytes(),
        );
    }

    if !cfg.peers.is_empty() {
        push_nla_nested(&mut body, WGDEVICE_A_PEERS, |peers_buf| {
            for (idx, peer) in cfg.peers.iter().enumerate() {
                let idx_u16 = u16::try_from(idx).unwrap_or(0);
                push_nla_nested(peers_buf, idx_u16, |pbuf| {
                    push_nla(pbuf, WGPEER_A_PUBLIC_KEY, &peer.public_key);
                    if let Some(psk) = peer.preshared_key {
                        push_nla(pbuf, WGPEER_A_PRESHARED_KEY, &psk);
                    }
                    push_nla(
                        pbuf,
                        WGPEER_A_FLAGS,
                        &WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes(),
                    );
                    if let Some(ep) = peer.endpoint {
                        push_nla(pbuf, WGPEER_A_ENDPOINT, &encode_sockaddr_bytes(ep));
                    }
                    push_nla(
                        pbuf,
                        WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
                        &peer.persistent_keepalive_secs.to_ne_bytes(),
                    );
                    if !peer.allowed_ips.is_empty() {
                        push_nla_nested(pbuf, WGPEER_A_ALLOWEDIPS, |aips_buf| {
                            for (aidx, aip) in peer.allowed_ips.iter().enumerate() {
                                let aidx_u16 = u16::try_from(aidx).unwrap_or(0);
                                push_nla_nested(aips_buf, aidx_u16, |abuf| {
                                    match aip.addr {
                                        IpAddr::V4(v4) => {
                                            push_nla(
                                                abuf,
                                                WGALLOWEDIP_A_FAMILY,
                                                &AF_INET_U16.to_ne_bytes(),
                                            );
                                            push_nla(abuf, WGALLOWEDIP_A_IPADDR, &v4.octets());
                                        }
                                        IpAddr::V6(v6) => {
                                            push_nla(
                                                abuf,
                                                WGALLOWEDIP_A_FAMILY,
                                                &AF_INET6_U16.to_ne_bytes(),
                                            );
                                            push_nla(abuf, WGALLOWEDIP_A_IPADDR, &v6.octets());
                                        }
                                    }
                                    push_nla(abuf, WGALLOWEDIP_A_CIDR_MASK, &[aip.cidr_mask]);
                                });
                            }
                        });
                    }
                });
            }
        });
    }

    Ok(wrap_nlmsg(
        wg_family_id,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        0,
        &body,
    ))
}

/// Encode a `WG_CMD_GET_DEVICE` dump message for querying live WireGuard state.
pub fn build_wg_get_device_msg(wg_family_id: u16, seq: u32, ifname: &str) -> Vec<u8> {
    let mut body = vec![WG_CMD_GET_DEVICE, WG_GENL_VERSION, 0, 0];
    push_nla_str(&mut body, WGDEVICE_A_IFNAME, ifname);
    wrap_nlmsg(wg_family_id, NLM_F_REQUEST | NLM_F_DUMP, seq, 0, &body)
}

/// Payload of an attribute whose length the protocol fixes.
fn fixed<const LEN: usize>(attr: &NlaSlice<'_>) -> FabricResult<[u8; LEN]> {
    attr.payload.try_into().map_err(|_| {
        FabricError::Transport(format!(
            "netlink attribute {} has {} bytes instead of {LEN}",
            attr.kind,
            attr.payload.len()
        ))
    })
}

/// Reads a `struct __kernel_timespec`, which is zero for a peer that never completed a handshake.
fn handshake_time(timespec: [u8; 16]) -> FabricResult<Option<SystemTime>> {
    let [s0, s1, s2, s3, s4, s5, s6, s7, n0, n1, n2, n3, n4, n5, n6, n7] = timespec;
    let seconds = i64::from_ne_bytes([s0, s1, s2, s3, s4, s5, s6, s7]);
    let nanos = i64::from_ne_bytes([n0, n1, n2, n3, n4, n5, n6, n7]);
    if (seconds, nanos) == (0, 0) {
        return Ok(None);
    }
    let since_epoch = u64::try_from(seconds)
        .ok()
        .zip(u32::try_from(nanos).ok())
        .map(|(seconds, nanos)| Duration::new(seconds, nanos))
        .ok_or_else(|| {
            FabricError::Transport(format!("invalid last_handshake {seconds} s {nanos} ns"))
        })?;
    Ok(Some(SystemTime::UNIX_EPOCH + since_epoch))
}

/// Reads one entry of `WGPEER_A_ALLOWEDIPS`.
fn parse_allowed_ip(item: &NlaSlice<'_>) -> FabricResult<WgAllowedIp> {
    let mut addr = None;
    let mut cidr_mask = None;
    for attr in parse_nlas(item.payload)? {
        match attr.kind {
            // The length of the address says which family it is.
            WGALLOWEDIP_A_IPADDR if attr.payload.len() == 4 => {
                addr = Some(IpAddr::from(fixed::<4>(&attr)?));
            }
            WGALLOWEDIP_A_IPADDR => addr = Some(IpAddr::from(fixed::<16>(&attr)?)),
            WGALLOWEDIP_A_CIDR_MASK => cidr_mask = Some(u8::from_ne_bytes(fixed(&attr)?)),
            _ => {}
        }
    }
    addr.zip(cidr_mask)
        .map(|(addr, cidr_mask)| WgAllowedIp { addr, cidr_mask })
        .ok_or_else(|| FabricError::Transport("allowed IP without address or mask".into()))
}

/// Parse one `WG_CMD_GET_DEVICE` message (bytes immediately after 16B `nlmsghdr`). A device with many peers takes several, which [`WgDeviceSnapshot::append`] joins.
pub fn parse_wg_get_device_reply(nl_body: &[u8]) -> FabricResult<WgDeviceSnapshot> {
    if nl_body.len() < GENL_HDR_LEN {
        return Err(FabricError::InvalidState("truncated WG genlmsghdr".into()));
    }
    let mut snap = WgDeviceSnapshot::default();
    for attr in parse_nlas(&nl_body[GENL_HDR_LEN..])? {
        match attr.kind {
            WGDEVICE_A_IFNAME => {
                let s = attr
                    .payload
                    .split(|&b| b == 0)
                    .next()
                    .unwrap_or(attr.payload);
                snap.ifname = String::from_utf8_lossy(s).into_owned();
            }
            WGDEVICE_A_PUBLIC_KEY if attr.payload.len() == 32 => {
                let mut pk = [0u8; 32];
                pk.copy_from_slice(attr.payload);
                snap.public_key = Some(pk);
            }
            WGDEVICE_A_LISTEN_PORT if attr.payload.len() >= 2 => {
                snap.listen_port = u16::from_ne_bytes([attr.payload[0], attr.payload[1]]);
            }
            WGDEVICE_A_PEERS => {
                for peer_item in parse_nlas(attr.payload)? {
                    let mut peer = WgPeerSnapshot::default();
                    for attr in parse_nlas(peer_item.payload)? {
                        match attr.kind {
                            WGPEER_A_PUBLIC_KEY => peer.public_key = fixed(&attr)?,
                            WGPEER_A_LAST_HANDSHAKE_TIME => {
                                peer.last_handshake = handshake_time(fixed(&attr)?)?;
                            }
                            WGPEER_A_RX_BYTES => peer.rx_bytes = u64::from_ne_bytes(fixed(&attr)?),
                            WGPEER_A_TX_BYTES => peer.tx_bytes = u64::from_ne_bytes(fixed(&attr)?),
                            WGPEER_A_ALLOWEDIPS => {
                                for item in parse_nlas(attr.payload)? {
                                    peer.allowed_ips.push(parse_allowed_ip(&item)?);
                                }
                            }
                            _ => {}
                        }
                    }
                    snap.peers.push(peer);
                }
            }
            _ => {}
        }
    }
    Ok(snap)
}

/// Inspect raw `nlmsgerr` (first 4 bytes after `nlmsghdr` are `i32` errno; `0` = ACK).
pub fn decode_nlmsg_error(nl_body: &[u8]) -> Option<i32> {
    if nl_body.len() >= 4 {
        Some(i32::from_ne_bytes([
            nl_body[0], nl_body[1], nl_body[2], nl_body[3],
        ]))
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
mod linux_socket {
    use super::*;
    use rustix::net::netlink::{self, SocketAddrNetlink};
    use rustix::net::{
        bind, recv, sendto, socket, AddressFamily, Protocol, RecvFlags, SendFlags, SocketType,
    };

    fn netlink_exchange(
        protocol: Option<Protocol>,
        req: &[u8],
    ) -> FabricResult<Vec<(u16, Vec<u8>)>> {
        let fd = socket(AddressFamily::NETLINK, SocketType::RAW, protocol)
            .map_err(|e| FabricError::Transport(format!("AF_NETLINK socket: {e}")))?;
        bind(&fd, &SocketAddrNetlink::new(0, 0))
            .map_err(|e| FabricError::Transport(format!("AF_NETLINK bind: {e}")))?;
        let dest = SocketAddrNetlink::new(0, 0);
        sendto(&fd, req, SendFlags::empty(), &dest)
            .map_err(|e| FabricError::Transport(format!("AF_NETLINK sendto: {e}")))?;

        let mut replies = Vec::new();
        let mut buf = vec![0u8; 65_536];
        loop {
            let (nread, _) = recv(&fd, &mut buf[..], RecvFlags::empty())
                .map_err(|e| FabricError::Transport(format!("AF_NETLINK recv: {e}")))?;
            if nread == 0 {
                break;
            }
            let mut done = false;
            for message in parse_nlmsgs(&buf[..nread])? {
                match message.msg_type {
                    NLMSG_DONE => done = true,
                    NLMSG_ERROR => match decode_nlmsg_error(message.body) {
                        Some(0) => done = true,
                        errno => {
                            return Err(FabricError::Transport(format!(
                                "kernel netlink error errno={errno:?}"
                            )));
                        }
                    },
                    _ => {
                        replies.push((message.msg_type, message.body.to_vec()));
                        done |= message.flags & NLM_F_MULTI == 0;
                    }
                }
            }
            if done {
                break;
            }
        }
        Ok(replies)
    }

    /// Resolve a Generic Netlink family ID (such as `"wireguard"`) directly from the kernel.
    pub fn resolve_genl_family_id(family_name: &str) -> FabricResult<u16> {
        let req = build_genl_get_family_msg(1, family_name);
        let replies = netlink_exchange(Some(netlink::GENERIC), &req)?;
        for (msg_type, body) in replies {
            if msg_type == GENL_ID_CTRL {
                return parse_genl_family_id(&body);
            }
        }
        Err(FabricError::NotFound(format!(
            "Generic Netlink family '{family_name}' unavailable"
        )))
    }

    /// Enumerate live kernel network links via `NETLINK_ROUTE` `RTM_GETLINK`.
    pub fn list_kernel_links() -> FabricResult<Vec<(u32, String)>> {
        let req = build_rtm_getlink_dump_msg(2);
        let replies = netlink_exchange(None, &req)?;
        let mut links = Vec::new();
        for (msg_type, body) in replies {
            if msg_type != RTM_NEWLINK || body.len() < 16 {
                continue;
            }
            let ifindex = u32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
            for attr in parse_nlas(&body[16..])? {
                if attr.kind == IFLA_IFNAME {
                    let name = attr
                        .payload
                        .split(|&b| b == 0)
                        .next()
                        .unwrap_or(attr.payload);
                    links.push((ifindex, String::from_utf8_lossy(name).into_owned()));
                    break;
                }
            }
        }
        Ok(links)
    }

    /// Configure a kernel WireGuard device & peers via `NETLINK_GENERIC` `"wireguard"`.
    pub fn apply_wg_device_genetlink(cfg: &WgDeviceGenlConfig) -> FabricResult<()> {
        let fam = resolve_genl_family_id(WG_GENL_NAME)?;
        let req = build_wg_set_device_msg(fam, 3, cfg)?;
        let _ = netlink_exchange(Some(netlink::GENERIC), &req)?;
        Ok(())
    }

    /// Read live WireGuard device state back from the Linux kernel via `WG_CMD_GET_DEVICE`.
    pub fn query_wg_device_genetlink(ifname: &str) -> FabricResult<WgDeviceSnapshot> {
        let fam = resolve_genl_family_id(WG_GENL_NAME)?;
        let req = build_wg_get_device_msg(fam, 4, ifname);
        let replies = netlink_exchange(Some(netlink::GENERIC), &req)?;
        let mut device: Option<WgDeviceSnapshot> = None;
        for (_, body) in replies.iter().filter(|(msg_type, _)| *msg_type == fam) {
            let part = parse_wg_get_device_reply(body)?;
            match &mut device {
                Some(device) => device.append(part),
                None => device = Some(part),
            }
        }
        device.ok_or_else(|| {
            FabricError::NotFound(format!(
                "WireGuard interface '{ifname}' not found via genetlink"
            ))
        })
    }
}

#[cfg(not(target_os = "linux"))]
mod linux_socket {
    use super::*;

    pub fn resolve_genl_family_id(_family_name: &str) -> FabricResult<u16> {
        Err(FabricError::InvalidState(
            "AF_NETLINK genetlink requires a Linux kernel host".into(),
        ))
    }

    pub fn list_kernel_links() -> FabricResult<Vec<(u32, String)>> {
        Err(FabricError::InvalidState(
            "NETLINK_ROUTE requires a Linux kernel host".into(),
        ))
    }

    pub fn apply_wg_device_genetlink(_cfg: &WgDeviceGenlConfig) -> FabricResult<()> {
        Err(FabricError::InvalidState(
            "WireGuard genetlink requires a Linux kernel host".into(),
        ))
    }

    pub fn query_wg_device_genetlink(_ifname: &str) -> FabricResult<WgDeviceSnapshot> {
        Err(FabricError::InvalidState(
            "WireGuard genetlink requires a Linux kernel host".into(),
        ))
    }
}

pub use linux_socket::{
    apply_wg_device_genetlink, list_kernel_links, query_wg_device_genetlink, resolve_genl_family_id,
};

/// Run a typed OS networking command optionally scoped inside a named Linux `netns`.
pub async fn run_net_cmd(netns: Option<&str>, prog: &str, args: &[&str]) -> FabricResult<String> {
    let mut cmd = if let Some(ns) = netns {
        let mut c = Command::new("ip");
        c.args(["netns", "exec", ns, prog]);
        c
    } else {
        Command::new(prog)
    };
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    let out = cmd
        .output()
        .await
        .map_err(|e| FabricError::Transport(format!("spawn {prog}: {e}")))?;
    if !out.status.success() {
        return Err(FabricError::Transport(format!(
            "{prog} {:?} failed ({}): {}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Apply real `ip6tnl external` (`encaplimit none`), `tc fq_codel`, and `MPTCP_PM_TYPE_USERSPACE`
/// sysctls inside an isolated Linux network namespace (or host namespace when `netns == None`).
pub async fn configure_linux_ip6tnl_tc_and_mptcp(
    netns: Option<&str>,
    wg_iface: &str,
    local_ula: Ipv6Addr,
    wg_mtu: u16,
    tnl_iface: &str,
    inner_mtu: u16,
) -> FabricResult<()> {
    if !wg_iface.starts_with(WG_INTERFACE_PREFIX) {
        return Err(FabricError::InvalidState(
            "WireGuard interface must start with wg-".into(),
        ));
    }
    let ula_cidr = format!("{local_ula}/128");
    let wg_mtu_s = wg_mtu.to_string();
    let inner_mtu_s = inner_mtu.to_string();

    run_net_cmd(
        netns,
        "ip",
        &["link", "set", "dev", wg_iface, "mtu", &wg_mtu_s],
    )
    .await?;
    run_net_cmd(
        netns,
        "ip",
        &["-6", "addr", "replace", &ula_cidr, "dev", wg_iface],
    )
    .await?;
    run_net_cmd(netns, "ip", &["link", "set", "dev", wg_iface, "up"]).await?;

    // Best-effort load ip6_tunnel before adding ip6tnl external.
    let _ = run_net_cmd(
        netns,
        "ip",
        &[
            "link",
            "add",
            tnl_iface,
            "type",
            "ip6tnl",
            "external",
            "encaplimit",
            "none",
        ],
    )
    .await?;
    run_net_cmd(
        netns,
        "ip",
        &["link", "set", "dev", tnl_iface, "mtu", &inner_mtu_s],
    )
    .await?;
    run_net_cmd(netns, "ip", &["link", "set", "dev", tnl_iface, "up"]).await?;

    // Apply P0-P5 AQM discipline with fq_codel on the encrypted WireGuard outer interface.
    run_net_cmd(
        netns,
        "tc",
        &["qdisc", "replace", "dev", wg_iface, "root", "fq_codel"],
    )
    .await?;

    // Enable userspace MPTCP path manager inside this network namespace.
    run_net_cmd(netns, "sysctl", &["-qw", "net.mptcp.enabled=1"]).await?;
    run_net_cmd(netns, "sysctl", &["-qw", "net.mptcp.pm_type=1"]).await?;
    Ok(())
}
