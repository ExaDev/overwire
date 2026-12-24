#![forbid(unsafe_code)]
//! Pure-Rust `.fabric.internal` UDP + TCP DNS server (`RFC 1035`) backed by
//! `OverwireController::resolve_internal_dns` (coupled `AAAA` `wg_vip`, CGNAT `A`, and `SRV`).

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use fabric_traits::{FabricError, FabricResult};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::OverwireController;

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_TYPE_SRV: u16 = 33;
pub const DNS_TYPE_ANY: u16 = 255;
pub const DNS_CLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

/// Decoded DNS question header and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub id: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

/// Decoded DNS answer view for conformance and loopback verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDnsResponse {
    pub id: u16,
    pub rcode: u8,
    pub aaaa: Vec<Ipv6Addr>,
    pub a: Vec<Ipv4Addr>,
    pub srv_count: usize,
}

/// Encode a dotted hostname into RFC 1035 DNS wire label format ending with a `0` root label.
pub fn encode_dns_name(name: &str) -> FabricResult<Vec<u8>> {
    let trimmed = name.trim_end_matches('.');
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    if trimmed.is_empty() {
        out.push(0);
        return Ok(out);
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(FabricError::InvalidState(format!(
                "invalid DNS label length in '{name}'"
            )));
        }
        out.push(u8::try_from(label.len()).unwrap_or(63));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

/// Decode a DNS name starting at `offset`, handling compression pointers with bounded hops.
pub fn decode_dns_name(packet: &[u8], start_offset: usize) -> FabricResult<(String, usize)> {
    let mut labels = Vec::new();
    let mut offset = start_offset;
    let mut next_after_name = None;
    let mut hops = 0usize;

    loop {
        if offset >= packet.len() {
            return Err(FabricError::InvalidState("truncated DNS name".into()));
        }
        let len_byte = packet[offset];
        if len_byte == 0 {
            if next_after_name.is_none() {
                next_after_name = Some(offset + 1);
            }
            break;
        }
        if (len_byte & 0xc0) == 0xc0 {
            if offset + 1 >= packet.len() {
                return Err(FabricError::InvalidState("truncated DNS pointer".into()));
            }
            let ptr = ((usize::from(len_byte & 0x3f)) << 8) | usize::from(packet[offset + 1]);
            if next_after_name.is_none() {
                next_after_name = Some(offset + 2);
            }
            offset = ptr;
            hops += 1;
            if hops > 16 {
                return Err(FabricError::InvalidState("DNS pointer loop".into()));
            }
            continue;
        }
        let len = usize::from(len_byte);
        let start = offset + 1;
        let end = start + len;
        if end > packet.len() {
            return Err(FabricError::InvalidState("truncated DNS label".into()));
        }
        let s = String::from_utf8(packet[start..end].to_vec())
            .map_err(|e| FabricError::InvalidState(format!("non-UTF8 DNS label: {e}")))?;
        labels.push(s);
        offset = end;
    }

    Ok((labels.join("."), next_after_name.unwrap_or(offset)))
}

/// Build an RFC 1035 single-question DNS query packet.
pub fn build_query_packet(id: u16, fqdn: &str, qtype: u16) -> FabricResult<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    pkt.extend_from_slice(&encode_dns_name(fqdn)?);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok(pkt)
}

/// Parse an incoming DNS query packet.
pub fn parse_dns_query(packet: &[u8]) -> FabricResult<DnsQuery> {
    if packet.len() < 12 {
        return Err(FabricError::InvalidState(
            "DNS packet shorter than 12 bytes".into(),
        ));
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return Err(FabricError::InvalidState(
            "DNS query missing question".into(),
        ));
    }
    let (qname, after_name) = decode_dns_name(packet, 12)?;
    if after_name + 4 > packet.len() {
        return Err(FabricError::InvalidState("DNS question truncated".into()));
    }
    let qtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
    let qclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
    Ok(DnsQuery {
        id,
        flags,
        qname,
        qtype,
        qclass,
        question_end: after_name + 4,
    })
}

/// Build an RFC 1035 DNS wire response using `OverwireController::resolve_internal_dns`.
pub fn build_dns_response(query_raw: &[u8], ctrl: &OverwireController) -> Vec<u8> {
    let query = match parse_dns_query(query_raw) {
        Ok(q) => q,
        Err(_) => {
            let mut out = vec![0u8; 12];
            if query_raw.len() >= 2 {
                out[0] = query_raw[0];
                out[1] = query_raw[1];
            }
            out[2] = 0x80;
            out[3] = RCODE_FORMERR;
            return out;
        }
    };

    let fqdn_lower = query.qname.trim_end_matches('.').to_ascii_lowercase();
    let rd_bit = query.flags & 0x0100;
    let base_flags = 0x8400u16 | rd_bit; // QR=1, AA=1

    let answer = match ctrl.resolve_internal_dns(&fqdn_lower) {
        Ok(a) => a,
        Err(FabricError::NotFound(_)) => {
            return empty_error_response(query_raw, &query, base_flags | u16::from(RCODE_NXDOMAIN));
        }
        Err(_) => {
            return empty_error_response(query_raw, &query, base_flags | u16::from(RCODE_REFUSED));
        }
    };

    let mut answers_wire = Vec::new();
    let mut ancount: u16 = 0;

    if query.qtype == DNS_TYPE_AAAA || query.qtype == DNS_TYPE_ANY {
        for v6 in &answer.aaaa {
            append_rr_ptr12(&mut answers_wire, DNS_TYPE_AAAA, 30, &v6.octets());
            ancount = ancount.saturating_add(1);
        }
    }
    if query.qtype == DNS_TYPE_A || query.qtype == DNS_TYPE_ANY {
        for v4 in &answer.a {
            append_rr_ptr12(&mut answers_wire, DNS_TYPE_A, 30, &v4.octets());
            ancount = ancount.saturating_add(1);
        }
    }
    if query.qtype == DNS_TYPE_SRV || query.qtype == DNS_TYPE_ANY {
        for (host_id, weight, state) in &answer.srv_targets {
            let prio: u16 = match state {
                fabric_schema::identity::EndpointState::Active => 0,
                fabric_schema::identity::EndpointState::Draining => 100,
                fabric_schema::identity::EndpointState::Dormant => 200,
            };
            let w16 = u16::try_from(*weight).unwrap_or(100);
            let target_host = format!("{}.node.fabric.internal", hex_short(&host_id.0[0..8]));
            if let Ok(target_wire) = encode_dns_name(&target_host) {
                let mut rdata = Vec::with_capacity(6 + target_wire.len());
                rdata.extend_from_slice(&prio.to_be_bytes());
                rdata.extend_from_slice(&w16.to_be_bytes());
                rdata.extend_from_slice(&443u16.to_be_bytes());
                rdata.extend_from_slice(&target_wire);
                append_rr_ptr12(&mut answers_wire, DNS_TYPE_SRV, 30, &rdata);
                ancount = ancount.saturating_add(1);
            }
        }
    }

    let mut out = Vec::with_capacity(query.question_end + answers_wire.len());
    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&(base_flags | u16::from(RCODE_NOERROR)).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&query_raw[12..query.question_end]);
    out.extend_from_slice(&answers_wire);
    out
}

/// Parse an RFC 1035 DNS response packet for client-side assertions.
pub fn parse_response_records(packet: &[u8]) -> FabricResult<ParsedDnsResponse> {
    if packet.len() < 12 {
        return Err(FabricError::InvalidState("DNS response < 12 bytes".into()));
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let rcode = u8::try_from(flags & 0x000f).unwrap_or(15);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);

    let mut cursor = 12usize;
    for _ in 0..qdcount {
        let (_, end_name) = decode_dns_name(packet, cursor)?;
        if end_name + 4 > packet.len() {
            return Err(FabricError::InvalidState(
                "truncated response question".into(),
            ));
        }
        cursor = end_name + 4;
    }

    let mut aaaa = Vec::new();
    let mut a = Vec::new();
    let mut srv_count = 0usize;

    for _ in 0..ancount {
        let (_, end_name) = decode_dns_name(packet, cursor)?;
        if end_name + 10 > packet.len() {
            return Err(FabricError::InvalidState("truncated RR header".into()));
        }
        let rtype = u16::from_be_bytes([packet[end_name], packet[end_name + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([
            packet[end_name + 8],
            packet[end_name + 9],
        ]));
        let rdata_start = end_name + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > packet.len() {
            return Err(FabricError::InvalidState("truncated RR rdata".into()));
        }
        let rdata = &packet[rdata_start..rdata_end];
        if rtype == DNS_TYPE_AAAA && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(rdata);
            aaaa.push(Ipv6Addr::from(octets));
        } else if rtype == DNS_TYPE_A && rdlen == 4 {
            a.push(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
        } else if rtype == DNS_TYPE_SRV && rdlen >= 7 {
            srv_count += 1;
        }
        cursor = rdata_end;
    }

    Ok(ParsedDnsResponse {
        id,
        rcode,
        aaaa,
        a,
        srv_count,
    })
}

fn empty_error_response(query_raw: &[u8], query: &DnsQuery, flags: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(query.question_end);
    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query_raw[12..query.question_end]);
    out
}

fn append_rr_ptr12(out: &mut Vec<u8>, rtype: u16, ttl: u32, rdata: &[u8]) {
    out.extend_from_slice(&0xc00cu16.to_be_bytes()); // compressed pointer to offset 12
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    let rdlen = u16::try_from(rdata.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(&rdata[..usize::from(rdlen)]);
}

fn hex_short(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0f)] as char);
    }
    s
}

/// Live UDP + TCP `.fabric.internal` DNS server handle.
#[derive(Debug)]
pub struct FabricInternalDnsServer {
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
}

impl FabricInternalDnsServer {
    /// Start live UDP and TCP DNS listeners backed by `ctrl`.
    pub async fn start(
        ctrl: OverwireController,
        udp_bind: SocketAddr,
        tcp_bind: SocketAddr,
    ) -> FabricResult<Self> {
        let udp_sock = UdpSocket::bind(udp_bind)
            .await
            .map_err(|e| FabricError::Transport(format!("bind DNS UDP {udp_bind}: {e}")))?;
        let udp_addr = udp_sock
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("DNS UDP local_addr: {e}")))?;

        let tcp_listener = TcpListener::bind(tcp_bind)
            .await
            .map_err(|e| FabricError::Transport(format!("bind DNS TCP {tcp_bind}: {e}")))?;
        let tcp_addr = tcp_listener
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("DNS TCP local_addr: {e}")))?;

        let (stop_tx, mut stop_rx_udp) = watch::channel(false);
        let mut stop_rx_tcp = stop_tx.subscribe();

        let ctrl_udp = ctrl.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                tokio::select! {
                    changed = stop_rx_udp.changed() => {
                        if changed.is_err() || *stop_rx_udp.borrow() {
                            break;
                        }
                    }
                    res = udp_sock.recv_from(&mut buf) => {
                        let Ok((n, src)) = res else { break; };
                        let reply = build_dns_response(&buf[..n], &ctrl_udp);
                        let _ = udp_sock.send_to(&reply, src).await;
                    }
                }
            }
        });

        let ctrl_tcp = ctrl;
        let tcp_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = stop_rx_tcp.changed() => {
                        if changed.is_err() || *stop_rx_tcp.borrow() {
                            break;
                        }
                    }
                    accepted = tcp_listener.accept() => {
                        let Ok((stream, _)) = accepted else { break; };
                        let c = ctrl_tcp.clone();
                        tokio::spawn(async move {
                            let _ = handle_tcp_dns_conn(stream, &c).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            udp_addr,
            tcp_addr,
            stop_tx,
            udp_task,
            tcp_task,
        })
    }

    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    pub fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        self.udp_task.abort();
        self.tcp_task.abort();
    }
}

impl Drop for FabricInternalDnsServer {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.udp_task.abort();
        self.tcp_task.abort();
    }
}

async fn handle_tcp_dns_conn(
    mut stream: TcpStream,
    ctrl: &OverwireController,
) -> std::io::Result<()> {
    let mut len_buf = [0u8; 2];
    if stream.read_exact(&mut len_buf).await.is_err() {
        return Ok(());
    }
    let msg_len = usize::from(u16::from_be_bytes(len_buf));
    if msg_len == 0 || msg_len > 4096 {
        return Ok(());
    }
    let mut query = vec![0u8; msg_len];
    stream.read_exact(&mut query).await?;
    let reply = build_dns_response(&query, ctrl);
    let reply_len = u16::try_from(reply.len()).unwrap_or(u16::MAX);
    stream.write_all(&reply_len.to_be_bytes()).await?;
    stream.write_all(&reply[..usize::from(reply_len)]).await?;
    stream.flush().await
}
