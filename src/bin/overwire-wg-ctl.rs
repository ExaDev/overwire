#![forbid(unsafe_code)]
//! CLI helper applying/querying Fabric WireGuard `NETLINK_GENERIC` device config inside host or `netns`.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use overwire::linux_netlink::{
    apply_wg_device_genetlink, list_kernel_links, query_wg_device_genetlink,
    resolve_genl_family_id, WgAllowedIp, WgDeviceGenlConfig, WgPeerGenlConfig,
};

fn parse_hex32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", s.len()));
    }
    let mut out = [0u8; 32];
    let bytes = s.as_bytes();
    for i in 0..32 {
        let hi = char::from(bytes[i * 2])
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())?;
        let lo = char::from(bytes[i * 2 + 1])
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())?;
        out[i] = u8::try_from((hi << 4) | lo).unwrap_or(0);
    }
    Ok(out)
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0f)] as char);
    }
    s
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: overwire-wg-ctl <genl-id|links|query|apply>");
        std::process::exit(2);
    }

    match args[1].as_str() {
        "genl-id" => match resolve_genl_family_id("wireguard") {
            Ok(id) => println!("{id}"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        },
        "links" => match list_kernel_links() {
            Ok(links) => {
                for (idx, name) in links {
                    println!("{idx}: {name}");
                }
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        },
        "query" => {
            let Some(ifname) = args.get(2) else {
                eprintln!("usage: overwire-wg-ctl query <ifname>");
                std::process::exit(2);
            };
            match query_wg_device_genetlink(ifname) {
                Ok(snap) => {
                    println!(
                        "ifname={} port={} peers={} pub={}",
                        snap.ifname,
                        snap.listen_port,
                        snap.peers.len(),
                        snap.public_key.map(|k| to_hex(&k)).unwrap_or_default()
                    );
                    for peer in &snap.peers {
                        println!(
                            "peer={} last_handshake={:?} rx={} tx={}",
                            to_hex(&peer.public_key),
                            peer.last_handshake,
                            peer.rx_bytes,
                            peer.tx_bytes
                        );
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        "apply" => {
            // apply <ifname> <priv_hex> <listen_port> <peer_pub_hex> <psk_hex> <endpoint> <allowed_ula_v6>
            if args.len() < 9 {
                eprintln!(
                    "usage: overwire-wg-ctl apply <ifname> <priv_hex> <listen_port> <peer_pub_hex> <psk_hex> <endpoint> <allowed_ula_v6>"
                );
                std::process::exit(2);
            }
            let ifname = args[2].clone();
            let private_key = parse_hex32(&args[3]).unwrap_or_else(|e| panic!("{e}"));
            let listen_port: u16 = args[4].parse().unwrap_or_else(|e| panic!("port: {e}"));
            let peer_pub = parse_hex32(&args[5]).unwrap_or_else(|e| panic!("peer_pub: {e}"));
            let psk = parse_hex32(&args[6]).unwrap_or_else(|e| panic!("psk: {e}"));
            let endpoint: SocketAddr = args[7].parse().unwrap_or_else(|e| panic!("endpoint: {e}"));
            let allowed_v6: Ipv6Addr = args[8].parse().unwrap_or_else(|e| panic!("ula: {e}"));

            let cfg = WgDeviceGenlConfig {
                ifname,
                private_key,
                listen_port,
                replace_peers: true,
                peers: vec![WgPeerGenlConfig {
                    public_key: peer_pub,
                    preshared_key: Some(psk),
                    endpoint: Some(endpoint),
                    persistent_keepalive_secs: 25,
                    allowed_ips: vec![WgAllowedIp {
                        addr: IpAddr::V6(allowed_v6),
                        cidr_mask: 128,
                    }],
                }],
            };
            if let Err(e) = apply_wg_device_genetlink(&cfg) {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        other => {
            eprintln!("unknown subcommand '{other}'");
            std::process::exit(2);
        }
    }
}
