#![forbid(unsafe_code)]
//! Milestone M9-1 live Linux `rtnetlink`, WireGuard `NETLINK_GENERIC`, `ip6tnl external`,
//! `tc fq_codel`, `MPTCP_PM_TYPE_USERSPACE`, and `.fabric.internal` UDP/TCP DNS tests.

use std::net::{Ipv6Addr, SocketAddr};

use fabric_schema::identity::{
    EndpointRecord, EndpointState, EntityId, FabricId, FaultDomainTuple, HostId, MemberId,
};
use fabric_traits::WgVipController;
use overwire::dns_server::{
    build_query_packet, parse_response_records, FabricInternalDnsServer, DNS_TYPE_A, DNS_TYPE_AAAA,
    DNS_TYPE_ANY, DNS_TYPE_SRV, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED,
};
use overwire::linux_netlink::{
    build_genl_get_family_msg, build_rtm_getlink_dump_msg, build_wg_get_device_msg,
    build_wg_set_device_msg, parse_wg_get_device_reply, push_nla, push_nla_nested, push_nla_str,
    wireguard_public_key, WgAllowedIp, WgDeviceGenlConfig, WgPeerGenlConfig, AF_INET6_U16,
    GENL_ID_CTRL, NLA_F_NESTED, NLM_F_ACK, NLM_F_REQUEST, WGALLOWEDIP_A_CIDR_MASK,
    WGALLOWEDIP_A_FAMILY, WGALLOWEDIP_A_IPADDR, WGDEVICE_A_IFNAME, WGDEVICE_A_LISTEN_PORT,
    WGDEVICE_A_PEERS, WGDEVICE_A_PUBLIC_KEY, WGPEER_A_ALLOWEDIPS, WGPEER_A_PUBLIC_KEY,
    WG_CMD_GET_DEVICE, WG_CMD_SET_DEVICE, WG_GENL_VERSION,
};
use overwire::OverwireController;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

#[cfg(target_os = "linux")]
fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0f)] as char);
    }
    s
}

#[test]
fn m9_netlink_wire_codec_and_wireguard_genl_roundtrip() {
    let fam_msg = build_genl_get_family_msg(1, "wireguard");
    let msg_type = u16::from_ne_bytes([fam_msg[4], fam_msg[5]]);
    let flags = u16::from_ne_bytes([fam_msg[6], fam_msg[7]]);
    assert_eq!(msg_type, GENL_ID_CTRL);
    assert_eq!(flags, NLM_F_REQUEST | NLM_F_ACK);
    assert!(fam_msg
        .windows(b"wireguard\0".len())
        .any(|w| w == b"wireguard\0"));

    let rtm_msg = build_rtm_getlink_dump_msg(2);
    assert_eq!(rtm_msg.len(), 32); // 16B nlmsghdr + 16B ifinfomsg

    let mut priv_a = [0x11u8; 32];
    priv_a[0] &= 248;
    priv_a[31] = (priv_a[31] & 127) | 64;
    let mut priv_b = [0x22u8; 32];
    priv_b[0] &= 248;
    priv_b[31] = (priv_b[31] & 127) | 64;
    let pub_b = wireguard_public_key(&priv_b);
    let ula_b: Ipv6Addr = "fd00:9::b".parse().unwrap();

    let set_msg = build_wg_set_device_msg(
        29,
        3,
        &WgDeviceGenlConfig {
            ifname: "wg-fab0".into(),
            private_key: priv_a,
            listen_port: 51820,
            replace_peers: true,
            peers: vec![WgPeerGenlConfig {
                public_key: pub_b,
                preshared_key: Some([0x55; 32]),
                endpoint: Some("192.0.2.2:51821".parse().unwrap()),
                persistent_keepalive_secs: 25,
                allowed_ips: vec![WgAllowedIp::host_ula_128(ula_b)],
            }],
        },
    )
    .unwrap();
    assert_eq!(set_msg[16], WG_CMD_SET_DEVICE);
    assert_eq!(set_msg[17], WG_GENL_VERSION);

    let get_msg = build_wg_get_device_msg(29, 4, "wg-fab0");
    assert_eq!(get_msg[16], WG_CMD_GET_DEVICE);

    // Synthesize kernel WG_CMD_GET_DEVICE reply body to verify parser round-trip.
    let mut reply_body = vec![WG_CMD_GET_DEVICE, WG_GENL_VERSION, 0, 0];
    push_nla_str(&mut reply_body, WGDEVICE_A_IFNAME, "wg-fab0");
    push_nla(
        &mut reply_body,
        WGDEVICE_A_PUBLIC_KEY,
        &wireguard_public_key(&priv_a),
    );
    push_nla(
        &mut reply_body,
        WGDEVICE_A_LISTEN_PORT,
        &51820u16.to_ne_bytes(),
    );
    push_nla_nested(&mut reply_body, WGDEVICE_A_PEERS, |peers| {
        push_nla_nested(peers, NLA_F_NESTED, |p| {
            push_nla(p, WGPEER_A_PUBLIC_KEY, &pub_b);
            push_nla_nested(p, WGPEER_A_ALLOWEDIPS, |aips| {
                push_nla_nested(aips, NLA_F_NESTED, |a| {
                    push_nla(a, WGALLOWEDIP_A_FAMILY, &AF_INET6_U16.to_ne_bytes());
                    push_nla(a, WGALLOWEDIP_A_IPADDR, &ula_b.octets());
                    push_nla(a, WGALLOWEDIP_A_CIDR_MASK, &[128u8]);
                });
            });
        });
    });

    let snap = parse_wg_get_device_reply(&reply_body).unwrap();
    assert_eq!(snap.ifname, "wg-fab0");
    assert_eq!(snap.listen_port, 51820);
    assert_eq!(snap.peers.len(), 1);
    assert_eq!(snap.peers[0].public_key, pub_b);
    assert_eq!(snap.peers[0].last_handshake, None);
    assert_eq!(
        snap.peers[0].allowed_ips,
        vec![WgAllowedIp::host_ula_128(ula_b)]
    );
}

async fn udp_dns_query(
    server: SocketAddr,
    id: u16,
    fqdn: &str,
    qtype: u16,
) -> overwire::dns_server::ParsedDnsResponse {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let req = build_query_packet(id, fqdn, qtype).unwrap();
    sock.send_to(&req, server).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = sock.recv_from(&mut buf).await.unwrap();
    parse_response_records(&buf[..n]).unwrap()
}

#[tokio::test]
async fn m9_live_dns_server_udp_and_tcp_over_loopback() {
    let fab = FabricId([0x42; 5]);
    let host_a = HostId([0x0a; 32]);
    let ent = EntityId([0x99; 32]);
    let ctrl = OverwireController::new(fab, host_a, "eth0");
    let expected_vip = ctrl.allocate_vip(fab, ent);

    ctrl.bind_named_endpoint(
        Some("api.prod.fabric.internal"),
        EndpointRecord {
            wg_vip: expected_vip.octets(),
            host_id: host_a,
            member_id: MemberId([1u8; 32]),
            weight: 50,
            state: EndpointState::Active,
            epoch: 1,
            fault_domain: FaultDomainTuple {
                site: "m9-lab".into(),
                host: "example-host".into(),
                rack_or_switch: Some("tb0".into()),
                shared_domain_id: None,
                asn: None,
            },
        },
        ent,
    )
    .unwrap();

    let srv = FabricInternalDnsServer::start(
        ctrl,
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();

    let aaaa = udp_dns_query(
        srv.udp_addr(),
        101,
        "api.prod.fabric.internal",
        DNS_TYPE_AAAA,
    )
    .await;
    assert_eq!(aaaa.rcode, RCODE_NOERROR);
    assert_eq!(aaaa.aaaa, vec![expected_vip]);

    let a_rec = udp_dns_query(srv.udp_addr(), 102, "api.prod.fabric.internal", DNS_TYPE_A).await;
    assert_eq!(a_rec.rcode, RCODE_NOERROR);
    assert_eq!(a_rec.a.len(), 1);
    assert_eq!(a_rec.a[0].octets()[0] & 0xc0, 0x40); // 100.64.0.0/10 CGNAT

    let srv_rec = udp_dns_query(
        srv.udp_addr(),
        103,
        "api.prod.fabric.internal",
        DNS_TYPE_SRV,
    )
    .await;
    assert_eq!(srv_rec.rcode, RCODE_NOERROR);
    assert_eq!(srv_rec.srv_count, 1);

    let nx = udp_dns_query(
        srv.udp_addr(),
        104,
        "missing.prod.fabric.internal",
        DNS_TYPE_AAAA,
    )
    .await;
    assert_eq!(nx.rcode, RCODE_NXDOMAIN);

    let refused = udp_dns_query(srv.udp_addr(), 105, "example.com", DNS_TYPE_A).await;
    assert_eq!(refused.rcode, RCODE_REFUSED);

    // Exercise DNS over TCP too.
    let mut tcp = TcpStream::connect(srv.tcp_addr()).await.unwrap();
    let q = build_query_packet(106, "api.prod.fabric.internal", DNS_TYPE_ANY).unwrap();
    let qlen = u16::try_from(q.len()).unwrap();
    tcp.write_all(&qlen.to_be_bytes()).await.unwrap();
    tcp.write_all(&q).await.unwrap();
    tcp.flush().await.unwrap();
    let mut rlen_buf = [0u8; 2];
    tcp.read_exact(&mut rlen_buf).await.unwrap();
    let rlen = usize::from(u16::from_be_bytes(rlen_buf));
    let mut resp_buf = vec![0u8; rlen];
    tcp.read_exact(&mut resp_buf).await.unwrap();
    let parsed_tcp = parse_response_records(&resp_buf).unwrap();
    assert_eq!(parsed_tcp.id, 106);
    assert_eq!(parsed_tcp.aaaa, vec![expected_vip]);
    assert_eq!(parsed_tcp.a.len(), 1);
    assert_eq!(parsed_tcp.srv_count, 1);

    srv.shutdown();
}

#[cfg(target_os = "linux")]
struct NetnsGuard {
    names: Vec<&'static str>,
}

#[cfg(target_os = "linux")]
impl Drop for NetnsGuard {
    fn drop(&mut self) {
        for ns in &self.names {
            let _ = std::process::Command::new("ip")
                .args(["netns", "del", ns])
                .status();
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires Linux CAP_NET_ADMIN / sudo ip netns and FABRIC_LIVE_NETNS=1"]
async fn gate_m9_live_linux_netns_wireguard_ip6tnl_tc_and_dns() {
    use overwire::linux_netlink::{configure_linux_ip6tnl_tc_and_mptcp, run_net_cmd};

    assert_eq!(
        std::env::var("FABRIC_LIVE_NETNS").ok().as_deref(),
        Some("1"),
        "set FABRIC_LIVE_NETNS=1 to run Linux kernel netns test"
    );

    let wg_ctl = env!("CARGO_BIN_EXE_overwire-wg-ctl");
    let ns_a = "fab-m9-a";
    let ns_b = "fab-m9-b";
    let _guard = NetnsGuard {
        names: vec![ns_a, ns_b],
    };

    // Clean any stale leftover from a prior killed run first.
    let _ = run_net_cmd(None, "ip", &["netns", "del", ns_a]).await;
    let _ = run_net_cmd(None, "ip", &["netns", "del", ns_b]).await;

    let _ = run_net_cmd(None, "modprobe", &["wireguard"]).await;
    let _ = run_net_cmd(None, "modprobe", &["ip6_tunnel"]).await;

    run_net_cmd(None, "ip", &["netns", "add", ns_a])
        .await
        .unwrap();
    run_net_cmd(None, "ip", &["netns", "add", ns_b])
        .await
        .unwrap();
    run_net_cmd(
        None,
        "ip",
        &[
            "link",
            "add",
            "veth-fab-a",
            "type",
            "veth",
            "peer",
            "name",
            "veth-fab-b",
        ],
    )
    .await
    .unwrap();
    run_net_cmd(None, "ip", &["link", "set", "veth-fab-a", "netns", ns_a])
        .await
        .unwrap();
    run_net_cmd(None, "ip", &["link", "set", "veth-fab-b", "netns", ns_b])
        .await
        .unwrap();

    run_net_cmd(Some(ns_a), "ip", &["link", "set", "lo", "up"])
        .await
        .unwrap();
    run_net_cmd(Some(ns_b), "ip", &["link", "set", "lo", "up"])
        .await
        .unwrap();
    run_net_cmd(
        Some(ns_a),
        "ip",
        &["addr", "add", "192.0.2.1/24", "dev", "veth-fab-a"],
    )
    .await
    .unwrap();
    run_net_cmd(
        Some(ns_b),
        "ip",
        &["addr", "add", "192.0.2.2/24", "dev", "veth-fab-b"],
    )
    .await
    .unwrap();
    run_net_cmd(Some(ns_a), "ip", &["link", "set", "veth-fab-a", "up"])
        .await
        .unwrap();
    run_net_cmd(Some(ns_b), "ip", &["link", "set", "veth-fab-b", "up"])
        .await
        .unwrap();

    // Create kernel WireGuard devices in both isolated namespaces.
    run_net_cmd(
        Some(ns_a),
        "ip",
        &["link", "add", "wg-fab0", "type", "wireguard"],
    )
    .await
    .unwrap();
    run_net_cmd(
        Some(ns_b),
        "ip",
        &["link", "add", "wg-fab0", "type", "wireguard"],
    )
    .await
    .unwrap();

    let fab = FabricId([0x77; 5]);
    let host_a = HostId([0x11; 32]);
    let host_b = HostId([0x22; 32]);
    let ctrl_a = OverwireController::new(fab, host_a, "veth-fab-a");
    let peer_b = ctrl_a
        .bind_underlay_peer(host_b, "lan0", "wg-fab0", 1420, 1280)
        .unwrap();
    let ula_a = ctrl_a.derive_ula_ip(fab, host_a, "lan0");
    let ula_b = peer_b.peer_underlay_ula;

    let mut priv_a = [0x31u8; 32];
    priv_a[0] &= 248;
    priv_a[31] = (priv_a[31] & 127) | 64;
    let mut priv_b = [0x42u8; 32];
    priv_b[0] &= 248;
    priv_b[31] = (priv_b[31] & 127) | 64;
    let pub_a = wireguard_public_key(&priv_a);
    let pub_b = wireguard_public_key(&priv_b);
    let psk = [0x66u8; 32];

    let priv_a_hex = to_hex(&priv_a);
    let priv_b_hex = to_hex(&priv_b);
    let pub_a_hex = to_hex(&pub_a);
    let pub_b_hex = to_hex(&pub_b);
    let psk_hex = to_hex(&psk);
    let ula_a_s = ula_a.to_string();
    let ula_b_s = ula_b.to_string();

    // Configure both WireGuard devices purely through our NETLINK_GENERIC client inside each netns!
    run_net_cmd(
        Some(ns_a),
        wg_ctl,
        &[
            "apply",
            "wg-fab0",
            &priv_a_hex,
            "51820",
            &pub_b_hex,
            &psk_hex,
            "192.0.2.2:51821",
            &ula_b_s,
        ],
    )
    .await
    .unwrap();
    // The other end has no key yet, so there cannot have been a handshake.
    let query_before = run_net_cmd(Some(ns_a), wg_ctl, &["query", "wg-fab0"])
        .await
        .unwrap();
    assert!(
        query_before.contains(&format!("peer={pub_b_hex} last_handshake=None rx=0")),
        "{query_before}"
    );
    run_net_cmd(
        Some(ns_b),
        wg_ctl,
        &[
            "apply",
            "wg-fab0",
            &priv_b_hex,
            "51821",
            &pub_a_hex,
            &psk_hex,
            "192.0.2.1:51820",
            &ula_a_s,
        ],
    )
    .await
    .unwrap();

    let query_a = run_net_cmd(Some(ns_a), wg_ctl, &["query", "wg-fab0"])
        .await
        .unwrap();
    assert!(query_a.contains("ifname=wg-fab0 port=51820 peers=1"));

    // Bring up ULA /128, ip6tnl external (encaplimit none), tc fq_codel, and MPTCP userspace PM.
    configure_linux_ip6tnl_tc_and_mptcp(Some(ns_a), "wg-fab0", ula_a, 1420, "ip6tnl-fab0", 1280)
        .await
        .unwrap();
    configure_linux_ip6tnl_tc_and_mptcp(Some(ns_b), "wg-fab0", ula_b, 1420, "ip6tnl-fab0", 1280)
        .await
        .unwrap();

    let route_b = format!("{ula_b}/128");
    let route_a = format!("{ula_a}/128");
    run_net_cmd(
        Some(ns_a),
        "ip",
        &["-6", "route", "replace", &route_b, "dev", "wg-fab0"],
    )
    .await
    .unwrap();
    run_net_cmd(
        Some(ns_b),
        "ip",
        &["-6", "route", "replace", &route_a, "dev", "wg-fab0"],
    )
    .await
    .unwrap();

    // Real encrypted IPv6 packet exchange across the kernel WireGuard tunnel.
    let ping_out = run_net_cmd(Some(ns_a), "ping", &["-6", "-c", "2", "-W", "2", &ula_b_s])
        .await
        .unwrap();
    assert!(ping_out.contains("2 received") || ping_out.contains("0% packet loss"));

    // The kernel now reports the handshake that the watchdog reads.
    let query_after = run_net_cmd(Some(ns_a), wg_ctl, &["query", "wg-fab0"])
        .await
        .unwrap();
    assert!(
        query_after.contains(&format!("peer={pub_b_hex} last_handshake=Some(")),
        "{query_after}"
    );

    let tnl_info = run_net_cmd(Some(ns_a), "ip", &["-d", "link", "show", "ip6tnl-fab0"])
        .await
        .unwrap();
    assert!(tnl_info.contains("ip6tnl"));
    assert!(tnl_info.contains("external"));

    let qdisc_out = run_net_cmd(Some(ns_a), "tc", &["qdisc", "show", "dev", "wg-fab0"])
        .await
        .unwrap();
    assert!(qdisc_out.contains("fq_codel"));

    println!("LIVE LINUX NETNS M9-1 GATE PASSED:\n{query_a}{qdisc_out}{ping_out}");
}
