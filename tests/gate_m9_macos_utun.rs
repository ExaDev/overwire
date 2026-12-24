#![forbid(unsafe_code)]
//! Milestone M9-2 verification: Darwin `utun` BSD framing, pure-Rust userspace WireGuard tunnel,
//! OOB `PSK_*` rotation, `/etc/resolver/fabric.internal`, MP-QUIC `bridge*` failover, and the socket pair bridge of a macOS virtual machine.

use std::net::Ipv6Addr;

use fabric_schema::identity::{EntityId, FabricId, HostId};
use fabric_traits::WgVipController;
use overwire::linux_netlink::wireguard_public_key;
use overwire::macos_utun::{
    decode_darwin_utun_frame, encode_darwin_utun_frame, parse_darwin_ifconfig,
    DarwinResolverConfig, MpQuicPathScheduler, UserspaceWgTunnel, DARWIN_AF_INET, DARWIN_AF_INET6,
};
use overwire::OverwireController;

fn clamp(seed: u8) -> [u8; 32] {
    let mut k = [seed; 32];
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;
    k
}

#[test]
fn darwin_utun_af_framing_and_resolver_roundtrip() {
    let v4 = [0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0];
    let f4 = encode_darwin_utun_frame(&v4).unwrap();
    assert_eq!(
        decode_darwin_utun_frame(&f4).unwrap(),
        (DARWIN_AF_INET, &v4[..])
    );

    let v6 = [0x60u8, 0, 0, 0, 0, 4, 59, 64];
    let f6 = encode_darwin_utun_frame(&v6).unwrap();
    assert_eq!(
        decode_darwin_utun_frame(&f6).unwrap(),
        (DARWIN_AF_INET6, &v6[..])
    );

    assert!(encode_darwin_utun_frame(&[0x50, 0]).is_err());

    let res = DarwinResolverConfig {
        domain: "fabric.internal".into(),
        nameserver: "::1".parse().unwrap(),
        port: 5353,
        search_order: 1,
    };
    let rendered = res.render();
    assert!(rendered.contains("domain fabric.internal"));
    assert_eq!(DarwinResolverConfig::parse(&rendered).unwrap(), res);
}

#[tokio::test]
async fn userspace_wg_utun_live_udp_psk_rotation_vip_admission_and_mpquic_failover() {
    let fab = FabricId([0x99; 5]);
    let host_a = HostId([0x11; 32]);
    let host_b = HostId([0x22; 32]);
    let ent_a = EntityId([0xaa; 32]);
    let ent_b = EntityId([0xbb; 32]);

    let ctrl_b = OverwireController::new(fab, host_b, "en0");
    let peer_a_on_b = ctrl_b
        .bind_underlay_peer(host_a, "bridge0", "wg-utun0", 1420, 1280)
        .unwrap();
    let vip_a = ctrl_b.allocate_vip(fab, ent_a);
    let vip_b = ctrl_b.allocate_vip(fab, ent_b);
    let spoof_vip: Ipv6Addr = "fd99::dead".parse().unwrap();
    ctrl_b
        .associate_vip(peer_a_on_b.peer_underlay_ula, vip_a)
        .unwrap();

    let priv_a = clamp(0x31);
    let priv_b = clamp(0x42);
    let pub_a = wireguard_public_key(&priv_a);
    let pub_b = wireguard_public_key(&priv_b);
    let ula_b = ctrl_b.derive_ula_ip(fab, host_b, "bridge0");
    let psk1 = [0x55u8; 32];

    let mut tun_a = UserspaceWgTunnel::new("wg-utun0", priv_a, pub_b, ula_b, 1, psk1).unwrap();
    let mut tun_b = UserspaceWgTunnel::new(
        "wg-utun0",
        priv_b,
        pub_a,
        peer_a_on_b.peer_underlay_ula,
        1,
        psk1,
    )
    .unwrap();

    let addr_a = tun_a
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr_b = tun_b
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    // Legitimate inner wg_vip crosses live UDP encrypted tunnel and passes admission.
    tun_a
        .send_inner_ipv6(addr_b, vip_a, vip_b, b"mac-to-linux-m9")
        .await
        .unwrap();
    let (src, dst, body) = tun_b.recv_inner_ipv6(&ctrl_b, 1_000).await.unwrap();
    assert_eq!(
        (src, dst, body.as_slice()),
        (vip_a, vip_b, b"mac-to-linux-m9".as_slice())
    );

    // Spoofed inner wg_vip is rejected even after cryptographic decryption.
    tun_a
        .send_inner_ipv6(addr_b, spoof_vip, vip_b, b"spoofed")
        .await
        .unwrap();
    assert!(tun_b.recv_inner_ipv6(&ctrl_b, 1_000).await.is_err());

    // OOB PSK rotation updates both endpoints cleanly.
    let psk2 = [0x77u8; 32];
    tun_a.rotate_psk(2, psk2).unwrap();
    tun_b.rotate_psk(2, psk2).unwrap();
    tun_b
        .send_inner_ipv6(addr_a, vip_b, vip_a, b"epoch-2-ok")
        .await
        .unwrap();
    let ctrl_a = OverwireController::new(fab, host_a, "bridge0");
    let peer_b_on_a = ctrl_a
        .bind_underlay_peer(host_b, "bridge0", "wg-utun0", 1420, 1280)
        .unwrap();
    ctrl_a
        .associate_vip(peer_b_on_a.peer_underlay_ula, vip_b)
        .unwrap();
    let (_, _, reply) = tun_a.recv_inner_ipv6(&ctrl_a, 2_000).await.unwrap();
    assert_eq!(reply, b"epoch-2-ok");

    // Replay & tamper checks.
    let mut probe_tun = UserspaceWgTunnel::new("wg-utun0", priv_a, pub_b, ula_b, 2, psk2).unwrap();
    let mut verifier = UserspaceWgTunnel::new("wg-utun0", priv_b, pub_a, ula_b, 2, psk2).unwrap();
    let pkt = probe_tun.seal_packet(b"hello").unwrap();
    assert_eq!(verifier.open_packet(&pkt).unwrap(), b"hello");
    assert!(verifier.open_packet(&pkt).is_err()); // replay blocked
    let mut bad = probe_tun.seal_packet(b"tamper").unwrap();
    bad[0] ^= 0xff;
    assert!(verifier.open_packet(&bad).is_err());

    // MP-QUIC Thunderbolt pull 0 ms failover.
    let mut sched = MpQuicPathScheduler::default();
    sched.add_path("en0", 10, false);
    sched.add_path("bridge0", 100, true);
    assert_eq!(sched.select_primary().unwrap().iface, "bridge0");
    assert_eq!(sched.drop_interface_0ms("bridge0").unwrap().iface, "en0");

    // Portable Darwin ifconfig parser check.
    let parsed = parse_darwin_ifconfig(
        "bridge0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tstatus: active\nutun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n",
    );
    assert!(parsed.iter().any(|i| i.is_thunderbolt_bridge && i.up));
    assert!(parsed.iter().any(|i| i.is_utun && i.mtu == 1380));
}

#[cfg(unix)]
#[tokio::test]
async fn a_frame_crosses_the_virtual_machine_socket_bridge_whole() {
    use overwire::vz_bridge::VzNetSocketBridge;
    use tokio::net::UnixStream;

    let (s1, s2) = UnixStream::pair().unwrap();
    let mut b1 = VzNetSocketBridge::from_unix_stream(s1);
    let mut b2 = VzNetSocketBridge::from_unix_stream(s2);
    b1.send_packet(b"vz-l2-frame").await.unwrap();
    assert_eq!(b2.recv_packet().await.unwrap(), b"vz-l2-frame");
}

#[cfg(target_os = "macos")]
#[test]
fn live_macos_host_discovers_darwin_utun_and_or_bridge_interfaces() {
    let ifaces = overwire::macos_utun::discover_darwin_interfaces().unwrap();
    assert!(
        ifaces.iter().any(|i| i.is_utun || i.is_thunderbolt_bridge),
        "expected >=1 Darwin utun* or bridge* interface on macOS host, got {ifaces:?}"
    );
}
