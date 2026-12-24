#![forbid(unsafe_code)]
//! What a `WG_CMD_GET_DEVICE` dump of the kernel says about each peer.

use std::net::Ipv6Addr;
use std::time::{Duration, SystemTime};

use fabric_traits::FabricResult;
use overwire::linux_netlink::{
    parse_nlmsgs, parse_wg_get_device_reply, push_nla, push_nla_nested, wrap_nlmsg, WgPeerSnapshot,
    AF_INET6_U16, NLM_F_MULTI, WGALLOWEDIP_A_CIDR_MASK, WGALLOWEDIP_A_FAMILY, WGALLOWEDIP_A_IPADDR,
    WGDEVICE_A_PEERS, WGPEER_A_ALLOWEDIPS, WGPEER_A_LAST_HANDSHAKE_TIME, WGPEER_A_PUBLIC_KEY,
    WGPEER_A_RX_BYTES, WGPEER_A_TX_BYTES, WG_CMD_GET_DEVICE, WG_GENL_VERSION,
};

/// A message with one peer. Without a `handshake` it is the rest of a peer that did not fit into the message before.
fn peer_message(key: u8, handshake: Option<(i64, i64)>, allowed: &[Ipv6Addr]) -> Vec<u8> {
    let mut body = vec![WG_CMD_GET_DEVICE, WG_GENL_VERSION, 0, 0];
    push_nla_nested(&mut body, WGDEVICE_A_PEERS, |peers| {
        push_nla_nested(peers, 0, |peer| {
            push_nla(peer, WGPEER_A_PUBLIC_KEY, &[key; 32]);
            if let Some((seconds, nanos)) = handshake {
                let mut timespec = seconds.to_ne_bytes().to_vec();
                timespec.extend(nanos.to_ne_bytes());
                push_nla(peer, WGPEER_A_LAST_HANDSHAKE_TIME, &timespec);
                push_nla(peer, WGPEER_A_RX_BYTES, &148u64.to_ne_bytes());
                push_nla(peer, WGPEER_A_TX_BYTES, &92u64.to_ne_bytes());
            }
            push_nla_nested(peer, WGPEER_A_ALLOWEDIPS, |list| {
                for ip in allowed {
                    push_nla_nested(list, 0, |item| {
                        push_nla(item, WGALLOWEDIP_A_FAMILY, &AF_INET6_U16.to_ne_bytes());
                        push_nla(item, WGALLOWEDIP_A_IPADDR, &ip.octets());
                        push_nla(item, WGALLOWEDIP_A_CIDR_MASK, &[128]);
                    });
                }
            });
        });
    });
    body
}

#[test]
fn a_peer_reports_its_last_handshake_and_traffic() -> FabricResult<()> {
    let completed = SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 5);
    for (timespec, last_handshake) in [((0, 0), None), ((1_700_000_000, 5), Some(completed))] {
        let device = parse_wg_get_device_reply(&peer_message(1, Some(timespec), &[]))?;
        assert_eq!(
            device.peers,
            [WgPeerSnapshot {
                public_key: [1; 32],
                last_handshake,
                rx_bytes: 148,
                tx_bytes: 92,
                allowed_ips: Vec::new(),
            }]
        );
    }
    assert!(parse_wg_get_device_reply(&peer_message(1, Some((-1, 0)), &[])).is_err());
    Ok(())
}

#[test]
fn a_dump_over_several_messages_is_one_device() -> FabricResult<()> {
    let [a, b, c] = [1, 2, 3].map(|low| Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, low));
    let mut device = parse_wg_get_device_reply(&peer_message(1, Some((9, 0)), &[a]))?;
    device.append(parse_wg_get_device_reply(&peer_message(1, None, &[b]))?);
    device.append(parse_wg_get_device_reply(&peer_message(
        2,
        Some((8, 0)),
        &[c],
    ))?);
    let peers: Vec<_> = device
        .peers
        .iter()
        .map(|peer| {
            (
                peer.public_key[0],
                peer.last_handshake.is_some(),
                peer.allowed_ips.len(),
            )
        })
        .collect();
    assert_eq!(peers, [(1, true, 2), (2, true, 1)]);
    Ok(())
}

#[test]
fn every_message_of_a_datagram_is_read() -> FabricResult<()> {
    let messages: [(u16, &[u8]); 4] = [(20, b"same"), (21, b"size"), (22, b"other"), (23, b"x")];
    let mut datagram = Vec::new();
    for (index, (msg_type, body)) in messages.into_iter().enumerate() {
        let end = datagram.len() + 16 + body.len();
        datagram.extend(wrap_nlmsg(msg_type, NLM_F_MULTI, 1, 0, body));
        // The last message comes with and without its padding.
        for datagram in [&datagram[..], &datagram[..end]] {
            let read: Vec<_> = parse_nlmsgs(datagram)?
                .iter()
                .map(|message| (message.msg_type, message.body))
                .collect();
            assert_eq!(read, messages[..=index]);
        }
    }
    for len in [0u32, 15, 21] {
        let mut corrupt = wrap_nlmsg(20, 0, 1, 0, b"same");
        corrupt[..4].copy_from_slice(&len.to_ne_bytes());
        assert!(parse_nlmsgs(&corrupt).is_err(), "{len}");
    }
    Ok(())
}
