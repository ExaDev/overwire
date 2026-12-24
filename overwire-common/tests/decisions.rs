#![forbid(unsafe_code)]
//! Which packets the programs let in, decided on bytes and rules that a test makes.

use std::collections::BTreeMap;

use overwire_common::{
    is_admitted, is_untunnelled, AdmitKey, ETH_P_IP, ETH_P_IPV6, INNER_DESTINATION, INNER_SOURCE,
    IPPROTO_IPV6, MAX_EXTENSION_HEADERS,
};

const HOPOPTS: u8 = 0;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ROUTING: u8 = 43;
const FRAGMENT: u8 = 44;
const AH: u8 = 51;
const ICMPV6: u8 = 58;
const NO_NEXT_HEADER: u8 = 59;
const DSTOPTS: u8 = 60;
const ETH_P_ARP: u16 = 0x0806;

/// An extension header without the next header, which [`ipv6`] fills in: its type and its bytes.
type Extension = (u8, Vec<u8>);

fn options(kind: u8, eights: u8) -> Extension {
    let mut bytes = vec![0; usize::from(eights) * 8];
    bytes[1] = eights - 1;
    (kind, bytes)
}

fn authentication(words: u8) -> Extension {
    let mut bytes = vec![0; usize::from(words) * 4];
    bytes[1] = words - 2;
    (AH, bytes)
}

/// `offset` counts eights of bytes, as the header does.
fn fragment(offset: u16) -> Extension {
    let more_fragments = 1;
    let [high, low] = (offset << 3 | more_fragments).to_be_bytes();
    (FRAGMENT, vec![0, 0, high, low, 0, 0, 0, 1])
}

/// Headers of an IPv6 packet that has `extensions` and then a payload of the protocol `last`, which it leaves out.
fn ipv6(extensions: &[Extension], last: u8) -> Vec<u8> {
    let mut packet = vec![0; 40];
    packet[0] = 0x60;
    let mut next_header = 6;
    for (kind, bytes) in extensions {
        packet[next_header] = *kind;
        next_header = packet.len();
        packet.extend(bytes);
    }
    packet[next_header] = last;
    packet
}

fn ipv4(protocol: u8) -> Vec<u8> {
    let mut packet = vec![0; 20];
    packet[0] = 0x45;
    packet[9] = protocol;
    packet
}

fn goes_on(ether_type: u16, packet: &[u8]) -> bool {
    is_untunnelled(ether_type, |offset| {
        let rest = packet.get(usize::try_from(offset).ok()?..)?;
        rest.first_chunk().copied()
    })
}

#[test]
fn a_packet_without_an_ipv6_packet_inside_goes_on() {
    for last in [TCP, UDP, ICMPV6, NO_NEXT_HEADER] {
        for extensions in [
            vec![],
            vec![options(DSTOPTS, 2)],
            vec![options(HOPOPTS, 1), options(ROUTING, 3), fragment(0)],
            vec![fragment(0), authentication(6), options(DSTOPTS, 1)],
        ] {
            assert!(
                goes_on(ETH_P_IPV6, &ipv6(&extensions, last)),
                "{extensions:?} {last}"
            );
        }
        assert!(goes_on(ETH_P_IP, &ipv4(last)));
    }
    // What follows the header of a later fragment is payload, whatever that header calls it.
    for last in [UDP, DSTOPTS] {
        assert!(goes_on(ETH_P_IPV6, &ipv6(&[fragment(1)], last)));
    }
    assert!(goes_on(ETH_P_ARP, &[]));
}

#[test]
fn an_ipv6_packet_inside_is_found_behind_every_extension_header() {
    let every = [
        options(HOPOPTS, 1),
        options(DSTOPTS, 2),
        options(ROUTING, 3),
        fragment(0),
        authentication(6),
        options(DSTOPTS, 32),
    ];
    assert!(!goes_on(ETH_P_IPV6, &ipv6(&[], IPPROTO_IPV6)));
    assert!(!goes_on(ETH_P_IPV6, &ipv6(&every, IPPROTO_IPV6)));
    for extension in every.iter().chain([&fragment(1), &fragment(8191)]) {
        let packet = ipv6(std::slice::from_ref(extension), IPPROTO_IPV6);
        assert!(!goes_on(ETH_P_IPV6, &packet), "{extension:?}");
    }
    assert!(!goes_on(ETH_P_IP, &ipv4(IPPROTO_IPV6)));
}

#[test]
fn a_packet_that_cannot_be_read_does_not_go_on() -> Result<(), std::num::TryFromIntError> {
    let packet = ipv6(&[options(HOPOPTS, 2), options(DSTOPTS, 1)], TCP);
    for end in (0..8).chain(40..44).chain(56..60) {
        assert!(!goes_on(ETH_P_IPV6, &packet[..end]), "{end}");
    }
    assert!(!goes_on(ETH_P_IP, &ipv4(TCP)[..11]));

    let most = usize::try_from(MAX_EXTENSION_HEADERS)?;
    for (count, last, expected) in [
        (most, TCP, true),
        (most, IPPROTO_IPV6, false),
        (most + 1, TCP, false),
    ] {
        let packet = ipv6(&vec![options(DSTOPTS, 1); count], last);
        assert_eq!(goes_on(ETH_P_IPV6, &packet), expected, "{count} {last}");
    }
    Ok(())
}

const HOST: [u8; 16] = [1; 16];
const OTHER_HOST: [u8; 16] = [2; 16];
const HERE: [u8; 16] = [3; 16];
const MOVED: [u8; 16] = [4; 16];
const OWNED: [u8; 16] = [5; 16];
const STRANGER: [u8; 16] = [6; 16];
const WINDOW_ENDS: u64 = 1_000;

#[test]
fn a_rule_holds_for_its_tunnel_address_its_field_and_its_time() {
    let key = |inner, field| AdmitKey {
        outer: HOST,
        inner,
        field,
    };
    let rules = BTreeMap::from([
        (key(OWNED, INNER_SOURCE), u64::MAX),
        (key(MOVED, INNER_DESTINATION), WINDOW_ENDS),
        // A rule about the source that ended does not hide the one about the destination.
        (key(STRANGER, INNER_SOURCE), 1),
    ]);
    for (outer, src, dst, now, expected) in [
        (HOST, OWNED, HERE, u64::MAX - 1, true),
        (OTHER_HOST, OWNED, HERE, 0, false),
        (HOST, STRANGER, HERE, 0, true),
        (HOST, STRANGER, HERE, 1, false),
        (HOST, STRANGER, MOVED, WINDOW_ENDS - 1, true),
        (HOST, STRANGER, MOVED, WINDOW_ENDS, false),
        (OTHER_HOST, STRANGER, MOVED, 0, false),
        // The addresses are in the other field than the one the rule is about.
        (HOST, MOVED, HERE, 0, false),
        (HOST, HERE, OWNED, 0, false),
    ] {
        assert_eq!(
            is_admitted(outer, src, dst, now, |key| rules.get(key).copied()),
            expected,
            "{outer:?} {src:?} {dst:?} {now}"
        );
    }
}
