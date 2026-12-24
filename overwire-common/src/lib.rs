#![no_std]
//! Which packets the `overwire-ebpf` programs let in, and the layout of the map that they look it up in.
//!
//! The decisions are functions of what a caller reads from the packet and the map, so the kernel runs the code that the tests of this crate run.

/// `EtherType` of IPv4.
pub const ETH_P_IP: u16 = 0x0800;
/// `EtherType` of IPv6.
pub const ETH_P_IPV6: u16 = 0x86dd;
/// IP protocol number of an IPv6 packet inside another packet.
pub const IPPROTO_IPV6: u8 = 41;

const IPPROTO_HOPOPTS: u8 = 0;
const IPPROTO_ROUTING: u8 = 43;
const IPPROTO_FRAGMENT: u8 = 44;
const IPPROTO_AH: u8 = 51;
const IPPROTO_DSTOPTS: u8 = 60;

/// Bytes 8 to 12 of an IPv4 header: TTL, protocol, checksum.
const IPV4_PROTOCOL_WORD: u32 = 8;
/// Bytes 4 to 8 of an IPv6 header: payload length, next header, hop limit.
const IPV6_NEXT_HEADER_WORD: u32 = 4;
const IPV6_HEADER_LEN: u32 = 40;
/// Bits of the third and fourth byte of a fragment header that hold the offset.
const FRAGMENT_OFFSET_MASK: u16 = 0xfff8;

/// Extension headers read before a packet counts as unreadable. RFC 8200 section 4.1 names fewer in its recommended order, with no header twice other than the destination options.
pub const MAX_EXTENSION_HEADERS: u32 = 8;

/// Entries that the [`ADMIT_MAP`] holds.
pub const MAX_ADMIT_RULES: u32 = 65_536;

/// Name of the map from [`AdmitKey`] to the time in nanoseconds of `CLOCK_BOOTTIME` from which the rule no longer holds, `u64::MAX` for one without an end.
pub const ADMIT_MAP: &str = "ADMIT";

/// [`AdmitKey::field`] of a rule about the source of the inner packet.
pub const INNER_SOURCE: u32 = 1;
/// [`AdmitKey::field`] of a rule about the destination of the inner packet.
pub const INNER_DESTINATION: u32 = 2;

/// Lets packets in that come from the tunnel address `outer` and have `inner` as the address that `field` names.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct AdmitKey {
    /// Source of the outer header, which WireGuard authenticated.
    pub outer: [u8; 16],
    pub inner: [u8; 16],
    /// [`INNER_SOURCE`] or [`INNER_DESTINATION`].
    pub field: u32,
}

const _: () = assert!(size_of::<AdmitKey>() == 36);

// SAFETY: the type is `#[repr(C)]`, `Copy` and built from an integer and byte arrays, and the assertion above pins its size to the sum of its fields, so there is no padding and every bit pattern is valid.
#[cfg(all(feature = "user", target_os = "linux"))]
unsafe impl aya::Pod for AdmitKey {}

/// Whether a packet that no WireGuard interface received may go on: it does not carry an IPv6 packet, which a tunnel would unpack without anyone having authenticated the outer addresses.
///
/// `read` returns four bytes at an offset from the start of the IP header. A packet whose headers end early, or that has more than [`MAX_EXTENSION_HEADERS`] extension headers, may not go on.
#[inline(always)]
pub fn is_untunnelled(ether_type: u16, read: impl Fn(u32) -> Option<[u8; 4]>) -> bool {
    match ether_type {
        ETH_P_IP => {
            matches!(read(IPV4_PROTOCOL_WORD), Some([_, protocol, _, _]) if protocol != IPPROTO_IPV6)
        }
        ETH_P_IPV6 => is_untunnelled_ipv6(read).unwrap_or(false),
        _ => true,
    }
}

/// `None` when the headers end early or do not end.
#[inline(always)]
fn is_untunnelled_ipv6(read: impl Fn(u32) -> Option<[u8; 4]>) -> Option<bool> {
    let [_, _, mut header, _] = read(IPV6_NEXT_HEADER_WORD)?;
    let mut offset = IPV6_HEADER_LEN;
    for _ in 0..=MAX_EXTENSION_HEADERS {
        if header == IPPROTO_IPV6 {
            return Some(false);
        }
        if !matches!(
            header,
            IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_FRAGMENT | IPPROTO_AH | IPPROTO_DSTOPTS
        ) {
            return Some(true);
        }
        let [next, length, high, low] = read(offset)?;
        offset += match header {
            // Only the first fragment holds what comes after its header, and it is dropped by itself when that is an IPv6 packet.
            IPPROTO_FRAGMENT if u16::from_be_bytes([high, low]) & FRAGMENT_OFFSET_MASK != 0 => {
                return Some(next != IPPROTO_IPV6);
            }
            IPPROTO_FRAGMENT => 8,
            IPPROTO_AH => (u32::from(length) + 2) * 4,
            _ => (u32::from(length) + 1) * 8,
        };
        header = next;
    }
    None
}

/// Whether the tunnel lets in a packet from `src` to `dst` that came from the tunnel address `outer`, at `now_ns` nanoseconds of `CLOCK_BOOTTIME`. `expiry` looks up a rule in the [`ADMIT_MAP`].
#[inline(always)]
pub fn is_admitted(
    outer: [u8; 16],
    src: [u8; 16],
    dst: [u8; 16],
    now_ns: u64,
    expiry: impl Fn(&AdmitKey) -> Option<u64>,
) -> bool {
    let holds = |inner, field| {
        let key = AdmitKey {
            outer,
            inner,
            field,
        };
        matches!(expiry(&key), Some(expiry) if now_ns < expiry)
    };
    holds(src, INNER_SOURCE) || holds(dst, INNER_DESTINATION)
}
