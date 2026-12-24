#![no_std]
#![no_main]
//! `overwire` eBPF programs, emitted from Rust with `aya-ebpf` (no C, no generated bindings).
//!
//! | Program | Hook | Purpose |
//! | --- | --- | --- |
//! | `ow_underlay` | `tcx/ingress` of every interface that is not `wg-*` | drops a packet that carries an IPv6 packet, so that a tunnel only unpacks what WireGuard authenticated |
//! | `ow_tunnel` | `tcx/ingress` of the `ip6tnl external` device | drops an inner packet unless `ADMIT` holds a rule for the source of its outer header, which it reads with `bpf_skb_get_tunnel_key`, and its inner source or destination |
//!
//! A packet that a program does not drop goes to the next one on the hook. The decisions are in `overwire-common`.

use core::{mem::MaybeUninit, ptr::addr_of};

use aya_ebpf::{
    bindings::{
        bpf_hdr_start_off::BPF_HDR_START_NET, bpf_tunnel_key, BPF_F_TUNINFO_IPV6, TC_ACT_SHOT,
        TC_ACT_UNSPEC,
    },
    btf_maps::HashMap,
    helpers::generated::{
        bpf_ktime_get_boot_ns, bpf_skb_get_tunnel_key, bpf_skb_load_bytes_relative,
    },
    macros::{btf_map, classifier},
    programs::TcContext,
    EbpfContext,
};
use overwire_common::{is_admitted, is_untunnelled, AdmitKey, ETH_P_IPV6, MAX_ADMIT_RULES};

/// Rules that userspace keeps, each with the boot time in nanoseconds from which it no longer holds.
#[btf_map]
static ADMIT: HashMap<AdmitKey, u64, { MAX_ADMIT_RULES as usize }> = HashMap::new();

/// Offset of the source address in an IPv6 header. The destination address follows it.
const IPV6_ADDRESSES: u32 = 8;

const DROP: i32 = TC_ACT_SHOT as i32;
const NEXT: i32 = TC_ACT_UNSPEC;

/// Bytes at `offset` from the start of the IP header, wherever the device puts it.
#[inline(always)]
fn read<const LEN: usize>(ctx: &TcContext, offset: u32) -> Option<[u8; LEN]> {
    let mut bytes = MaybeUninit::<[u8; LEN]>::uninit();
    // SAFETY: `bytes` has room for the `LEN` bytes that the helper writes.
    let read = unsafe {
        bpf_skb_load_bytes_relative(
            ctx.as_ptr(),
            offset,
            bytes.as_mut_ptr().cast(),
            LEN as u32,
            BPF_HDR_START_NET,
        )
    };
    // SAFETY: the helper fills the buffer, with zeros when it fails.
    (read == 0).then(|| unsafe { bytes.assume_init() })
}

#[inline(always)]
fn ether_type(ctx: &TcContext) -> u16 {
    u16::from_be(ctx.skb.protocol() as u16)
}

/// Source address of the outer header of a packet that a tunnel unpacked.
#[inline(always)]
fn outer_source(ctx: &TcContext) -> Option<[u8; 16]> {
    let mut key = MaybeUninit::<bpf_tunnel_key>::zeroed();
    // SAFETY: `key` has the size that is passed.
    let read = unsafe {
        bpf_skb_get_tunnel_key(
            ctx.as_ptr().cast(),
            key.as_mut_ptr(),
            size_of::<bpf_tunnel_key>() as u32,
            u64::from(BPF_F_TUNINFO_IPV6),
        )
    };
    if read != 0 {
        return None;
    }
    // SAFETY: the helper returned the key of an IPv6 tunnel, whose addresses are bytes in network order.
    Some(unsafe {
        addr_of!((*key.as_ptr()).__bindgen_anon_1.remote_ipv6)
            .cast::<[u8; 16]>()
            .read()
    })
}

#[classifier]
pub fn ow_underlay(ctx: TcContext) -> i32 {
    if is_untunnelled(ether_type(&ctx), |offset| read(&ctx, offset)) {
        NEXT
    } else {
        DROP
    }
}

#[classifier]
pub fn ow_tunnel(ctx: TcContext) -> i32 {
    match tunnel(&ctx) {
        Some(true) => NEXT,
        Some(false) | None => DROP,
    }
}

/// `None` when the packet is not an IPv6 packet from an IPv6 tunnel.
#[inline(always)]
fn tunnel(ctx: &TcContext) -> Option<bool> {
    if ether_type(ctx) != ETH_P_IPV6 {
        return None;
    }
    let src = read(ctx, IPV6_ADDRESSES)?;
    let dst = read(ctx, IPV6_ADDRESSES + 16)?;
    let outer = outer_source(ctx)?;
    // SAFETY: the helper takes no arguments.
    let now_ns = unsafe { bpf_ktime_get_boot_ns() };
    Some(is_admitted(outer, src, dst, now_ns, |key| {
        // SAFETY: userspace replaces an entry and never writes into it, and an entry deleted during the lookup may only be reused after it.
        unsafe { ADMIT.get(key) }.copied()
    }))
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
