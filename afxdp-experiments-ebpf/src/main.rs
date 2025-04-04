#![no_std]
#![no_main]

use aya_ebpf::maps::XskMap;
use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    programs::XdpContext,
};

const MAX_QUEUES: u32 = 64;

#[map(name = "xsks")]
static mut SOCKS: XskMap = XskMap::with_max_entries(MAX_QUEUES, 0);

#[xdp]
pub fn afxdp_experiments(ctx: XdpContext) -> u32 {
    match try_afxdp_experiments(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

#[allow(static_mut_refs)]
fn try_afxdp_experiments(ctx: XdpContext) -> Result<u32, u32> {
    let queue_id = ctx.rx_queue_index();
    unsafe {
        if SOCKS.get(queue_id) == Some(queue_id) {
            SOCKS.redirect(queue_id, 0)
        } else {
            Ok(xdp_action::XDP_PASS)
        }
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
