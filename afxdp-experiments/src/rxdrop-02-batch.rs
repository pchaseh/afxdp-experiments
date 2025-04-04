//! Second iteration of rxdrop
//! In this version, we introduce batching in hopes of better performance
//!
//! A naive implementation of this would simply involve receiving `batch_size` descriptors in a single iteration and then restocking the fill queue
//! with the same amount, however this will not work if we have a lesser number of available slots. In this scenario, trying to insert more descriptors
//! than the fill queue has room for will result in them silently being dropped. For this reason, we need to queue excess descriptors and insert them
//! as space becomes available
use core::{
    cell::UnsafeCell,
    num::NonZeroU32,
    ptr::NonNull,
    sync::atomic::{AtomicU32, Ordering},
};

use anyhow::Context;
use aya::{
    maps::{MapData, MapError},
    programs::{Xdp, XdpFlags},
};
use aya_log::EbpfLogger;
use clap::Parser;
use etherparse::PacketHeaders;
use log::{debug, info, warn};
use xdpilone::{BufIdx, DeviceQueue, Socket, SocketConfig, Umem, UmemConfig, xdp::XdpDesc};

mod utils;
use utils::*;

// We can use _any_ data mapping, so let's use a static one setup by the linker/loader
#[repr(align(4096))]
struct PacketMap(UnsafeCell<[u8; (NUM_FRAMES * UMEM_DEFAULT_FRAME_SIZE) as usize]>);
// Safety: no instance used for unsynchronized data access
unsafe impl Sync for PacketMap {}

static MEM: PacketMap = PacketMap(UnsafeCell::new(
    [0; (NUM_FRAMES * UMEM_DEFAULT_FRAME_SIZE) as usize],
));

// Lifted straight from xsk.h
const CONS_DEFAULT_NUM_DESCS: u32 = 2048;
const PROD_DEFAULT_NUM_DESCS: u32 = 2048;
const UMEM_DEFAULT_FRAME_SHIFT: u32 = 11; // 2048 bytes
const UMEM_DEFAULT_FRAME_SIZE: u32 = 1 << UMEM_DEFAULT_FRAME_SHIFT;
const UMEM_DEFAULT_FRAME_HEADROOM: u32 = 0;

const NUM_FRAMES: u32 = 4096;

#[derive(Debug, Parser)]
struct Opt {
    // Interface to bind to
    #[clap(short, long, default_value = "eth0")]
    iface: String,
    // Queue to bind a socket to
    #[clap(short, long, default_value = "0")]
    queue: u32,
    // Batch size for sending or receiving
    #[clap(short, long, default_value = "64")]
    batch_size: u32,
    // Force zero-copy mode
    #[clap(short, long, default_value = "false", conflicts_with = "copy")]
    zero_copy: bool,
    // Force copy mode
    #[clap(short, long, default_value = "false", conflicts_with = "zero_copy")]
    copy: bool,
    // Turn off use of driver need wakeup flag
    #[clap(short = 'm', long, default_value = "false")]
    no_need_wakeup: bool,
    // Display extra statistics
    #[clap(short = 'x', long, default_value = "false")]
    extra_stats: bool,
    // Dump received packets
    #[clap(short, long, default_value = "false")]
    dump: bool,
}

struct ApplicationStatistic {
    total: AtomicU32,
    prev: AtomicU32,
}

impl ApplicationStatistic {
    fn new(val: u32) -> Self {
        ApplicationStatistic {
            total: AtomicU32::new(val),
            prev: AtomicU32::new(val),
        }
    }

    /// Retrieves the total value for this statistic
    fn total(&self, ordering: Ordering) -> u32 {
        self.total.load(ordering)
    }

    /// Adds to the total value for this statistic
    fn add(&self, val: u32, ordering: Ordering) {
        self.total.fetch_add(val, ordering);
    }

    /// Returns the difference between the current total and the
    /// total since the last call
    fn difference(&self) -> u32 {
        let total = self.total.load(Ordering::Acquire);
        let prev = self.prev.swap(total, Ordering::Release);
        self.total.load(Ordering::Acquire).saturating_sub(prev)
    }
}

fn populate_fill_ring(umem: &mut Umem, device: &mut DeviceQueue) {
    let mut writer = device.fill(PROD_DEFAULT_NUM_DESCS * 2);
    for idx in 0..umem.len_frames() {
        // Produce a frame to be filled by the kernel
        let frame = umem.frame(BufIdx(idx)).expect("frame allocation");
        debug!("inserting frame idx {idx} offset {}", frame.offset);
        // Populate the fill queue
        assert!(
            writer.insert_once(frame.offset),
            "failed to insert a descriptor into the fill queue"
        );
    }
    writer.commit();
}

fn restock_fill_ring(device: &mut DeviceQueue, addrs: &mut Vec<u64>) {
    let mut writer = device.fill(addrs.len() as u32);
    let capacity = writer.capacity();

    let restock = std::cmp::min(capacity, addrs.len() as u32);
    writer.insert(addrs.drain(..restock as usize));
    writer.commit();

    debug!(
        "restocking {} descriptors (capacity {}), {} remain",
        restock,
        capacity,
        addrs.len() as u32
    );
}

fn dump_packet(umem: &mut Umem, desc: XdpDesc) {
    let idx = (desc.addr / UMEM_DEFAULT_FRAME_SIZE as u64) as u32;
    let offset = desc.addr % (UMEM_DEFAULT_FRAME_SIZE as u64);
    let mut frame = umem
        .frame(BufIdx(idx))
        .unwrap_or_else(|| panic!("accessing frame idx {} off {}", idx, offset));

    let buf =
        unsafe { &mut frame.addr.as_mut()[offset as usize..(offset as usize + desc.len as usize)] };

    let pkt = PacketHeaders::from_ethernet_slice(buf).expect("parsing packet");
    info!("link: {:?}", pkt.link);
    info!("vlan: {:?}", pkt.vlan);
    info!("net: {:?}", pkt.net);
    info!("transport: {:?}", pkt.transport);
}

fn main() -> Result<(), anyhow::Error> {
    let opt = Opt::parse();

    env_logger::init();

    let mut bpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/afxdp-experiments"
    )))?;
    match EbpfLogger::init(&mut bpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            let mut logger =
                tokio::io::unix::AsyncFd::with_interest(logger, tokio::io::Interest::READABLE)?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }
    let program: &mut Xdp = bpf.program_mut("afxdp_experiments").unwrap().try_into()?;
    program.load()?;
    program.attach(&opt.iface, XdpFlags::default()).context(
        "failed to attach the XDP program with default flags - 
                    try changing XdpFlags::default() to XdpFlags::SKB_MODE",
    )?;

    let map = bpf.map_mut("xsks").context("opening xsks_map")?;
    let mut xsk_map: aya::maps::XskMap<&mut MapData> = map
        .try_into()
        .map_err(|e: MapError| anyhow::anyhow!(e))
        .context("converting to XskMap")?;

    // Register the packet buffer with the kernel, getting an XDP socket file descriptor for it
    let mem = NonNull::new(MEM.0.get() as *mut [u8]).unwrap();

    // Safety: we guarantee this mapping is aligned, and will be alive. It is static, after-all
    let mut umem = unsafe {
        Umem::new(
            UmemConfig {
                fill_size: PROD_DEFAULT_NUM_DESCS * 2,
                complete_size: CONS_DEFAULT_NUM_DESCS,
                frame_size: UMEM_DEFAULT_FRAME_SIZE,
                headroom: UMEM_DEFAULT_FRAME_HEADROOM,
                flags: 0,
            },
            mem,
        )
    }
    .unwrap();

    let mut socket_flags = 0;
    if opt.zero_copy {
        socket_flags |= SocketConfig::XDP_BIND_ZEROCOPY;
    }
    if opt.copy {
        socket_flags |= SocketConfig::XDP_BIND_COPY;
    }
    if !opt.no_need_wakeup {
        socket_flags |= SocketConfig::XDP_BIND_NEED_WAKEUP;
    }

    let rxtx_config = SocketConfig {
        rx_size: NonZeroU32::new(CONS_DEFAULT_NUM_DESCS),
        tx_size: NonZeroU32::new(0),
        bind_flags: socket_flags,
    };

    let iface = ifinfo(opt.iface.clone(), Some(opt.queue)).unwrap();
    let sock = Socket::with_shared(&iface, &umem).unwrap();

    // Get the fill/completion device (which handles the 'device queue').
    let mut device = umem.fq_cq(&sock).unwrap();

    // Configure our receive/transmit queues.
    let rxtx = umem.rx_tx(&sock, &rxtx_config).unwrap();

    info!("Mapping socket for queue {}", opt.queue);

    // Map the RX queue into our memory space.
    let mut rx = rxtx.map_rx().expect("mapping RX");
    // Ready to bind, i.e. kernel to start doing things on the ring.
    umem.bind(&rxtx).expect("binding");

    // Make our receive queue available from XDP
    xsk_map.set(opt.queue, rx.as_raw_fd(), 0).unwrap();

    info!("Mapped queue {} RX as FD {}", opt.queue, rx.as_raw_fd());

    info!("Populating fill queue with {} frames", umem.len_frames());
    populate_fill_ring(&mut umem, &mut device);

    let received = ApplicationStatistic::new(0);

    let rx_drops = ApplicationStatistic::new(0);
    let rx_invalid_descs = ApplicationStatistic::new(0);
    let tx_invalid_descs = ApplicationStatistic::new(0);
    let rx_ring_full = ApplicationStatistic::new(0);
    let rx_fill_ring_empty_descs = ApplicationStatistic::new(0);
    let tx_ring_empty_descs = ApplicationStatistic::new(0);

    let stats_poller = || loop {
        info!(
            "received: {} ({}/s)",
            received.total(Ordering::Relaxed),
            received.difference(),
        );

        if opt.extra_stats {
            info!(
                "rx_drops {}/s, rx_invalid_descs {}/s, tx_invalid_descs {}/s, rx_ring_full {}/s, rx_fill_ring_empty_descs {}/s, tx_ring_empty_descs {}/s",
                rx_drops.difference(),
                rx_invalid_descs.difference(),
                tx_invalid_descs.difference(),
                rx_ring_full.difference(),
                rx_fill_ring_empty_descs.difference(),
                tx_ring_empty_descs.difference(),
            );
        }

        std::thread::sleep(std::time::Duration::from_secs(1));
    };

    std::thread::scope(|scope| {
        scope.spawn(stats_poller);

        // Addresses of received descriptors that haven't yet been inserted back into the fill queue
        let mut addrs: Vec<u64> = vec![];

        loop {
            restock_fill_ring(&mut device, &mut addrs);

            if rx.available() == 0 {
                if device.needs_wakeup() {
                    device.wake();
                }

                continue;
            }

            let mut receiver = rx.receive(opt.batch_size);

            // Number of descriptors received this iteration
            let mut received_now = 0;

            while let Some(desc) = receiver.read() {
                if opt.dump {
                    dump_packet(&mut umem, desc);
                }

                addrs.push(desc.addr);
                received_now += 1;
            }
            receiver.release();
            received.add(received_now, Ordering::Release);

            if device.needs_wakeup() {
                device.wake();
            }
        }
    });

    Ok(())
}
