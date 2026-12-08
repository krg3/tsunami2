//! The receiving side of a transfer: collects datagrams, queues blocks for
//! a disk-writer thread, requests retransmissions and feeds the server the
//! error rate that drives its rate control.

use std::fs::File;
use std::io::{self, Write};
use std::net::{TcpStream, UdpSocket};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use crossbeam_channel::{Receiver as ChanRx, Sender as ChanTx, bounded, unbounded};

use super::config::{ClientConfig, OutputMode};
use crate::protocol::*;
use crate::transcript::Transcript;
use crate::util::{hms, udp_in_errors};

/// How often statistics and retransmission requests go to the server.
const UPDATE_PERIOD: Duration = Duration::from_millis(350);

/// At most this many retransmit requests per update; more pending than this
/// and the client asks the server to restart from the first gap instead.
const MAX_RETRANSMISSION_BUFFER: usize = 2048;

/// Cap on the retransmission table; further losses are found again later.
const MAX_RETRANSMIT_TABLE: usize = 32 * MAX_RETRANSMISSION_BUFFER;

/// Blocks that may wait for the disk writer. When all are in use, incoming
/// blocks are dropped (and later retransmitted) rather than stalling the
/// network loop.
const MAX_BLOCKS_QUEUED: usize = 4096;

const MEGA: f64 = 1024.0 * 1024.0;
const GIGA: f64 = 1024.0 * 1024.0 * 1024.0;

/// Outcome of a completed transfer.
#[derive(Debug, Clone)]
pub struct TransferReport {
    pub remote: String,
    pub local: PathBuf,
    pub file_size: u64,
    pub block_size: u32,
    pub block_count: u32,
    pub duration: Duration,
    pub total_blocks: u64,
    pub retransmitted_blocks: u64,
    pub lost_blocks: u32,
    /// Times the client asked the server to restart from the first gap.
    pub restarts: u32,
    pub udp_errors: u64,
}

impl TransferReport {
    pub fn file_rate_mbps(&self) -> f64 {
        8.0 * self.file_size as f64 / MEGA / self.duration.as_secs_f64()
    }
}

/// One bit per block number (bit 0 unused; blocks are 1-based).
struct Bitmap(Vec<u64>);

impl Bitmap {
    fn new(blocks: u32) -> Self {
        Bitmap(vec![0; blocks as usize / 64 + 1])
    }
    fn get(&self, i: u32) -> bool {
        self.0[i as usize / 64] & (1 << (i % 64)) != 0
    }
    fn set(&mut self, i: u32) {
        self.0[i as usize / 64] |= 1 << (i % 64);
    }
    fn clear(&mut self, i: u32) {
        self.0[i as usize / 64] &= !(1 << (i % 64));
    }
    /// Byte-wise image in the original blockmap layout.
    fn to_bytes(&self, blocks: u32) -> Vec<u8> {
        let mut out: Vec<u8> = self.0.iter().flat_map(|w| w.to_le_bytes()).collect();
        out.truncate(blocks as usize / 8 + 1);
        out
    }
}

/// Fixed-capacity pool of datagram buffers shared with the disk writer,
/// allocated on demand.
struct BlockPool {
    free: ChanRx<Box<[u8]>>,
    allocated: usize,
    size: usize,
}

impl BlockPool {
    fn take(&mut self) -> Option<Box<[u8]>> {
        if let Ok(b) = self.free.try_recv() {
            return Some(b);
        }
        if self.allocated < MAX_BLOCKS_QUEUED {
            self.allocated += 1;
            return Some(vec![0u8; self.size].into_boxed_slice());
        }
        None
    }
    fn queued(&self) -> usize {
        self.allocated - self.free.len()
    }
    fn is_full(&self) -> bool {
        self.allocated >= MAX_BLOCKS_QUEUED && self.free.is_empty()
    }
}

#[derive(Default)]
struct Stats {
    total_blocks: u64,
    /// `total_blocks` at the start of this interval.
    this_blocks: u64,
    this_retransmits: u32,
    total_retransmits: u64,
    total_recvd_retransmits: u64,
    restarts: u32,
    this_flow_originals: u64,
    this_flow_retransmitteds: u64,
    this_transmit_rate: f64,
    this_retransmit_rate: f64,
    transmit_rate: f64,
    /// Smoothed error rate (percent x 1000) reported to the server.
    error_rate: f64,
    start_udp_errors: u64,
    this_udp_errors: u64,
}

pub(super) struct Receiver<'a> {
    cfg: &'a ClientConfig,
    ctrl: &'a mut TcpStream,
    udp: UdpSocket,
    info: FileInfo,
    remote: String,
    local: PathBuf,

    received: Bitmap,
    blocks_left: u32,
    /// Next block expected in sequence.
    next_block: u32,
    /// Every block up to and including this one has arrived.
    gapless_to_block: u32,

    retransmit: Vec<u32>,
    /// Blocks currently in `retransmit`, to keep it free of duplicates.
    queued: Bitmap,

    /// A restart was requested; blocks still in flight from before it are
    /// ignored for gap detection until the stream catches up.
    restart_pending: bool,
    restart_lastidx: u32,
    restart_wireclearidx: u32,
    /// Blocks in flight over a 500 ms round trip at the target rate.
    on_wire_estimate: u32,

    start: Instant,
    this_time: Instant,
    stats: Stats,
    stats_lines: u32,
    dump_count: u32,
    transcript: Option<Transcript>,

    pool: BlockPool,
    to_disk: Option<ChanTx<(u32, Box<[u8]>)>>,
    writer: Option<JoinHandle<io::Result<()>>>,
}

impl<'a> Receiver<'a> {
    pub(super) fn new(
        cfg: &'a ClientConfig,
        ctrl: &'a mut TcpStream,
        udp: UdpSocket,
        file: File,
        info: FileInfo,
        remote: &str,
        local: &Path,
    ) -> Self {
        let (to_disk, from_net) = bounded(MAX_BLOCKS_QUEUED);
        let (free_tx, free_rx) = unbounded();
        let writer = std::thread::Builder::new()
            .name("disk-writer".into())
            .spawn(move || disk_writer(file, info, from_net, free_tx))
            .expect("could not spawn disk writer thread");

        let on_wire = 0.5 * cfg.target_rate as f64 / (8.0 * info.block_size as f64);
        let now = Instant::now();
        let mut r = Receiver {
            cfg,
            ctrl,
            udp,
            info,
            remote: remote.to_string(),
            local: local.to_path_buf(),
            received: Bitmap::new(info.block_count),
            blocks_left: info.block_count,
            next_block: 1,
            gapless_to_block: 0,
            retransmit: Vec::with_capacity(4096),
            queued: Bitmap::new(info.block_count),
            restart_pending: false,
            restart_lastidx: 0,
            restart_wireclearidx: 0,
            on_wire_estimate: (on_wire as u32).min(info.block_count),
            start: now,
            this_time: now,
            stats: Stats::default(),
            stats_lines: 0,
            dump_count: 0,
            transcript: None,
            pool: BlockPool {
                free: free_rx,
                allocated: 0,
                size: DATAGRAM_HEADER_LEN + info.block_size as usize,
            },
            to_disk: Some(to_disk),
            writer: Some(writer),
        };
        if cfg.transcript {
            r.transcript = Transcript::create(info.epoch as u64, "tsuc", &r.transcript_header());
        }
        r
    }

    pub(super) fn run(mut self) -> Result<TransferReport> {
        let result = self.receive();
        // Always shut the writer down, even on failure.
        drop(self.to_disk.take());
        let written = self.writer.take().map(|h| h.join());
        result?;
        match written {
            Some(Ok(Ok(()))) | None => {}
            Some(Ok(Err(e))) => return Err(e).context("disk write failed"),
            Some(Err(_)) => bail!("disk writer thread panicked"),
        }
        Ok(self.finish())
    }

    fn receive(&mut self) -> Result<()> {
        self.stats.start_udp_errors = udp_in_errors();
        self.stats.this_udp_errors = self.stats.start_udp_errors;
        self.start = Instant::now();
        self.this_time = self.start;
        if let Some(t) = &mut self.transcript {
            t.start();
        }
        let mut buf = vec![0u8; DATAGRAM_HEADER_LEN + self.info.block_size as usize];
        let mut last_data = Instant::now();

        loop {
            match self.udp.recv(&mut buf) {
                Ok(n) if n < DATAGRAM_HEADER_LEN => continue,
                Ok(_) => last_data = Instant::now(),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if last_data.elapsed() > self.cfg.timeout {
                        bail!("no data from server for {:?}", self.cfg.timeout);
                    }
                    self.periodic_update()?;
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e).context("UDP receive failed"),
            }
            let (block, kind) = read_datagram_header(&buf);
            if self.accept(block, kind, &buf)? {
                break;
            }
            self.periodic_update()?;
        }

        // Done: tell the server to stop, and release the data port.
        self.send(&[Request::Stop])?;
        Ok(())
    }

    /// Handles one datagram. Returns true once the transfer is complete.
    fn accept(&mut self, block: u32, kind: BlockType, datagram: &[u8]) -> Result<bool> {
        self.stats.total_blocks += 1;
        if kind == BlockType::Retransmission {
            self.stats.this_flow_retransmitteds += 1;
            self.stats.total_recvd_retransmits += 1;
        } else {
            self.stats.this_flow_originals += 1;
        }

        // If the disk writer is saturated, drop the block; it will be
        // retransmitted later. Feedback to the server continues regardless.
        if self.pool.is_full() {
            return Ok(false);
        }
        let have = self.got(block);
        if have && kind != BlockType::Terminate && !self.restart_pending {
            return Ok(false);
        }

        if !have && block >= 1 {
            let mut slot = self.pool.take().expect("pool not full");
            slot.copy_from_slice(datagram);
            let tx = self.to_disk.as_ref().expect("writer running");
            if tx.send((block, slot)).is_err() {
                bail!("disk writer stopped");
            }
            self.received.set(block);
            self.blocks_left = self.blocks_left.saturating_sub(1);
        }

        // After a restart request, ignore the old stream still on the wire.
        if self.restart_pending
            && kind != BlockType::Terminate
            && block > self.restart_lastidx
            && block <= self.restart_wireclearidx
        {
            return Ok(false);
        }

        // Gap before this block: queue the missing ones.
        if block > self.next_block {
            if self.cfg.lossless {
                for b in self.next_block..block {
                    self.request_retransmit(b);
                }
            } else if self.cfg.losswindow_ms == 0 {
                self.gapless_to_block = block;
            } else {
                // Only re-request what can still arrive within the window.
                let mbit_per_window = 0.8
                    * (self.stats.this_transmit_rate + self.stats.this_retransmit_rate)
                    * (0.001 * self.cfg.losswindow_ms as f64);
                let window_blocks =
                    (MEGA * mbit_per_window / (8.0 * self.info.block_size as f64)) as u32;
                let earliest =
                    block - window_blocks.min(block.saturating_sub(self.gapless_to_block));
                for b in earliest..block {
                    self.request_retransmit(b);
                }
                self.next_block = earliest;
                self.gapless_to_block = earliest;
            }
        }

        while self.gapless_to_block < self.info.block_count && self.got(self.gapless_to_block + 1) {
            self.gapless_to_block += 1;
        }
        if kind == BlockType::Original {
            self.next_block = block + 1;
        }
        if self.restart_pending && self.next_block >= self.restart_lastidx {
            self.restart_pending = false;
        }

        if kind == BlockType::Terminate {
            if self.blocks_left == 0 {
                return Ok(true);
            }
            if !self.cfg.lossless && self.retransmit.is_empty() && !self.restart_pending {
                return Ok(true);
            }
            for b in self.gapless_to_block + 1..self.info.block_count {
                self.request_retransmit(b);
            }
            self.repeat_retransmit()?;
        }
        Ok(false)
    }

    fn got(&self, block: u32) -> bool {
        block > self.info.block_count || self.received.get(block)
    }

    fn request_retransmit(&mut self, block: u32) {
        if self.got(block)
            || self.queued.get(block)
            || self.retransmit.len() >= MAX_RETRANSMIT_TABLE
        {
            return;
        }
        self.retransmit.push(block);
        self.queued.set(block);
    }

    /// Re-sends the outstanding retransmit requests, pruning blocks that have
    /// since arrived, or asks for a restart if too many are outstanding.
    fn repeat_retransmit(&mut self) -> Result<()> {
        let last = self.retransmit.last().copied();
        let mut requests = Vec::new();
        let mut kept = 0;
        for i in 0..self.retransmit.len() {
            if requests.len() >= MAX_RETRANSMISSION_BUFFER {
                break;
            }
            let b = self.retransmit[i];
            if self.received.get(b) {
                self.queued.clear(b);
            } else {
                self.retransmit[kept] = b;
                kept += 1;
                requests.push(Request::Retransmit { block: b });
            }
        }

        if requests.len() >= MAX_RETRANSMISSION_BUFFER {
            let block = self.info.block_count.min(self.gapless_to_block + 1);
            self.send(&[Request::Restart { block }])?;
            self.restart_pending = true;
            self.stats.restarts += 1;
            self.restart_lastidx = last.unwrap_or(block);
            self.restart_wireclearidx = self
                .info
                .block_count
                .min(self.restart_lastidx + self.on_wire_estimate);
            for &b in &self.retransmit {
                self.queued.clear(b);
            }
            self.retransmit.clear();
            self.next_block = block;
            self.stats.this_retransmits = MAX_RETRANSMISSION_BUFFER as u32;
        } else {
            self.retransmit.truncate(kept);
            self.stats.this_retransmits = requests.len() as u32;
            self.stats.total_retransmits += requests.len() as u64;
            self.send(&requests)?;
        }
        Ok(())
    }

    fn send(&mut self, requests: &[Request]) -> Result<()> {
        if requests.is_empty() {
            return Ok(());
        }
        let bytes: Vec<u8> = requests.iter().flat_map(|r| r.encode()).collect();
        self.ctrl
            .write_all(&bytes)
            .context("could not send to server")
    }

    fn periodic_update(&mut self) -> Result<()> {
        if self.this_time.elapsed() < UPDATE_PERIOD {
            return Ok(());
        }
        self.repeat_retransmit()?;
        self.update_stats()?;
        if self.cfg.blockdump {
            let postfix = format!(".bmap{}", self.dump_count);
            self.dump_count += 1;
            self.dump_blockmap(&postfix);
        }
        Ok(())
    }

    /// Computes interval statistics, reports the smoothed error rate to the
    /// server, and shows progress.
    fn update_stats(&mut self) -> Result<()> {
        let now = Instant::now();
        let s = &mut self.stats;
        let d_secs = now.duration_since(self.this_time).as_secs_f64();
        let total_secs = now.duration_since(self.start).as_secs_f64();
        let bs = self.info.block_size as f64;
        let blocks_this = s.total_blocks - s.this_blocks;
        let data_total = bs * s.total_blocks as f64;
        let data_this = bs * blocks_this as f64;
        let data_this_rexmit = bs * s.this_flow_retransmitteds as f64;

        s.this_udp_errors = udp_in_errors();
        let retransmits_fraction =
            s.this_retransmits as f64 / (1.0 + s.this_retransmits as f64 + blocks_this as f64);
        // A full disk queue counts as 100% loss, so the server backs off.
        let ringfill_fraction = if self.pool.is_full() { 1.0 } else { 0.0 };
        let total_retransmits_fraction =
            s.total_retransmits as f64 / (s.total_retransmits + s.total_blocks).max(1) as f64;

        s.this_transmit_rate = 8.0 * data_this / (d_secs * MEGA);
        s.this_retransmit_rate = 8.0 * data_this_rexmit / (d_secs * MEGA);
        let data_total_rate = 8.0 * data_total / (total_secs * MEGA);
        let fb = self.cfg.history as f64 / 100.0;
        let ff = 1.0 - fb;
        s.transmit_rate = fb * s.transmit_rate + ff * s.this_transmit_rate;
        s.error_rate =
            fb * s.error_rate + ff * 500.0 * 100.0 * (retransmits_fraction + ringfill_fraction);

        let error_rate = s.error_rate as u32;
        self.send(&[Request::ErrorRate { rate: error_rate }])?;

        let s = &self.stats;
        let flags = format!(
            "{}{}",
            if self.restart_pending { 'R' } else { '-' },
            if self.pool.is_full() { 'F' } else { '-' }
        );
        let (h, m, sec, ms) = hms(now.duration_since(self.start));
        let udp_errs = s.this_udp_errors.saturating_sub(s.start_udp_errors);
        let line = format!(
            "{h:02}:{m:02}:{sec:02}.{ms:03} {:4} {:6.2}M {:6.1}Mbps {:5.1}% {:7} {:6.1}G {:6.1}Mbps {:5.1}% {:5} {:5} {:7} {:8} {:8} {flags}\n",
            blocks_this,
            s.this_retransmit_rate,
            s.this_transmit_rate,
            100.0 * retransmits_fraction,
            s.total_blocks,
            data_total / GIGA,
            data_total_rate,
            100.0 * total_retransmits_fraction,
            self.retransmit.len(),
            self.pool.queued(),
            self.blocks_left,
            s.this_retransmits,
            udp_errs,
        );

        if self.cfg.verbose {
            let mut out = io::stdout().lock();
            if self.cfg.output == OutputMode::Screen {
                let _ = write!(
                    out,
                    "\x1b[2J\x1b[H\
                     Elapsed time:   {h:02}:{m:02}:{sec:02}.{ms:03}\n\n\
                     Last interval\n--------------------------------------------------\n\
                     Blocks count:     {}\nData transferred: {:.2} GB\nTransfer rate:    {:.2} Mbps\n\
                     Retransmissions:  {} ({:.2}%)\n\n\
                     Cumulative\n--------------------------------------------------\n\
                     Blocks count:     {}\nData transferred: {:.2} GB\nTransfer rate:    {:.2} Mbps\n\
                     Retransmissions:  {} ({:.2}%)\nFlags          :  {flags}\n\n\
                     OS UDP rx errors: {udp_errs}\n",
                    blocks_this,
                    data_this / GIGA,
                    s.this_transmit_rate,
                    s.this_retransmits,
                    100.0 * retransmits_fraction,
                    s.total_blocks,
                    data_total / GIGA,
                    data_total_rate,
                    s.total_retransmits,
                    100.0 * total_retransmits_fraction,
                );
            } else {
                if self.stats_lines.is_multiple_of(23) {
                    let _ = write!(
                        out,
                        "             last_interval                   transfer_total                   buffers      transfer_remaining  OS UDP\n\
                         time          blk    data       rate rexmit     blk    data       rate rexmit queue  ring     blk   rt_len      err \n"
                    );
                }
                let _ = out.write_all(line.as_bytes());
            }
            let _ = out.flush();
            self.stats_lines += 1;
        }
        if let Some(t) = &mut self.transcript {
            t.write(&line);
        }

        let s = &mut self.stats;
        s.this_blocks = s.total_blocks;
        s.this_retransmits = 0;
        s.this_flow_originals = 0;
        s.this_flow_retransmitteds = 0;
        self.this_time = Instant::now();
        Ok(())
    }

    /// Final report, printed and returned.
    fn finish(&mut self) -> TransferReport {
        let duration = self.start.elapsed();
        let lost = (1..=self.info.block_count)
            .filter(|&b| !self.received.get(b))
            .count() as u32;
        let report = TransferReport {
            remote: self.remote.clone(),
            local: self.local.clone(),
            file_size: self.info.file_size,
            block_size: self.info.block_size,
            block_count: self.info.block_count,
            duration,
            total_blocks: self.stats.total_blocks,
            retransmitted_blocks: self.stats.total_recvd_retransmits,
            lost_blocks: lost,
            restarts: self.stats.restarts,
            udp_errors: self
                .stats
                .this_udp_errors
                .saturating_sub(self.stats.start_udp_errors),
        };

        let bs = self.info.block_size as f64;
        let secs = duration.as_secs_f64();
        let mbit_thru = 8.0 * self.stats.total_blocks as f64 * bs / MEGA;
        let mbit_good = mbit_thru - 8.0 * self.stats.total_recvd_retransmits as f64 * bs / MEGA;
        let mbit_file = 8.0 * self.info.file_size as f64 / MEGA;
        let mode = if self.cfg.lossless {
            if lost == 0 {
                "lossless".to_string()
            } else {
                format!("lossless mode - but lost count={lost} > 0, please file a bug report!!")
            }
        } else if self.cfg.losswindow_ms == 0 {
            "lossy".to_string()
        } else {
            format!("semi-lossy, time window {} ms", self.cfg.losswindow_ms)
        };
        println!("Transfer complete.");
        println!(
            "PC performance figure : {} packets dropped (if high this indicates receiving PC overload)",
            report.udp_errors
        );
        println!("Transfer duration     : {secs:.2} seconds");
        println!("Total packet data     : {mbit_thru:.2} Mbit");
        println!("Goodput data          : {mbit_good:.2} Mbit");
        println!("File data             : {mbit_file:.2} Mbit");
        println!("Throughput            : {:.2} Mbps", mbit_thru / secs);
        println!("Goodput w/ restarts   : {:.2} Mbps", mbit_good / secs);
        println!("Final file rate       : {:.2} Mbps", mbit_file / secs);
        println!("Transfer mode         : {mode}");
        if !self.cfg.lossless {
            let pct = if self.info.block_count == 0 {
                0.0
            } else {
                100.0 * lost as f64 / self.info.block_count as f64
            };
            println!(
                "Data blocks lost      : {lost} ({pct:.2}% of data) per user-specified time window constraint"
            );
        }
        println!();

        if let Some(t) = &mut self.transcript {
            t.stop();
            let mb = |mbit: f64| mbit / 8.0;
            t.summary(&[
                ("mbyte_transmitted", mb(mbit_thru)),
                ("mbyte_usable", mb(mbit_good)),
                ("mbyte_file", mb(mbit_file)),
                ("duration", secs),
                ("throughput", mbit_thru / secs),
                ("goodput_with_restarts", mbit_good / secs),
                ("file_rate", mbit_file / secs),
            ]);
        }
        if self.cfg.blockdump {
            self.dump_blockmap(".blockmap");
        }
        report
    }

    /// Writes `[block_count: u32 LE][bitmap bytes]` next to the local file.
    fn dump_blockmap(&self, postfix: &str) {
        let mut name = self.local.clone().into_os_string();
        name.push(postfix);
        let mut data = self.info.block_count.to_le_bytes().to_vec();
        data.extend(self.received.to_bytes(self.info.block_count));
        if let Err(e) = std::fs::write(&name, data) {
            eprintln!(
                "Warning: could not write blockmap dump {}: {e}",
                Path::new(&name).display()
            );
        }
    }

    fn transcript_header(&self) -> Vec<(&'static str, String)> {
        let c = self.cfg;
        let period = UPDATE_PERIOD.as_micros().to_string();
        vec![
            ("remote_filename", self.remote.clone()),
            ("local_filename", self.local.display().to_string()),
            ("file_size", self.info.file_size.to_string()),
            ("block_count", self.info.block_count.to_string()),
            ("udp_buffer", c.udp_buffer.to_string()),
            ("block_size", c.block_size.to_string()),
            ("target_rate", c.target_rate.to_string()),
            ("error_rate", c.error_rate.to_string()),
            ("slower_num", c.slower.0.to_string()),
            ("slower_den", c.slower.1.to_string()),
            ("faster_num", c.faster.0.to_string()),
            ("faster_den", c.faster.1.to_string()),
            ("history", c.history.to_string()),
            ("lossless", (c.lossless as u8).to_string()),
            ("losswindow", c.losswindow_ms.to_string()),
            ("blockdump", (c.blockdump as u8).to_string()),
            ("update_period", period.clone()),
            ("rexmit_period", period),
            ("protocol_version", format!("{PROTOCOL_REVISION:#x}")),
            ("software_version", env!("CARGO_PKG_VERSION").to_string()),
            ("ipv6", (c.ipv6 as u8).to_string()),
        ]
    }
}

/// Writes queued blocks at their file offsets, returning buffers to the pool.
fn disk_writer(
    file: File,
    info: FileInfo,
    blocks: ChanRx<(u32, Box<[u8]>)>,
    free: ChanTx<Box<[u8]>>,
) -> io::Result<()> {
    let bs = info.block_size as u64;
    for (block, buf) in blocks {
        let offset = (block as u64 - 1) * bs;
        let len = (info.file_size - offset).min(bs) as usize;
        file.write_all_at(&buf[DATAGRAM_HEADER_LEN..DATAGRAM_HEADER_LEN + len], offset)?;
        let _ = free.send(buf);
    }
    Ok(())
}
