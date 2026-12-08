//! The file server: listens on TCP, authenticates clients, and sends
//! requested files as rate-controlled UDP datagrams.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use socket2::{Domain, Protocol, Socket, Type};

use crate::protocol::*;
use crate::transcript::Transcript;
use crate::util::{read_line, sleep_until, unix_now};

/// Interval between "no heartbeat" reports, and the silence before the first.
const HEARTBEAT_REPORT_INTERVAL: Duration = Duration::from_millis(500);

/// The inter-packet delay never grows beyond this (usec), whatever the loss.
const MAX_IPD_USEC: f64 = 10_000.0;

/// If pacing falls further behind than this, resynchronize instead of
/// bursting packets to catch up.
const MAX_PACING_LAG: Duration = Duration::from_millis(1);

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub secret: Vec<u8>,
    /// UDP send buffer size in bytes.
    pub udp_buffer: usize,
    /// Abort a transfer after this long without client feedback.
    pub heartbeat_timeout: Duration,
    pub verbose: bool,
    pub transcript: bool,
    /// Files advertised for `dir` and `get *`.
    pub shared_files: Vec<PathBuf>,
    /// Testing aid: fraction (0..1) of outgoing datagrams to drop on purpose.
    pub simulate_loss: f64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            listen: SocketAddr::from(([0, 0, 0, 0], DEFAULT_PORT)),
            secret: DEFAULT_SECRET.as_bytes().to_vec(),
            udp_buffer: 20_000_000,
            heartbeat_timeout: Duration::from_secs(15),
            verbose: true,
            transcript: false,
            shared_files: Vec::new(),
            simulate_loss: 0.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SharedFile {
    pub name: Vec<u8>,
    pub size: u64,
}

pub struct Server {
    listener: TcpListener,
    config: Arc<ServerConfig>,
    shared: Arc<Vec<SharedFile>>,
    next_session: AtomicU32,
}

impl Server {
    pub fn bind(config: ServerConfig) -> Result<Self> {
        let shared = config
            .shared_files
            .iter()
            .map(|p| SharedFile {
                name: p.clone().into_os_string().into_vec(),
                size: std::fs::metadata(p).map(|m| m.len()).unwrap_or_else(|e| {
                    eprintln!("Warning: cannot stat shared file {}: {e}", p.display());
                    0
                }),
            })
            .collect();
        let listener = TcpListener::bind(config.listen)
            .with_context(|| format!("could not listen on {}", config.listen))?;
        Ok(Server {
            listener,
            config: Arc::new(config),
            shared: Arc::new(shared),
            next_session: AtomicU32::new(0),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn shared_files(&self) -> &[SharedFile] {
        &self.shared
    }

    /// Accepts clients forever, serving each on its own thread.
    pub fn run(&self) -> Result<()> {
        loop {
            let (stream, peer) = match self.listener.accept() {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Warning: could not accept client connection: {e}");
                    continue;
                }
            };
            let id = self.next_session.fetch_add(1, Ordering::Relaxed) + 1;
            eprintln!("New client connecting from {}... (session {id})", peer.ip());
            let config = Arc::clone(&self.config);
            let shared = Arc::clone(&self.shared);
            std::thread::Builder::new()
                .name(format!("session-{id}"))
                .spawn(move || match handle_client(stream, &config, &shared, id) {
                    Ok(()) => eprintln!("Session {id} closed."),
                    Err(e) => eprintln!("Session {id} ended: {e:#}"),
                })
                .context("could not spawn session thread")?;
        }
    }
}

fn handle_client(
    stream: TcpStream,
    cfg: &ServerConfig,
    shared: &[SharedFile],
    id: u32,
) -> Result<()> {
    stream.set_nodelay(true)?;
    let peer = stream.peer_addr()?;
    let mut out = stream.try_clone()?;
    let mut inp = BufReader::new(stream);

    // Protocol revision exchange.
    out.write_all(&PROTOCOL_REVISION.to_be_bytes())?;
    let mut rev = [0u8; 4];
    inp.read_exact(&mut rev)?;
    let client_rev = u32::from_be_bytes(rev);
    if client_rev != PROTOCOL_REVISION {
        bail!("protocol revision mismatch (client {client_rev:#x}, server {PROTOCOL_REVISION:#x})");
    }

    // Challenge-response authentication.
    let mut challenge = [0u8; 64];
    getrandom::fill(&mut challenge).map_err(|e| anyhow::anyhow!("random source failed: {e}"))?;
    out.write_all(&challenge)?;
    let mut answer = [0u8; 16];
    inp.read_exact(&mut answer)?;
    if answer != prepare_proof(&challenge, &cfg.secret) {
        let _ = out.write_all(&[1]);
        bail!("client authentication failed");
    }
    out.write_all(&[0])?;
    if cfg.verbose {
        eprintln!("Session {id}: client authenticated.");
    }

    loop {
        let Some(mut name) = read_line(&mut inp, MAX_FILENAME_LENGTH)? else {
            return Ok(());
        };
        if name == DIRLIST_CMD {
            send_listing(&mut inp, &mut out, shared)?;
            continue;
        }
        if name == MULTI_GET_CMD {
            match send_multi_get_list(&mut inp, &mut out, shared)? {
                Some(n) => name = n,
                None => return Ok(()),
            }
        }
        let path = PathBuf::from(OsString::from_vec(name));
        if cfg.verbose {
            eprintln!("Session {id}: request for file '{}'", path.display());
        }
        let mut file = match open_for_sending(&path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("Session {id}: cannot serve '{}': {e}", path.display());
                out.write_all(&[FILE_REQUEST_REJECTED])?;
                continue;
            }
        };
        out.write_all(&[0])?;

        let mut buf = [0u8; TransferParams::WIRE_LEN];
        inp.read_exact(&mut buf)?;
        let params = TransferParams::decode(&buf);
        params
            .validate()
            .context("client sent unusable transfer parameters")?;

        let file_size = file.seek(SeekFrom::End(0))?;
        let info = FileInfo {
            file_size,
            block_size: params.block_size,
            block_count: block_count(file_size, params.block_size)?,
            epoch: unix_now() as u32,
        };
        out.write_all(&info.encode())?;

        let mut port = [0u8; 2];
        inp.read_exact(&mut port)?;
        let dest = SocketAddr::new(peer.ip(), u16::from_be_bytes(port));
        if cfg.verbose {
            eprintln!("Session {id}: sending to client port {}", dest.port());
        }

        let mut xfer = Transfer::new(id, cfg, file, path, dest, params, info)?;
        inp.get_ref().set_nonblocking(true)?;
        let result = xfer.run(&mut inp);
        inp.get_ref().set_nonblocking(false)?;
        result?;
    }
}

fn open_for_sending(path: &PathBuf) -> io::Result<File> {
    let file = File::open(path)?;
    if file.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "is a directory",
        ));
    }
    Ok(file)
}

/// `dir`: `count\0` then `name\0size\0` per file; the client acks with one byte.
fn send_listing(inp: &mut impl Read, out: &mut impl Write, shared: &[SharedFile]) -> Result<()> {
    let mut msg = format!("{}\0", shared.len()).into_bytes();
    for f in shared {
        msg.extend_from_slice(&f.name);
        msg.push(0);
        msg.extend_from_slice(format!("{}\0", f.size).as_bytes());
    }
    out.write_all(&msg)?;
    let mut ack = [0u8; 1];
    inp.read_exact(&mut ack)?;
    Ok(())
}

/// `get *` preamble: two 10-byte ASCII fields (total name bytes, file count),
/// an 8-byte client ack, the NUL-terminated names, another 8-byte ack, and
/// then the client's request for the first file. Returns that request, or
/// `None` if the client hung up.
fn send_multi_get_list(
    inp: &mut impl Read,
    out: &mut impl Write,
    shared: &[SharedFile],
) -> Result<Option<Vec<u8>>> {
    let field = |n: usize| {
        let mut f = [0u8; 10];
        let s = n.to_string();
        f[..s.len()].copy_from_slice(s.as_bytes());
        f
    };
    let name_bytes: usize = shared.iter().map(|f| f.name.len() + 1).sum();
    out.write_all(&field(name_bytes))?;
    out.write_all(&field(shared.len()))?;
    let mut ack = [0u8; 8];
    inp.read_exact(&mut ack)?;
    let mut names = Vec::with_capacity(name_bytes);
    for f in shared {
        names.extend_from_slice(&f.name);
        names.push(0);
    }
    out.write_all(&names)?;
    inp.read_exact(&mut ack)?;
    Ok(read_line(inp, MAX_FILENAME_LENGTH)?)
}

/// Accumulates 12-byte requests from the non-blocking control channel.
#[derive(Default)]
struct RequestReader {
    buf: [u8; REQUEST_LEN],
    have: usize,
}

impl RequestReader {
    fn poll(&mut self, r: &mut impl Read) -> io::Result<Option<Request>> {
        match r.read(&mut self.buf[self.have..]) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "client closed the control channel",
            )),
            Ok(n) => {
                self.have += n;
                if self.have == REQUEST_LEN {
                    self.have = 0;
                    Ok(Some(Request::decode(&self.buf)))
                } else {
                    Ok(None)
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}

/// Deliberate packet dropper for exercising retransmission.
struct LossSim {
    rate: f64,
    state: u64,
}

impl LossSim {
    fn drop_next(&mut self) -> bool {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        (self.state >> 11) as f64 / (1u64 << 53) as f64 <= self.rate
    }
}

struct Transfer<'a> {
    id: u32,
    cfg: &'a ServerConfig,
    file: File,
    path: PathBuf,
    udp: UdpSocket,
    dest: SocketAddr,
    params: TransferParams,
    info: FileInfo,
    /// Inter-packet delay at the target rate (usec); the IPD never goes lower.
    ipd_min: f64,
    /// Current inter-packet delay (usec).
    ipd: f64,
    /// Last original block sent.
    block: u32,
    datagram: Vec<u8>,
    stats_lines: u32,
    loss: Option<LossSim>,
    transcript: Option<Transcript>,
}

impl<'a> Transfer<'a> {
    fn new(
        id: u32,
        cfg: &'a ServerConfig,
        file: File,
        path: PathBuf,
        dest: SocketAddr,
        params: TransferParams,
        info: FileInfo,
    ) -> Result<Self> {
        let socket = Socket::new(Domain::for_address(dest), Type::DGRAM, Some(Protocol::UDP))?;
        if let Err(e) = socket.set_send_buffer_size(cfg.udp_buffer) {
            eprintln!("Warning: could not resize UDP send buffer: {e}");
        }
        let any: SocketAddr = match dest {
            SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
            SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
        };
        socket.bind(&any.into())?;

        let ipd_min = 1e6 * 8.0 * params.block_size as f64 / params.target_rate as f64;
        let mut xfer = Transfer {
            id,
            cfg,
            file,
            path,
            udp: socket.into(),
            dest,
            params,
            info,
            ipd_min,
            ipd: ipd_min * 3.0,
            block: 0,
            datagram: vec![0u8; DATAGRAM_HEADER_LEN + params.block_size as usize],
            stats_lines: 0,
            loss: (cfg.simulate_loss > 0.0).then(|| LossSim {
                rate: cfg.simulate_loss,
                state: unix_now() ^ 0x9E37_79B9_7F4A_7C15 ^ id as u64,
            }),
            transcript: None,
        };
        if cfg.transcript {
            xfer.transcript =
                Transcript::create(info.epoch as u64, "tsus", &xfer.transcript_header());
        }
        Ok(xfer)
    }

    fn transcript_header(&self) -> Vec<(&'static str, String)> {
        let p = &self.params;
        vec![
            ("filename", self.path.display().to_string()),
            ("file_size", self.info.file_size.to_string()),
            ("block_count", self.info.block_count.to_string()),
            ("udp_buffer", self.cfg.udp_buffer.to_string()),
            ("block_size", p.block_size.to_string()),
            ("target_rate", p.target_rate.to_string()),
            ("error_rate", p.error_rate.to_string()),
            ("slower_num", p.slower_num.to_string()),
            ("slower_den", p.slower_den.to_string()),
            ("faster_num", p.faster_num.to_string()),
            ("faster_den", p.faster_den.to_string()),
            ("ipd_time", format!("{:.0}", self.ipd_min)),
            ("ipd_current", format!("{:.0}", self.ipd)),
            ("protocol_version", format!("{PROTOCOL_REVISION:#x}")),
            ("software_version", env!("CARGO_PKG_VERSION").to_string()),
            ("ipv6", (self.dest.is_ipv6() as u8).to_string()),
        ]
    }

    /// Sends the whole file, servicing client requests, until the client
    /// sends STOP. Returns an error if the client disappears.
    fn run(&mut self, ctrl: &mut impl Read) -> Result<()> {
        let start = Instant::now();
        if let Some(t) = &mut self.transcript {
            t.start();
        }
        let mut last_feedback = start;
        let mut last_hb_report = start;
        let mut next_send = start;
        let mut ipd_max: f64 = 0.0;
        let mut requests = RequestReader::default();
        let count = self.info.block_count;

        loop {
            let now = Instant::now();
            let sent = match requests
                .poll(ctrl)
                .context("control channel failed during transfer")?
            {
                Some(Request::Stop) => break,
                Some(req) => {
                    last_feedback = now;
                    last_hb_report = now;
                    self.handle_request(req)?
                }
                None => {
                    self.block = (self.block + 1).min(count);
                    let kind = if self.block == count {
                        BlockType::Terminate
                    } else {
                        BlockType::Original
                    };
                    self.send_block(self.block, kind)?;
                    Some(kind)
                }
            };

            // No feedback from the client: throttle as if all packets were
            // lost, and give up after the heartbeat timeout.
            let silent = now.duration_since(last_feedback);
            if silent > HEARTBEAT_REPORT_INTERVAL
                && now.duration_since(last_hb_report) >= HEARTBEAT_REPORT_INTERVAL
            {
                last_hb_report = now;
                self.adjust_ipd(ERROR_RATE_SCALE);
                let line = format!(
                    "   n/a     n/a     n/a {:7} {:6.2} {:3} -- no heartbeat since {:3.2}s\n",
                    self.block,
                    self.percent_done(),
                    self.id,
                    silent.as_secs_f64()
                );
                eprint!("{line}");
                if let Some(t) = &mut self.transcript {
                    t.write(&line);
                }
                if silent > self.cfg.heartbeat_timeout {
                    bail!(
                        "heartbeat timeout of {:?} reached, terminating transfer",
                        self.cfg.heartbeat_timeout
                    );
                }
            }

            if let Some(kind) = sent {
                ipd_max = ipd_max.max(self.ipd);
                next_send += Duration::from_secs_f64(self.ipd * 1e-6);
                if kind == BlockType::Terminate {
                    // Repeat the final block slowly until the client says stop.
                    next_send += Duration::from_secs_f64(10.0 * ipd_max * 1e-6);
                }
                let now = Instant::now();
                if next_send + MAX_PACING_LAG < now {
                    next_send = now;
                }
                sleep_until(next_send);
            }
        }

        let elapsed = start.elapsed();
        let secs = elapsed.as_secs_f64();
        let size = self.info.file_size as f64;
        let mbps = 8.0 * size / (secs * 1024.0 * 1024.0);
        eprintln!("Transmission complete.");
        if self.cfg.verbose {
            eprintln!(
                "Server {} transferred {} bytes in {:.2} seconds ({:.1} Mbps)",
                self.id, self.info.file_size, secs, mbps
            );
        }
        if let Some(t) = &mut self.transcript {
            t.stop();
            t.summary(&[
                ("mb_transmitted", size / (1024.0 * 1024.0)),
                ("duration", secs),
                ("throughput", mbps),
            ]);
        }
        Ok(())
    }

    /// Services one request; returns the type of datagram sent, if any.
    fn handle_request(&mut self, req: Request) -> Result<Option<BlockType>> {
        match req {
            Request::ErrorRate { rate } => {
                self.adjust_ipd(rate);
                self.report_stats(rate);
            }
            Request::Restart { block } => {
                if block == 0 || block > self.info.block_count {
                    eprintln!("Warning: attempt to restart at illegal block {block}");
                } else {
                    // Resume so that `block` itself is the next one sent. (The
                    // original resumed one past it, relying on a retransmit.)
                    self.block = block - 1;
                }
            }
            Request::Retransmit { block } => {
                if block == 0 || block > self.info.block_count {
                    eprintln!("Warning: retransmit request for illegal block {block}");
                } else {
                    self.send_block(block, BlockType::Retransmission)?;
                    return Ok(Some(BlockType::Retransmission));
                }
            }
            Request::Unknown { kind } => eprintln!("Warning: unknown request type {kind}"),
            Request::Stop => unreachable!("handled by caller"),
        }
        Ok(None)
    }

    /// Adapts the inter-packet delay to the client's reported error rate:
    /// slow down in proportion to how far the rate exceeds the threshold,
    /// otherwise speed up by a fixed factor.
    fn adjust_ipd(&mut self, rate: u32) {
        let p = &self.params;
        let threshold = p.error_rate as f64;
        if rate > p.error_rate {
            let f1 = p.slower_num as f64 / p.slower_den as f64 - 1.0;
            let f2 = (1.0 + rate as f64 - threshold) / (ERROR_RATE_SCALE as f64 - threshold);
            self.ipd *= 1.0 + f1 * f2;
        } else {
            self.ipd *= p.faster_num as f64 / p.faster_den as f64;
        }
        self.ipd = self.ipd.min(MAX_IPD_USEC).max(self.ipd_min);
    }

    fn report_stats(&mut self, rate: u32) {
        let line = format!(
            "{:6} {:3.2}us {:5.0}us {:7} {:6.2} {:3}\n",
            rate,
            self.ipd,
            self.ipd_min,
            self.block,
            self.percent_done(),
            self.id
        );
        if self.cfg.verbose {
            if self.stats_lines.is_multiple_of(23) {
                println!(" erate     ipd  target   block   %done srvNr");
            }
            self.stats_lines += 1;
            print!("{line}");
        }
        if let Some(t) = &mut self.transcript {
            t.write(&line);
        }
    }

    fn percent_done(&self) -> f64 {
        if self.info.block_count == 0 {
            100.0
        } else {
            100.0 * self.block as f64 / self.info.block_count as f64
        }
    }

    /// Reads block `block` (1-based) from the file and sends it. The final
    /// block is zero-padded to the full block size.
    fn send_block(&mut self, block: u32, kind: BlockType) -> Result<()> {
        write_datagram_header(&mut self.datagram, block, kind);
        let data = &mut self.datagram[DATAGRAM_HEADER_LEN..];
        let mut filled = 0;
        if block >= 1 {
            let offset = (block as u64 - 1) * self.params.block_size as u64;
            while filled < data.len() {
                match self
                    .file
                    .read_at(&mut data[filled..], offset + filled as u64)
                {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        return Err(e).with_context(|| format!("could not read block {block}"));
                    }
                }
            }
        }
        data[filled..].fill(0);

        if let Some(loss) = &mut self.loss
            && loss.drop_next()
        {
            return Ok(());
        }
        if let Err(e) = self.udp.send_to(&self.datagram, self.dest) {
            eprintln!("Warning: could not send block {block}: {e}");
        }
        Ok(())
    }
}
