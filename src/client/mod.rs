//! The client: control session with a server and file retrieval.

pub mod config;
mod receive;

use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use socket2::{Domain, Protocol, Socket, Type};

pub use config::{ClientConfig, OutputMode};
pub use receive::TransferReport;

use crate::protocol::*;
use crate::util::read_line;

/// The server could not open the requested file. The session stays usable.
#[derive(Debug)]
pub struct FileRejected(pub String);

impl std::fmt::Display for FileRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "server: file '{}' does not exist or cannot be transmitted",
            self.0
        )
    }
}

impl std::error::Error for FileRejected {}

/// An authenticated control connection to a server.
pub struct Session {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    local_addr: SocketAddr,
}

impl Session {
    pub fn connect(cfg: &ClientConfig) -> Result<Session> {
        let mut addrs: Vec<SocketAddr> = (cfg.server.as_str(), cfg.port)
            .to_socket_addrs()
            .with_context(|| format!("could not resolve {}", cfg.server))?
            .collect();
        // Preferred family first, the other as a fallback.
        addrs.sort_by_key(|a| a.is_ipv6() != cfg.ipv6);
        let mut last_err = None;
        let stream = addrs
            .iter()
            .find_map(|a| TcpStream::connect(a).map_err(|e| last_err = Some(e)).ok())
            .ok_or_else(|| match last_err {
                Some(e) => anyhow!("could not connect to {}:{}: {e}", cfg.server, cfg.port),
                None => anyhow!("no addresses found for {}", cfg.server),
            })?;
        stream.set_nodelay(true)?;
        let local_addr = stream.local_addr()?;
        let mut session = Session {
            writer: stream.try_clone()?,
            reader: BufReader::new(stream),
            local_addr,
        };

        // Protocol revision exchange.
        session.writer.write_all(&PROTOCOL_REVISION.to_be_bytes())?;
        let mut rev = [0u8; 4];
        session
            .reader
            .read_exact(&mut rev)
            .context("could not read protocol revision")?;
        let server_rev = u32::from_be_bytes(rev);
        if server_rev != PROTOCOL_REVISION {
            bail!(
                "protocol negotiation failed (server revision {server_rev:#x}, ours {PROTOCOL_REVISION:#x})"
            );
        }

        // Answer the authentication challenge.
        let mut challenge = [0u8; 64];
        session
            .reader
            .read_exact(&mut challenge)
            .context("could not read authentication challenge")?;
        let secret = cfg.passphrase.as_deref().unwrap_or(DEFAULT_SECRET);
        session
            .writer
            .write_all(&prepare_proof(&challenge, secret.as_bytes()))?;
        let mut result = [0u8; 1];
        session
            .reader
            .read_exact(&mut result)
            .context("could not read authentication status")?;
        if result[0] != 0 {
            bail!("authentication failed");
        }
        Ok(session)
    }

    /// Lists the files the server shares, with their sizes.
    pub fn list_files(&mut self) -> Result<Vec<(String, u64)>> {
        self.send_line(DIRLIST_CMD)?;
        let mut first = [0u8; 1];
        self.reader
            .read_exact(&mut first)
            .context("could not read response to directory request")?;
        if first[0] == FILE_REQUEST_REJECTED {
            bail!("server does not support listing of shared files");
        }
        let mut count = vec![first[0]];
        if first[0] != 0 {
            count.extend(self.read_field()?);
        }
        let count: usize = String::from_utf8_lossy(&count)
            .trim()
            .parse()
            .context("bad file count")?;
        let mut files = Vec::with_capacity(count);
        for _ in 0..count {
            let name = String::from_utf8_lossy(&self.read_field()?).into_owned();
            let size = String::from_utf8_lossy(&self.read_field()?)
                .trim()
                .parse()
                .unwrap_or(0);
            files.push((name, size));
        }
        self.writer.write_all(&[0])?;
        Ok(files)
    }

    /// Fetches one file. `local` defaults to the last component of `remote`.
    pub fn get(
        &mut self,
        cfg: &mut ClientConfig,
        remote: &str,
        local: Option<&Path>,
    ) -> Result<TransferReport> {
        let local = match local {
            Some(l) => l.to_path_buf(),
            None => PathBuf::from(
                Path::new(remote)
                    .file_name()
                    .context("remote name has no file name")?,
            ),
        };
        self.transfer(cfg, remote, &local)
    }

    /// Fetches every file the server shares (`get *`), stopping at the first
    /// failure.
    pub fn get_all(&mut self, cfg: &mut ClientConfig) -> Result<Vec<TransferReport>> {
        self.send_line(MULTI_GET_CMD)?;
        let mut size_field = [0u8; 10];
        let mut count_field = [0u8; 10];
        self.reader.read_exact(&mut size_field)?;
        self.reader.read_exact(&mut count_field)?;
        self.writer.write_all(b"got size")?;
        let count: usize = parse_padded(&count_field).context("bad file count from server")?;
        let mut names = Vec::with_capacity(count);
        for _ in 0..count {
            names.push(String::from_utf8_lossy(&self.read_field()?).into_owned());
        }
        self.writer.write_all(b"got list")?;
        if names.is_empty() {
            bail!("server advertised no files to get");
        }
        if cfg.verbose {
            println!("Multi-GET of {} files: {}", names.len(), names.join(" "));
        }
        let mut reports = Vec::new();
        for name in names {
            let local = safe_local_path(&name);
            if cfg.verbose {
                println!("GET *: now requesting file '{name}'");
            }
            reports.push(self.transfer(cfg, &name, &local)?);
        }
        Ok(reports)
    }

    fn transfer(
        &mut self,
        cfg: &mut ClientConfig,
        remote: &str,
        local: &Path,
    ) -> Result<TransferReport> {
        // Open the destination before asking for the file: once the server
        // accepts, the protocol has no way to back out.
        let (file, local, created) = open_local(local)?;

        self.send_line(remote.as_bytes())?;
        let mut result = [0u8; 1];
        self.reader
            .read_exact(&mut result)
            .context("could not read response to file request")?;
        if result[0] != 0 {
            if created {
                let _ = std::fs::remove_file(&local);
            }
            return Err(FileRejected(remote.to_string()).into());
        }

        let params = cfg.transfer_params();
        self.writer.write_all(&params.encode())?;
        let mut buf = [0u8; FileInfo::WIRE_LEN];
        self.reader
            .read_exact(&mut buf)
            .context("could not read file information")?;
        let info = FileInfo::decode(&buf);
        if info.block_size != params.block_size {
            bail!(
                "block size disagreement (server {}, ours {})",
                info.block_size,
                params.block_size
            );
        }
        file.set_len(info.file_size)
            .context("could not size local file")?;

        let udp = bind_udp(cfg, self.local_addr)?;
        let port = udp.local_addr()?.port();
        self.writer.write_all(&port.to_be_bytes())?;

        let report =
            receive::Receiver::new(cfg, &mut self.writer, udp, file, info, remote, &local).run()?;
        if cfg.rate_adjust {
            let rate = (1.15 * 1e6 * report.file_rate_mbps()).clamp(1.0, u32::MAX as f64) as u32;
            cfg.target_rate = rate;
            println!(
                "Adjusting target rate to {} Mbps for next transfer.",
                rate / 1_000_000
            );
        }
        Ok(report)
    }

    fn send_line(&mut self, line: &[u8]) -> Result<()> {
        let mut msg = line.to_vec();
        msg.push(b'\n');
        self.writer
            .write_all(&msg)
            .context("could not send request")?;
        Ok(())
    }

    fn read_field(&mut self) -> Result<Vec<u8>> {
        read_line(&mut self.reader, 4096)?.ok_or_else(|| anyhow!("server closed the connection"))
    }
}

fn parse_padded(field: &[u8]) -> Option<usize> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).ok()?.trim().parse().ok()
}

/// Local path for a server-chosen name: relative paths are kept (so `get *`
/// can recreate subdirectories), but absolute paths and `..` are reduced to
/// the bare file name so a server cannot write outside the working directory.
fn safe_local_path(name: &str) -> PathBuf {
    let p = Path::new(name);
    let tame = p
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
    if tame {
        p.to_path_buf()
    } else {
        PathBuf::from(p.file_name().unwrap_or(p.as_os_str()))
    }
}

/// Opens the destination file, falling back to its bare name in the working
/// directory. Returns the file, the path used, and whether it was created.
fn open_local(path: &Path) -> Result<(File, PathBuf, bool)> {
    let try_open = |p: &Path| -> std::io::Result<(File, bool)> {
        let existed = p.exists();
        if existed {
            println!("Warning: overwriting existing file '{}'", p.display());
        }
        let f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(p)?;
        Ok((f, !existed))
    };
    match try_open(path) {
        Ok((f, created)) => Ok((f, path.to_path_buf(), created)),
        Err(e) => {
            let bare = path.file_name().map(PathBuf::from);
            match bare {
                Some(bare) if bare != path => {
                    println!(
                        "Warning: could not open file {} for writing ({e}), trying local directory instead.",
                        path.display()
                    );
                    let (f, created) = try_open(&bare)
                        .with_context(|| format!("could not open local file {}", bare.display()))?;
                    Ok((f, bare, created))
                }
                _ => {
                    Err(e).with_context(|| format!("could not open local file {}", path.display()))
                }
            }
        }
    }
}

/// Binds the data socket in the same address family as the control
/// connection, trying successive ports from `udp_port` (0 = any port).
fn bind_udp(cfg: &ClientConfig, control_local: SocketAddr) -> Result<UdpSocket> {
    let attempts: u16 = if cfg.udp_port == 0 { 1 } else { 256 };
    let mut last_err = None;
    for i in 0..attempts {
        let Some(port) = cfg.udp_port.checked_add(i) else {
            break;
        };
        let addr = match control_local {
            SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], port)),
            SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], port)),
        };
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if let Err(e) = socket.set_recv_buffer_size(cfg.udp_buffer) {
            eprintln!("Warning: could not resize UDP receive buffer: {e}");
        }
        match socket.bind(&addr.into()) {
            Ok(()) => {
                let udp: UdpSocket = socket.into();
                udp.set_read_timeout(Some(Duration::from_millis(100)))?;
                if cfg.verbose {
                    eprintln!("Receiving data on UDP port {}", udp.local_addr()?.port());
                }
                if i > 0 {
                    eprintln!("Warning: there are {i} other clients running");
                }
                return Ok(udp);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(anyhow!("could not bind a UDP data socket: {last_err:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_paths_stay_local() {
        assert_eq!(safe_local_path("a/b.dat"), PathBuf::from("a/b.dat"));
        assert_eq!(safe_local_path("/etc/passwd"), PathBuf::from("passwd"));
        assert_eq!(safe_local_path("../../x"), PathBuf::from("x"));
        assert_eq!(parse_padded(b"12\0\0\0\0\0\0\0\0"), Some(12));
    }
}
