//! Wire format of the original Tsunami protocol (revision `0x20061025`).
//!
//! Everything on the wire is big-endian. The control channel is a single TCP
//! connection; file data travels over UDP.
//!
//! Control channel conversation, in order:
//!
//! 1. Both sides send their 4-byte protocol revision; mismatch aborts.
//! 2. Server sends a 64-byte random challenge; client answers with
//!    `MD5(challenge XOR repeated-secret)` (16 bytes); server replies with
//!    one result byte (0 = accepted).
//! 3. Repeated per file:
//!    * client sends `filename\n` (or a special command, see [`DIRLIST_CMD`]
//!      and [`MULTI_GET_CMD`]);
//!    * server replies with one result byte (0 = file opened, 8 = rejected);
//!    * client sends [`TransferParams`] (20 bytes);
//!    * server replies with [`FileInfo`] (20 bytes);
//!    * client sends its UDP port (2 bytes);
//!    * server blasts datagrams; client sends [`Request`]s (12 bytes each)
//!      on the TCP channel until it sends [`Request::Stop`].

use anyhow::{Result, bail};
use md5::{Digest, Md5};

/// Protocol revision exchanged at connect time (yyyymmdd as hex digits).
pub const PROTOCOL_REVISION: u32 = 0x2006_1025;

/// Default TCP port of the server (and first UDP port the client tries).
pub const DEFAULT_PORT: u16 = 46224;

/// Largest block size the original implementation accepted.
pub const MAX_BLOCK_SIZE: u32 = 65530;

/// Largest UDP payload over IPv4; a datagram is header + block.
pub const MAX_DATAGRAM: usize = 65507;

/// Header in front of every data datagram: block number (u32) + type (u16).
pub const DATAGRAM_HEADER_LEN: usize = 6;

/// Size of a [`Request`] on the wire (a padded C struct in the original).
pub const REQUEST_LEN: usize = 12;

/// Maximum length of a requested filename line.
pub const MAX_FILENAME_LENGTH: usize = 1024;

/// "Filename" a client sends to request a listing of the shared files.
pub const DIRLIST_CMD: &[u8] = b"!#DIR??";

/// "Filename" a client sends to fetch every shared file in turn.
pub const MULTI_GET_CMD: &[u8] = b"*";

/// Result byte the server sends when it cannot open a requested file.
pub const FILE_REQUEST_REJECTED: u8 = 8;

/// Error rates are expressed as percent x 1000, so 100% is this value.
pub const ERROR_RATE_SCALE: u32 = 100_000;

pub const DEFAULT_SECRET: &str = "kitten";

/// Kind of a data datagram, carried as a u16 holding an ASCII letter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockType {
    Original,
    Retransmission,
    /// The final block of the file; repeated until the client says stop.
    Terminate,
}

impl BlockType {
    pub fn to_wire(self) -> u16 {
        match self {
            BlockType::Original => b'O' as u16,
            BlockType::Retransmission => b'R' as u16,
            BlockType::Terminate => b'X' as u16,
        }
    }

    /// Unknown types are treated as retransmissions, as the original client did.
    pub fn from_wire(v: u16) -> Self {
        match v {
            0x4F => BlockType::Original,
            0x58 => BlockType::Terminate,
            _ => BlockType::Retransmission,
        }
    }
}

pub fn write_datagram_header(buf: &mut [u8], block: u32, kind: BlockType) {
    buf[0..4].copy_from_slice(&block.to_be_bytes());
    buf[4..6].copy_from_slice(&kind.to_wire().to_be_bytes());
}

pub fn read_datagram_header(buf: &[u8]) -> (u32, BlockType) {
    let block = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    let kind = u16::from_be_bytes(buf[4..6].try_into().unwrap());
    (block, BlockType::from_wire(kind))
}

/// Client-to-server message during a transfer.
///
/// Wire layout (the original sent a raw C struct, hence the padding):
/// `type: u16 | pad: u16 | block: u32 | error_rate: u32`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    Retransmit {
        block: u32,
    },
    Restart {
        block: u32,
    },
    Stop,
    /// Current smoothed error rate in percent x 1000.
    ErrorRate {
        rate: u32,
    },
    Unknown {
        kind: u16,
    },
}

const REQ_RETRANSMIT: u16 = 0;
const REQ_RESTART: u16 = 1;
const REQ_STOP: u16 = 2;
const REQ_ERROR_RATE: u16 = 3;

impl Request {
    pub fn encode(&self) -> [u8; REQUEST_LEN] {
        let (kind, block, rate) = match *self {
            Request::Retransmit { block } => (REQ_RETRANSMIT, block, 0),
            Request::Restart { block } => (REQ_RESTART, block, 0),
            Request::Stop => (REQ_STOP, 0, 0),
            Request::ErrorRate { rate } => (REQ_ERROR_RATE, 0, rate),
            Request::Unknown { kind } => (kind, 0, 0),
        };
        let mut out = [0u8; REQUEST_LEN];
        out[0..2].copy_from_slice(&kind.to_be_bytes());
        out[4..8].copy_from_slice(&block.to_be_bytes());
        out[8..12].copy_from_slice(&rate.to_be_bytes());
        out
    }

    pub fn decode(buf: &[u8; REQUEST_LEN]) -> Self {
        let kind = u16::from_be_bytes([buf[0], buf[1]]);
        let block = u32::from_be_bytes(buf[4..8].try_into().unwrap());
        let rate = u32::from_be_bytes(buf[8..12].try_into().unwrap());
        match kind {
            REQ_RETRANSMIT => Request::Retransmit { block },
            REQ_RESTART => Request::Restart { block },
            REQ_STOP => Request::Stop,
            REQ_ERROR_RATE => Request::ErrorRate { rate },
            kind => Request::Unknown { kind },
        }
    }
}

/// Transfer parameters the client sends after a file request is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferParams {
    pub block_size: u32,
    /// Target rate in bits per second.
    pub target_rate: u32,
    /// Error-rate threshold in percent x 1000.
    pub error_rate: u32,
    pub slower_num: u16,
    pub slower_den: u16,
    pub faster_num: u16,
    pub faster_den: u16,
}

impl TransferParams {
    pub const WIRE_LEN: usize = 20;

    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0..4].copy_from_slice(&self.block_size.to_be_bytes());
        out[4..8].copy_from_slice(&self.target_rate.to_be_bytes());
        out[8..12].copy_from_slice(&self.error_rate.to_be_bytes());
        out[12..14].copy_from_slice(&self.slower_num.to_be_bytes());
        out[14..16].copy_from_slice(&self.slower_den.to_be_bytes());
        out[16..18].copy_from_slice(&self.faster_num.to_be_bytes());
        out[18..20].copy_from_slice(&self.faster_den.to_be_bytes());
        out
    }

    pub fn decode(b: &[u8; Self::WIRE_LEN]) -> Self {
        let u32_at = |i: usize| u32::from_be_bytes(b[i..i + 4].try_into().unwrap());
        let u16_at = |i: usize| u16::from_be_bytes(b[i..i + 2].try_into().unwrap());
        TransferParams {
            block_size: u32_at(0),
            target_rate: u32_at(4),
            error_rate: u32_at(8),
            slower_num: u16_at(12),
            slower_den: u16_at(14),
            faster_num: u16_at(16),
            faster_den: u16_at(18),
        }
    }

    /// Rejects values that would crash or wedge the sender (the original
    /// server trusted these blindly: zero rate or denominators divided by zero,
    /// and oversized blocks overflowed its datagram buffer).
    pub fn validate(&self) -> Result<()> {
        if self.block_size == 0 || self.block_size as usize + DATAGRAM_HEADER_LEN > MAX_DATAGRAM {
            bail!("block size {} out of range", self.block_size);
        }
        if self.target_rate == 0 {
            bail!("target rate must be non-zero");
        }
        if self.error_rate >= ERROR_RATE_SCALE {
            bail!(
                "error rate threshold {} must be below 100%",
                self.error_rate
            );
        }
        if self.slower_den == 0 || self.faster_den == 0 {
            bail!("slowdown/speedup denominators must be non-zero");
        }
        Ok(())
    }
}

/// File description the server returns after receiving [`TransferParams`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileInfo {
    pub file_size: u64,
    pub block_size: u32,
    pub block_count: u32,
    /// Unix time identifying this run (used for transcript names).
    pub epoch: u32,
}

impl FileInfo {
    pub const WIRE_LEN: usize = 20;

    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0..8].copy_from_slice(&self.file_size.to_be_bytes());
        out[8..12].copy_from_slice(&self.block_size.to_be_bytes());
        out[12..16].copy_from_slice(&self.block_count.to_be_bytes());
        out[16..20].copy_from_slice(&self.epoch.to_be_bytes());
        out
    }

    pub fn decode(b: &[u8; Self::WIRE_LEN]) -> Self {
        FileInfo {
            file_size: u64::from_be_bytes(b[0..8].try_into().unwrap()),
            block_size: u32::from_be_bytes(b[8..12].try_into().unwrap()),
            block_count: u32::from_be_bytes(b[12..16].try_into().unwrap()),
            epoch: u32::from_be_bytes(b[16..20].try_into().unwrap()),
        }
    }
}

/// Number of blocks needed to hold `file_size` bytes.
pub fn block_count(file_size: u64, block_size: u32) -> Result<u32> {
    let n = file_size.div_ceil(block_size as u64);
    u32::try_from(n).map_err(|_| anyhow::anyhow!("file needs {n} blocks; protocol limit is 2^32-1"))
}

/// Proof of the shared secret: MD5 of the challenge with the secret XORed
/// repeatedly over it.
pub fn prepare_proof(challenge: &[u8], secret: &[u8]) -> [u8; 16] {
    let mut buf = challenge.to_vec();
    if !secret.is_empty() {
        for (i, b) in buf.iter_mut().enumerate() {
            *b ^= secret[i % secret.len()];
        }
    }
    let digest = Md5::digest(&buf);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_layout_matches_c_struct() {
        let r = Request::Retransmit { block: 0x01020304 };
        assert_eq!(r.encode(), [0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0]);
        let r = Request::ErrorRate { rate: 7500 };
        assert_eq!(r.encode(), [0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0x1d, 0x4c]);
        for r in [
            Request::Retransmit { block: 9 },
            Request::Restart { block: 77 },
            Request::Stop,
            Request::ErrorRate { rate: 123 },
        ] {
            assert_eq!(Request::decode(&r.encode()), r);
        }
    }

    #[test]
    fn params_and_info_roundtrip() {
        let p = TransferParams {
            block_size: 1024,
            target_rate: 650_000_000,
            error_rate: 7500,
            slower_num: 25,
            slower_den: 24,
            faster_num: 5,
            faster_den: 6,
        };
        assert_eq!(TransferParams::decode(&p.encode()), p);
        let f = FileInfo {
            file_size: 1 << 40,
            block_size: 1024,
            block_count: 1 << 30,
            epoch: 1_700_000_000,
        };
        assert_eq!(FileInfo::decode(&f.encode()), f);
    }

    #[test]
    fn datagram_header() {
        let mut buf = [0u8; 6];
        write_datagram_header(&mut buf, 42, BlockType::Terminate);
        assert_eq!(buf, [0, 0, 0, 42, 0, b'X']);
        assert_eq!(read_datagram_header(&buf), (42, BlockType::Terminate));
    }

    #[test]
    fn block_counts() {
        assert_eq!(block_count(0, 1024).unwrap(), 0);
        assert_eq!(block_count(1, 1024).unwrap(), 1);
        assert_eq!(block_count(1024, 1024).unwrap(), 1);
        assert_eq!(block_count(1025, 1024).unwrap(), 2);
    }

    #[test]
    fn proof_is_md5_of_xored_challenge() {
        // MD5 of 64 bytes of "kitten" repeated, i.e. a zero challenge.
        let zero = [0u8; 64];
        let expected = {
            let s: Vec<u8> = b"kitten".iter().copied().cycle().take(64).collect();
            prepare_proof(&s, b"")
        };
        assert_eq!(prepare_proof(&zero, b"kitten"), expected);
        assert_ne!(
            prepare_proof(&zero, b"kitten"),
            prepare_proof(&zero, b"puppy")
        );
    }
}
