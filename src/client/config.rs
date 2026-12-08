//! Client settings, adjustable with the `set` command.

use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::protocol::{
    DATAGRAM_HEADER_LEN, DEFAULT_PORT, ERROR_RATE_SCALE, MAX_DATAGRAM, TransferParams,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    /// Full-screen refreshing statistics.
    Screen,
    /// One vmstat-like line per update.
    Line,
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub server: String,
    pub port: u16,
    /// First local UDP port to try; up to 255 higher ports are tried next.
    pub udp_port: u16,
    /// UDP receive buffer size in bytes.
    pub udp_buffer: usize,
    pub block_size: u32,
    pub verbose: bool,
    pub transcript: bool,
    /// Prefer IPv6 addresses when resolving the server.
    pub ipv6: bool,
    pub output: OutputMode,
    /// Target rate in bits per second.
    pub target_rate: u32,
    /// After each transfer, set the target rate to 115% of the achieved rate.
    pub rate_adjust: bool,
    /// Error-rate threshold in percent x 1000.
    pub error_rate: u32,
    pub slower: (u16, u16),
    pub faster: (u16, u16),
    /// Percentage of history kept in the smoothed rate statistics.
    pub history: u16,
    /// Request retransmission of every lost block.
    pub lossless: bool,
    /// In lossy mode, how far back (ms) lost blocks are still re-requested;
    /// 0 means never.
    pub losswindow_ms: u32,
    /// Write the received-block bitmap to `<file>.bmapN` / `<file>.blockmap`.
    pub blockdump: bool,
    pub passphrase: Option<String>,
    /// Give up on a transfer after this long without any data.
    pub timeout: Duration,
}

impl Default for ClientConfig {
    fn default() -> Self {
        ClientConfig {
            server: "localhost".into(),
            port: DEFAULT_PORT,
            udp_port: DEFAULT_PORT,
            udp_buffer: 20_000_000,
            block_size: 1024,
            verbose: true,
            transcript: false,
            ipv6: false,
            output: OutputMode::Line,
            target_rate: 650_000_000,
            rate_adjust: false,
            error_rate: 7500,
            slower: (25, 24),
            faster: (5, 6),
            history: 25,
            lossless: true,
            losswindow_ms: 1000,
            blockdump: false,
            passphrase: None,
            timeout: Duration::from_secs(30),
        }
    }
}

pub const FIELDS: &[&str] = &[
    "server",
    "port",
    "udpport",
    "buffer",
    "blocksize",
    "verbose",
    "transcript",
    "ip",
    "output",
    "rate",
    "rateadjust",
    "error",
    "slowdown",
    "speedup",
    "history",
    "lossless",
    "losswindow",
    "blockdump",
    "passphrase",
    "timeout",
];

impl ClientConfig {
    pub fn transfer_params(&self) -> TransferParams {
        TransferParams {
            block_size: self.block_size,
            target_rate: self.target_rate,
            error_rate: self.error_rate,
            slower_num: self.slower.0,
            slower_den: self.slower.1,
            faster_num: self.faster.0,
            faster_den: self.faster.1,
        }
    }

    /// Sets a field from its textual value (field names are case-insensitive).
    pub fn set(&mut self, field: &str, value: &str) -> Result<()> {
        let yes = value.eq_ignore_ascii_case("yes");
        match field.to_ascii_lowercase().as_str() {
            "server" => self.server = value.to_string(),
            "port" => self.port = value.parse().context("invalid port")?,
            "udpport" => self.udp_port = value.parse().context("invalid port")?,
            "buffer" => self.udp_buffer = value.parse().context("invalid buffer size")?,
            "blocksize" => {
                let bs: u32 = value.parse().context("invalid block size")?;
                if bs == 0 || bs as usize + DATAGRAM_HEADER_LEN > MAX_DATAGRAM {
                    bail!(
                        "block size must be 1..={}",
                        MAX_DATAGRAM - DATAGRAM_HEADER_LEN
                    );
                }
                self.block_size = bs;
            }
            "verbose" => self.verbose = yes,
            "transcript" => self.transcript = yes,
            "ip" => self.ipv6 = value.eq_ignore_ascii_case("v6"),
            "output" => {
                self.output = if value.eq_ignore_ascii_case("screen") {
                    OutputMode::Screen
                } else {
                    OutputMode::Line
                }
            }
            "rate" => self.target_rate = parse_rate(value)?,
            "rateadjust" => self.rate_adjust = yes,
            "error" => {
                let pct: f64 = value
                    .trim_end_matches('%')
                    .parse()
                    .context("invalid error rate")?;
                let scaled = (pct * 1000.0).round();
                if !(0.0..ERROR_RATE_SCALE as f64).contains(&scaled) {
                    bail!("error rate must be at least 0% and below 100%");
                }
                self.error_rate = scaled as u32;
            }
            "slowdown" => self.slower = parse_fraction(value)?,
            "speedup" => self.faster = parse_fraction(value)?,
            "history" => {
                let h: u16 = value.parse().context("invalid history")?;
                if h > 100 {
                    bail!("history is a percentage (0-100)");
                }
                self.history = h;
            }
            "lossless" => self.lossless = yes,
            "losswindow" => self.losswindow_ms = value.parse().context("invalid loss window")?,
            "blockdump" => self.blockdump = yes,
            "passphrase" => self.passphrase = Some(value.to_string()),
            "timeout" => {
                self.timeout =
                    Duration::from_secs(value.parse().context("invalid timeout (seconds)")?)
            }
            other => bail!("unknown setting '{other}'"),
        }
        Ok(())
    }

    /// Current value of a field as `name = value`, or `None` if unknown.
    pub fn show(&self, field: &str) -> Option<String> {
        let yn = |b: bool| if b { "yes" } else { "no" };
        let v = match field.to_ascii_lowercase().as_str() {
            "server" => self.server.clone(),
            "port" => self.port.to_string(),
            "udpport" => self.udp_port.to_string(),
            "buffer" => self.udp_buffer.to_string(),
            "blocksize" => self.block_size.to_string(),
            "verbose" => yn(self.verbose).into(),
            "transcript" => yn(self.transcript).into(),
            "ip" => if self.ipv6 { "v6" } else { "v4" }.into(),
            "output" => if self.output == OutputMode::Screen {
                "screen"
            } else {
                "line"
            }
            .into(),
            "rate" => self.target_rate.to_string(),
            "rateadjust" => yn(self.rate_adjust).into(),
            "error" => format!("{:.2}%", self.error_rate as f64 / 1000.0),
            "slowdown" => format!("{}/{}", self.slower.0, self.slower.1),
            "speedup" => format!("{}/{}", self.faster.0, self.faster.1),
            "history" => format!("{}%", self.history),
            "lossless" => yn(self.lossless).into(),
            "losswindow" => format!("{} msec", self.losswindow_ms),
            "blockdump" => yn(self.blockdump).into(),
            "passphrase" => if self.passphrase.is_some() {
                "<user-specified>"
            } else {
                "default"
            }
            .into(),
            "timeout" => format!("{} sec", self.timeout.as_secs()),
            _ => return None,
        };
        Some(format!("{} = {v}", field.to_ascii_lowercase()))
    }
}

/// Parses a rate in bits/s with an optional K, M or G suffix.
pub fn parse_rate(s: &str) -> Result<u32> {
    let (num, mult) = match s.chars().last().map(|c| c.to_ascii_uppercase()) {
        Some('K') => (&s[..s.len() - 1], 1e3),
        Some('M') => (&s[..s.len() - 1], 1e6),
        Some('G') => (&s[..s.len() - 1], 1e9),
        _ => (s, 1.0),
    };
    let rate = num.parse::<f64>().context("invalid rate")? * mult;
    if !(1.0..=u32::MAX as f64).contains(&rate) {
        bail!(
            "rate must be between 1 bps and {} bps (protocol limit)",
            u32::MAX
        );
    }
    Ok(rate as u32)
}

fn parse_fraction(s: &str) -> Result<(u16, u16)> {
    let (n, d) = s
        .split_once('/')
        .context("value is not a fraction (expected n/d)")?;
    let n: u16 = n.trim().parse().context("invalid numerator")?;
    let d: u16 = d.trim().parse().context("invalid denominator")?;
    if d == 0 {
        bail!("denominator must be non-zero");
    }
    Ok((n, d))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates() {
        assert_eq!(parse_rate("512M").unwrap(), 512_000_000);
        assert_eq!(parse_rate("1g").unwrap(), 1_000_000_000);
        assert_eq!(parse_rate("1.5G").unwrap(), 1_500_000_000);
        assert_eq!(parse_rate("2000").unwrap(), 2000);
        assert!(parse_rate("5G").is_err());
        assert!(parse_rate("0").is_err());
    }

    #[test]
    fn set_and_show() {
        let mut c = ClientConfig::default();
        c.set("ERROR", "2.5").unwrap();
        assert_eq!(c.error_rate, 2500);
        c.set("slowdown", "3/2").unwrap();
        assert_eq!(c.show("slowdown").unwrap(), "slowdown = 3/2");
        assert!(c.set("speedup", "3/0").is_err());
        assert!(c.set("blocksize", "70000").is_err());
        assert!(c.set("bogus", "1").is_err());
        for f in FIELDS {
            assert!(c.show(f).is_some(), "{f}");
        }
    }
}
