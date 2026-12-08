//! A Rust implementation of the Tsunami UDP file transfer protocol:
//! a TCP control channel for negotiation and feedback, and a rate-controlled
//! UDP data channel for the file contents.
//!
//! Wire-compatible with the original C implementation (protocol revision
//! `0x20061025`, tsunami-udp v1.1 cvsbuild 42).

pub mod client;
pub mod protocol;
pub mod server;
mod transcript;
mod util;
