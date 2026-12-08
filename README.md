# ttp — Rust rewrite of tsunami-udp

A Rust implementation of the Tsunami UDP file transfer protocol. A TCP
control channel handles negotiation, authentication, retransmission requests
and rate feedback, and file data travels over a rate-controlled UDP channel.

It is wire-compatible with the original C implementation
(tsunami-udp v1.1 cvsbuild 42, protocol revision `0x20061025`). Either
binary works with its C counterpart. The original source is unpacked in
[original/](original/) for reference.

> **Name is a placeholder.** Clause 5 of the original license forbids the word
> "tsunami" in the name of a derived product without permission from
> Indiana University, so the binaries are `ttpd` (server) and `ttp` (client)
> for now.

## Build and run

```sh
cargo build --release
```

Server: it serves paths relative to its working directory. Any files named on
the command line are offered to `dir` and `get *`.

```sh
cd /data && ttpd --port 46224 --secret kitten *.dat
```

Client: an interactive prompt, or the same commands given as arguments.

```sh
ttp
ttp> set rate 900M
ttp> connect server.example.org
ttp> get big.dat
ttp> get *
```

```sh
ttp set rate 900M set passphrase kitten connect server.example.org get big.dat quit
```

Run `help` and `help set` at the prompt to list commands and settings. The
settings match the original: `rate`, `blocksize`, `error`, `slowdown`,
`speedup`, `history`, `lossless`, `losswindow`, `udpport`, `buffer`,
`transcript`, `blockdump`, `output`, and others.

## Layout

| Path | Contents |
| --- | --- |
| [src/protocol.rs](src/protocol.rs) | Wire formats, constants, auth proof |
| [src/server.rs](src/server.rs) | Listener, per-client session, paced UDP sender, rate control |
| [src/client/mod.rs](src/client/mod.rs) | Control session: connect, `dir`, `get`, `get *` |
| [src/client/receive.rs](src/client/receive.rs) | Receive loop, retransmit queue, restart logic, stats, disk writer |
| [src/client/config.rs](src/client/config.rs) | Client settings (`set`) |
| [src/bin/](src/bin/) | `ttpd` and `ttp` command-line front ends |
| [tests/transfer.rs](tests/transfer.rs) | End-to-end loopback transfers, including simulated loss |

## Testing

`cargo test` runs unit tests and end-to-end transfers over loopback. The end-to-end tests cover:

- lossless transfers
- 5% and 30% simulated packet loss (the 30% case exercises restart-from-gap)
- lossy mode
- empty files
- `dir` and `get *`
- a rejected file
- a wrong passphrase

The server has a hidden `--simulate-loss <fraction>` flag for testing by hand.

Interop with the original C binaries has been checked in both directions
(`dir`, single `get`, `get *`, byte-identical results). On loopback at the
same settings, throughput matches the C implementation.

## Differences from the original

The protocol is unchanged. These are behaviour fixes and hardening:

- **Threads instead of `fork`** on the server, and a bounded buffer pool
  instead of the hand-rolled ring buffer on the client. A full disk queue still
  drops blocks for later retransmission and signals loss to the server, as
  before.
- **Restart off-by-one fixed:** the server now resumes *at* the requested
  block. The original resumed one block later and relied on a retransmit.
- **Sub-microsecond pacing:** the inter-packet delay is a float. The original
  used integer microseconds, which stalls at 0 for fast links and small blocks.
- **Input validation:** zero rate, zero denominators, oversized blocks and
  out-of-range block numbers from a client are rejected. The original divided
  by zero or overran buffers.
- **No duplicate retransmit requests:** the client no longer re-queues a block
  that is already queued.
- **Clean failure:** the client gives up after `set timeout` seconds without
  data (default 30), and the server ends the session when the client
  disappears. The client opens the local file before requesting, so a local
  error cannot desynchronize the protocol.
- **Pre-sized output:** the local file is sized to the full length up front, so
  lossy transfers still produce the right size.
- **Safe `get *` paths:** the client turns absolute or `..` names from the
  server into bare file names, so a server cannot write outside the working
  directory.
- **Automatic address family:** the address family follows the control
  connection, and `--v6` on the server listens dual-stack.
- **Not ported:** the realtime VSIB and Mark5 variants (`rtserver`,
  `rtclient`, `mk5server`). They need hardware-specific devices.

## Known limits of the v1 protocol

These are left as-is for compatibility. They are candidates for a future
protocol revision:

- Target rate is a 32-bit bits-per-second field, capped at about 4.29 Gbps.
- Authentication is MD5 over a challenge XORed with the secret, and nothing is
  encrypted.
- The server serves any readable path the client names.

## License and attribution

This is a derived work of tsunami-udp. Its license is in
[original/tsunami-udp-v11-b42/LICENSE.txt](original/tsunami-udp-v11-b42/LICENSE.txt).
As that license requires:

> This product includes software developed by Indiana University's Advanced
> Network Management Lab. For further information, contact Steven Wallace at
> 812-855-0960.
