//! End-to-end transfers between the server and client over loopback.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ttp::client::{ClientConfig, FileRejected, Session};
use ttp::server::{Server, ServerConfig};

fn start_server(shared_files: Vec<PathBuf>, simulate_loss: f64) -> SocketAddr {
    let server = Server::bind(ServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        verbose: false,
        shared_files,
        simulate_loss,
        heartbeat_timeout: Duration::from_secs(5),
        ..ServerConfig::default()
    })
    .unwrap();
    let addr = server.local_addr().unwrap();
    std::thread::spawn(move || server.run());
    addr
}

fn client_config(addr: SocketAddr) -> ClientConfig {
    ClientConfig {
        server: addr.ip().to_string(),
        port: addr.port(),
        udp_port: 0,
        verbose: false,
        target_rate: 400_000_000,
        timeout: Duration::from_secs(10),
        ..ClientConfig::default()
    }
}

/// Deterministic pseudo-random content of the given length.
fn make_file(dir: &Path, name: &str, len: usize) -> PathBuf {
    let mut state: u64 = 0x1234_5678_9abc_def0 ^ len as u64;
    let data: Vec<u8> = (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect();
    let path = dir.join(name);
    std::fs::write(&path, data).unwrap();
    path
}

fn assert_same(a: &Path, b: &Path) {
    let (a, b) = (std::fs::read(a).unwrap(), std::fs::read(b).unwrap());
    assert_eq!(a.len(), b.len(), "length differs");
    assert!(a == b, "content differs");
}

#[test]
fn lossless_transfer_matches_source() {
    let dir = tempfile::tempdir().unwrap();
    let src = make_file(dir.path(), "src.bin", 3_000_000 + 517);
    let dst = dir.path().join("dst.bin");
    let addr = start_server(vec![], 0.0);
    let mut cfg = client_config(addr);
    let mut s = Session::connect(&cfg).unwrap();
    let report = s.get(&mut cfg, src.to_str().unwrap(), Some(&dst)).unwrap();
    assert_eq!(report.lost_blocks, 0);
    assert_same(&src, &dst);

    // The session stays usable for further transfers, with other block sizes.
    cfg.block_size = 8192;
    let dst2 = dir.path().join("dst2.bin");
    s.get(&mut cfg, src.to_str().unwrap(), Some(&dst2)).unwrap();
    assert_same(&src, &dst2);
}

#[test]
fn recovers_from_packet_loss() {
    let dir = tempfile::tempdir().unwrap();
    let src = make_file(dir.path(), "src.bin", 2_000_000 + 3);
    let dst = dir.path().join("dst.bin");
    let addr = start_server(vec![], 0.05);
    let mut cfg = client_config(addr);
    let mut s = Session::connect(&cfg).unwrap();
    let report = s.get(&mut cfg, src.to_str().unwrap(), Some(&dst)).unwrap();
    assert!(
        report.retransmitted_blocks > 0,
        "loss should force retransmissions"
    );
    assert_eq!(report.lost_blocks, 0);
    assert_same(&src, &dst);
}

#[test]
fn recovers_from_heavy_loss_via_restart() {
    // 30% loss over 20k blocks leaves far more than 2048 gaps outstanding,
    // which exercises the restart-from-first-gap path.
    let dir = tempfile::tempdir().unwrap();
    let src = make_file(dir.path(), "src.bin", 20_000 * 1024 - 100);
    let dst = dir.path().join("dst.bin");
    let addr = start_server(vec![], 0.30);
    let mut cfg = client_config(addr);
    cfg.error_rate = 90_000; // tolerate the loss, so the server runs at full rate
    let mut s = Session::connect(&cfg).unwrap();
    let report = s.get(&mut cfg, src.to_str().unwrap(), Some(&dst)).unwrap();
    assert!(report.restarts > 0, "expected at least one restart");
    assert_eq!(report.lost_blocks, 0);
    assert_same(&src, &dst);
}

#[test]
fn lossy_mode_completes_with_correct_size() {
    let dir = tempfile::tempdir().unwrap();
    let src = make_file(dir.path(), "src.bin", 1_000_000);
    let dst = dir.path().join("dst.bin");
    let addr = start_server(vec![], 0.05);
    let mut cfg = client_config(addr);
    cfg.lossless = false;
    cfg.losswindow_ms = 0;
    let mut s = Session::connect(&cfg).unwrap();
    let report = s.get(&mut cfg, src.to_str().unwrap(), Some(&dst)).unwrap();
    assert!(report.lost_blocks > 0);
    assert_eq!(std::fs::metadata(&dst).unwrap().len(), 1_000_000);
}

#[test]
fn empty_and_tiny_files() {
    let dir = tempfile::tempdir().unwrap();
    let addr = start_server(vec![], 0.0);
    let mut cfg = client_config(addr);
    let mut s = Session::connect(&cfg).unwrap();
    for len in [0, 1, 1024] {
        let src = make_file(dir.path(), &format!("src{len}"), len);
        let dst = dir.path().join(format!("dst{len}"));
        s.get(&mut cfg, src.to_str().unwrap(), Some(&dst)).unwrap();
        assert_same(&src, &dst);
    }
}

#[test]
fn missing_file_is_rejected_and_session_survives() {
    let dir = tempfile::tempdir().unwrap();
    let addr = start_server(vec![], 0.0);
    let mut cfg = client_config(addr);
    let mut s = Session::connect(&cfg).unwrap();
    let missing = dir.path().join("nope");
    let dst = dir.path().join("out");
    let err = s
        .get(&mut cfg, missing.to_str().unwrap(), Some(&dst))
        .unwrap_err();
    assert!(err.downcast_ref::<FileRejected>().is_some(), "{err:#}");
    assert!(!dst.exists(), "placeholder file should be removed");

    let src = make_file(dir.path(), "real", 10_000);
    s.get(&mut cfg, src.to_str().unwrap(), Some(&dst)).unwrap();
    assert_same(&src, &dst);
}

#[test]
fn wrong_passphrase_is_refused() {
    let addr = start_server(vec![], 0.0);
    let mut cfg = client_config(addr);
    cfg.passphrase = Some("not-kitten".into());
    let err = Session::connect(&cfg).err().expect("must fail");
    assert!(format!("{err:#}").contains("authentication"), "{err:#}");
}

#[test]
fn dir_and_get_all() {
    let dir = tempfile::tempdir().unwrap();
    let a = make_file(dir.path(), "a.bin", 50_000);
    let b = make_file(dir.path(), "b.bin", 70_001);
    let addr = start_server(vec![a.clone(), b.clone()], 0.0);
    let mut cfg = client_config(addr);
    let mut s = Session::connect(&cfg).unwrap();

    let list = s.list_files().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0], (a.to_str().unwrap().to_string(), 50_000));
    assert_eq!(list[1].1, 70_001);

    // Shared names are absolute, so `get *` stores them by bare name in the
    // working directory.
    let out = tempfile::tempdir().unwrap();
    std::env::set_current_dir(out.path()).unwrap();
    let reports = s.get_all(&mut cfg).unwrap();
    assert_eq!(reports.len(), 2);
    assert_same(&a, &out.path().join("a.bin"));
    assert_same(&b, &out.path().join("b.bin"));
}
