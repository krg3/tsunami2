//! Small helpers shared by client and server.

use std::io::{self, Read};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Reads one line terminated by `\n` or `\0` (terminator not returned), reading
/// at most `max` bytes. Returns `Ok(None)` on a clean EOF before any byte.
pub fn read_line<R: Read>(r: &mut R, max: usize) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match r.read(&mut byte) {
            Ok(0) if line.is_empty() => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => {
                if byte[0] == b'\n' || byte[0] == 0 {
                    return Ok(Some(line));
                }
                line.push(byte[0]);
                if line.len() >= max {
                    return Ok(Some(line));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Below this, waiting is done by spinning; OS sleeps are not precise enough.
const SPIN_THRESHOLD: Duration = Duration::from_micros(1500);

/// Waits until `deadline` with microsecond precision: sleeps for the bulk of
/// the time, then busy-waits the remainder (like the original
/// `usleep_that_works`).
pub fn sleep_until(deadline: Instant) {
    let now = Instant::now();
    if deadline <= now {
        return;
    }
    let remaining = deadline - now;
    if remaining > SPIN_THRESHOLD {
        std::thread::sleep(remaining - SPIN_THRESHOLD + Duration::from_micros(500));
    }
    while Instant::now() < deadline {
        std::hint::spin_loop();
    }
}

/// The OS-wide UDP receive error counter (`InErrors` in /proc/net/snmp),
/// used to report packets the kernel dropped. Returns 0 where unavailable.
pub fn udp_in_errors() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/net/snmp") else {
        return 0;
    };
    let mut lines = text.lines().filter(|l| l.starts_with("Udp:"));
    let (Some(header), Some(values)) = (lines.next(), lines.next()) else {
        return 0;
    };
    header
        .split_whitespace()
        .position(|h| h == "InErrors")
        .and_then(|i| values.split_whitespace().nth(i))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn unix_now_precise() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// Transcript file name `YYYY-MM-DD-HH-MM-SS.<ext>` for the given Unix time (UTC).
pub fn transcript_filename(epoch: u64, ext: &str) -> String {
    let days = (epoch / 86_400) as i64;
    let secs = epoch % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}-{:02}-{:02}-{:02}.{ext}",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

/// Days since 1970-01-01 to (year, month, day); Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

/// Splits elapsed time into (hours, minutes, seconds, milliseconds).
pub fn hms(d: Duration) -> (u64, u64, u64, u32) {
    let s = d.as_secs();
    (s / 3600, (s / 60) % 60, s % 60, d.subsec_millis())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_reading() {
        let mut r: &[u8] = b"abc\ndef\0ghi";
        assert_eq!(read_line(&mut r, 100).unwrap().unwrap(), b"abc");
        assert_eq!(read_line(&mut r, 100).unwrap().unwrap(), b"def");
        assert!(read_line(&mut r, 100).is_err());
        let mut empty: &[u8] = b"";
        assert!(read_line(&mut empty, 100).unwrap().is_none());
    }

    #[test]
    fn transcript_names() {
        assert_eq!(transcript_filename(0, "tsus"), "1970-01-01-00-00-00.tsus");
        assert_eq!(
            transcript_filename(1_700_000_000, "tsuc"),
            "2023-11-14-22-13-20.tsuc"
        );
    }
}
