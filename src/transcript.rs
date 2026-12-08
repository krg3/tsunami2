//! Transcript files: a per-transfer statistics log in the original
//! `key = value` header + timestamped data-line format (`.tsus` for the
//! server, `.tsuc` for the client), written to the working directory.

use std::fs::File;
use std::io::Write;

use crate::util::{transcript_filename, unix_now_precise};

pub struct Transcript {
    file: File,
}

impl Transcript {
    /// Creates the transcript; failures are reported and yield `None`, as a
    /// transcript is never worth failing a transfer for.
    pub fn create(epoch: u64, ext: &str, header: &[(&str, String)]) -> Option<Self> {
        let name = transcript_filename(epoch, ext);
        let file = match File::create(&name) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("Warning: could not create transcript file {name}: {e}");
                return None;
            }
        };
        let mut t = Transcript { file };
        let mut text = String::new();
        for (k, v) in header {
            text.push_str(&format!("{k} = {v}\n"));
        }
        text.push('\n');
        t.write(&text);
        Some(t)
    }

    pub fn write(&mut self, text: &str) {
        let _ = self.file.write_all(text.as_bytes());
    }

    pub fn start(&mut self) {
        let t = unix_now_precise();
        self.write(&format!("START {}.{:06}\n", t.as_secs(), t.subsec_micros()));
    }

    pub fn stop(&mut self) {
        let t = unix_now_precise();
        self.write(&format!(
            "STOP {}.{:06}\n\n",
            t.as_secs(),
            t.subsec_micros()
        ));
    }

    pub fn summary(&mut self, items: &[(&str, f64)]) {
        let mut text = String::new();
        for (k, v) in items {
            text.push_str(&format!("{k} = {v:.2}\n"));
        }
        self.write(&text);
    }
}
