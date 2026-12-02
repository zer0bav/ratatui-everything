//! Loading input: files (memory-mapped), directories and stdin (complete or streaming).

use std::fs::File;
use std::io::Read;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// Raw bytes of an input, either memory-mapped or owned.
pub enum Blob {
    Map(memmap2::Mmap),
    Owned(Vec<u8>),
}

impl Deref for Blob {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Blob::Map(m) => m,
            Blob::Owned(v) => v,
        }
    }
}

pub type Bytes = Arc<Blob>;

pub fn owned(v: Vec<u8>) -> Bytes {
    Arc::new(Blob::Owned(v))
}

/// What the user asked to open.
#[derive(Clone, Debug)]
pub enum Target {
    Path(PathBuf),
    Stdin,
}

impl Target {
    pub fn parse(s: &str) -> Target {
        if s == "-" {
            Target::Stdin
        } else {
            Target::Path(PathBuf::from(s))
        }
    }
}

/// Read a regular file. Uses mmap when possible, falls back to reading
/// (needed for /proc files, fifos and empty files).
pub fn read_file(path: &Path) -> Result<Bytes> {
    let mut f = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let meta = f.metadata()?;
    if meta.is_file() && meta.len() > 0 {
        // SAFETY: the file may change under us; we only ever read it as plain bytes.
        if let Ok(m) = unsafe { memmap2::Mmap::map(&f) } {
            return Ok(Arc::new(Blob::Map(m)));
        }
    }
    let mut v = Vec::new();
    f.read_to_end(&mut v)
        .with_context(|| format!("cannot read {}", path.display()))?;
    Ok(owned(v))
}

/// Stdin either ended quickly (a complete document such as `curl ... | rte`)
/// or keeps flowing (`tail -f ... | rte`).
pub enum StdinData {
    Complete(Vec<u8>),
    Streaming {
        prefix: Vec<u8>,
        rx: Receiver<Vec<u8>>,
    },
}

/// Read stdin on a background thread. With `wait = None` it blocks until EOF;
/// otherwise it returns a streaming handle if EOF has not arrived in time.
pub fn read_stdin(wait: Option<Duration>) -> StdinData {
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut data = Vec::new();
    let deadline = wait.map(|w| Instant::now() + w);
    loop {
        let res = match deadline {
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Some(d) => rx.recv_timeout(d.saturating_duration_since(Instant::now())),
        };
        match res {
            Ok(chunk) => data.extend_from_slice(&chunk),
            Err(RecvTimeoutError::Disconnected) => return StdinData::Complete(data),
            Err(RecvTimeoutError::Timeout) => return StdinData::Streaming { prefix: data, rx },
        }
    }
}
