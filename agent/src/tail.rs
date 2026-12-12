//! Follow log files like `tail -F`: only complete new lines, survives rotation and truncation.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Default)]
pub struct FileState {
    pub inode: u64,
    pub offset: u64,
    /// SHA-256 prefix of the first bytes already read (up to `HEAD_BYTES`). If the start of the
    /// file changes, it was truncated and rewritten (copytruncate) even if it grew past `offset`.
    #[serde(default)]
    pub head: u64,
}

const HEAD_BYTES: u64 = 256;

fn head_fingerprint(file: &mut File, upto: u64) -> std::io::Result<u64> {
    use sha2::{Digest, Sha256};
    let n = upto.min(HEAD_BYTES);
    if n == 0 {
        return Ok(0);
    }
    let mut buf = Vec::with_capacity(n as usize);
    file.seek(SeekFrom::Start(0))?;
    (&mut *file).take(n).read_to_end(&mut buf)?;
    let digest = Sha256::digest(&buf);
    Ok(u64::from_be_bytes(digest[..8].try_into().unwrap()))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub text: String,
    /// Byte offset of the line in the file (makes repeated identical lines distinct).
    pub offset: u64,
    pub inode: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Tailer {
    pub files: BTreeMap<String, FileState>,
    /// Read files from the beginning the first time they are seen (default: from the end, so
    /// installing the agent does not resend old history).
    #[serde(skip)]
    pub from_start: bool,
}

#[cfg(unix)]
fn inode(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
fn inode(_meta: &fs::Metadata) -> u64 {
    0
}

const MAX_LINE: usize = 32 * 1024;

impl Tailer {
    /// Return the complete lines added since the last call (at most `max_bytes` are read).
    pub fn poll(&mut self, path: &str, max_bytes: usize) -> std::io::Result<Vec<Line>> {
        let meta = match fs::metadata(path) {
            Ok(m) if m.is_file() => m,
            Ok(_) => return Ok(vec![]),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e),
        };
        let ino = inode(&meta);
        let len = meta.len();
        let from_start = self.from_start;
        let mut file = File::open(path)?;
        let mut state = match self.files.get(path) {
            Some(s) => *s,
            None => {
                let offset = if from_start { 0 } else { len };
                let head = head_fingerprint(&mut file, offset)?;
                FileState {
                    inode: ino,
                    offset,
                    head,
                }
            }
        };
        let rewritten = state.offset > 0
            && state.head != 0
            && len >= state.offset
            && head_fingerprint(&mut file, state.offset)? != state.head;
        if state.inode != ino || len < state.offset || rewritten {
            // Rotated (new file) or truncated: start at the beginning of the current file.
            state = FileState {
                inode: ino,
                offset: 0,
                head: 0,
            };
        }
        if len == state.offset {
            self.files.insert(path.to_string(), state);
            return Ok(vec![]);
        }
        file.seek(SeekFrom::Start(state.offset))?;
        let mut buf = Vec::with_capacity(max_bytes.min((len - state.offset) as usize));
        (&mut file).take(max_bytes as u64).read_to_end(&mut buf)?;

        let mut lines = Vec::new();
        let mut start = 0usize;
        for (i, b) in buf.iter().enumerate() {
            if *b == b'\n' {
                push_line(&mut lines, &buf[start..i], state.offset + start as u64, ino);
                start = i + 1;
            }
        }
        // An unterminated tail is kept for the next poll, unless it is longer than any sane line.
        if start == 0 && buf.len() >= MAX_LINE.min(max_bytes) {
            push_line(&mut lines, &buf, state.offset, ino);
            start = buf.len();
        }
        let before = state.offset;
        state.offset += start as u64;
        if before < HEAD_BYTES && state.offset > before {
            state.head = head_fingerprint(&mut file, state.offset)?;
        }
        self.files.insert(path.to_string(), state);
        Ok(lines)
    }

    /// Forget files no longer in the policy.
    pub fn retain(&mut self, paths: &[String]) {
        self.files.retain(|p, _| paths.iter().any(|q| q == p));
    }
}

fn push_line(lines: &mut Vec<Line>, raw: &[u8], offset: u64, inode: u64) {
    let text = String::from_utf8_lossy(raw);
    let text = text.trim_end_matches('\r');
    if text.trim().is_empty() {
        return;
    }
    let text: String = text.chars().take(MAX_LINE).collect();
    lines.push(Line {
        text,
        offset,
        inode,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn append(path: &std::path::Path, text: &str) {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    fn texts(lines: Vec<Line>) -> Vec<String> {
        lines.into_iter().map(|l| l.text).collect()
    }

    #[test]
    fn starts_at_end_then_follows_new_complete_lines() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("auth.log");
        append(&p, "old line\n");
        let path = p.to_str().unwrap();
        let mut t = Tailer::default();
        assert!(t.poll(path, 65536).unwrap().is_empty());
        append(&p, "one\ntwo\npart");
        assert_eq!(texts(t.poll(path, 65536).unwrap()), vec!["one", "two"]);
        append(&p, "ial\r\n");
        assert_eq!(texts(t.poll(path, 65536).unwrap()), vec!["partial"]);
        assert!(t.poll(path, 65536).unwrap().is_empty());
    }

    #[test]
    fn from_start_reads_history_once() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.log");
        append(&p, "a\n\nb\n");
        let mut t = Tailer {
            from_start: true,
            ..Default::default()
        };
        let lines = t.poll(p.to_str().unwrap(), 65536).unwrap();
        assert_eq!(
            lines.iter().map(|l| l.offset).collect::<Vec<_>>(),
            vec![0, 3]
        );
        assert!(t.poll(p.to_str().unwrap(), 65536).unwrap().is_empty());
    }

    #[test]
    fn handles_truncation_and_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("syslog");
        let path = p.to_str().unwrap();
        append(&p, "first\n");
        let mut t = Tailer {
            from_start: true,
            ..Default::default()
        };
        assert_eq!(texts(t.poll(path, 65536).unwrap()), vec!["first"]);
        fs::write(&p, "").unwrap(); // truncated (copytruncate)
        append(&p, "after truncate\n");
        assert_eq!(texts(t.poll(path, 65536).unwrap()), vec!["after truncate"]);
        fs::rename(&p, dir.path().join("syslog.1")).unwrap(); // rotated
        append(&p, "new file line\n");
        assert_eq!(texts(t.poll(path, 65536).unwrap()), vec!["new file line"]);
    }

    #[test]
    fn missing_files_are_not_errors_and_reads_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let mut t = Tailer {
            from_start: true,
            ..Default::default()
        };
        assert!(
            t.poll(dir.path().join("none").to_str().unwrap(), 10)
                .unwrap()
                .is_empty()
        );
        let p = dir.path().join("big.log");
        append(&p, "aaaa\nbbbb\ncccc\n");
        let path = p.to_str().unwrap();
        assert_eq!(texts(t.poll(path, 10).unwrap()), vec!["aaaa", "bbbb"]);
        assert_eq!(texts(t.poll(path, 10).unwrap()), vec!["cccc"]);
    }
}
