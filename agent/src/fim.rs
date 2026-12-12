//! File integrity monitoring: hash watched files and report what changed between scans.
//!
//! The first scan of a root only records a baseline (no events). Later scans report files that
//! were created, modified (content hash changed), deleted, or whose permissions/owner changed.
//! Symbolic links are not followed, so a link cannot pull files from outside the watched roots.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

/// Files larger than this are tracked by size/mtime only (no hash).
pub const MAX_HASH_BYTES: u64 = 50 * 1024 * 1024;
/// Upper bound on files tracked per scan, so a mistaken root like "/" cannot exhaust memory.
pub const MAX_FILES: usize = 20_000;
const MAX_DEPTH: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileRecord {
    pub size: u64,
    pub mtime: i64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub path: String,
    pub change: &'static str,
    pub record: Option<FileRecord>,
    pub previous_sha256: Option<String>,
}

impl Change {
    pub fn to_fields(&self) -> Value {
        let mut f = json!({"kind": "fim", "path": self.path, "change": self.change});
        if let Some(r) = &self.record {
            f["size"] = json!(r.size);
            f["mode"] = json!(format!("{:o}", r.mode & 0o7777));
            f["uid"] = json!(r.uid.to_string());
            f["gid"] = json!(r.gid.to_string());
            f["mtime"] = json!(crate::timefmt::rfc3339(r.mtime, None));
            if let Some(h) = &r.sha256 {
                f["sha256"] = json!(h);
            }
        }
        if let Some(h) = &self.previous_sha256 {
            f["previous_sha256"] = json!(h);
        }
        f
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Fim {
    /// Root -> (path -> record).
    pub roots: BTreeMap<String, BTreeMap<String, FileRecord>>,
}

#[cfg(unix)]
fn owner(meta: &fs::Metadata) -> (u32, u32, u32) {
    use std::os::unix::fs::MetadataExt;
    (meta.mode(), meta.uid(), meta.gid())
}

#[cfg(not(unix))]
fn owner(meta: &fs::Metadata) -> (u32, u32, u32) {
    (
        if meta.permissions().readonly() {
            0o444
        } else {
            0o644
        },
        0,
        0,
    )
}

fn mtime(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Collect regular files under `root` (or `root` itself), without following symlinks.
fn walk(root: &Path, out: &mut Vec<(String, fs::Metadata)>, budget: &mut usize) {
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((path, depth)) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_file() {
            if *budget == 0 {
                return;
            }
            *budget -= 1;
            out.push((path.to_string_lossy().into_owned(), meta));
        } else if meta.is_dir()
            && depth < MAX_DEPTH
            && let Ok(entries) = fs::read_dir(&path)
        {
            let mut children: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            children.sort();
            for child in children.into_iter().rev() {
                stack.push((child, depth + 1));
            }
        }
    }
}

impl Fim {
    /// Scan the given roots and return changes since the previous scan.
    pub fn scan(&mut self, roots: &[String]) -> Vec<Change> {
        let wanted: BTreeSet<&String> = roots.iter().collect();
        self.roots.retain(|r, _| wanted.contains(r));
        let mut changes = Vec::new();
        let mut budget = MAX_FILES;
        for root in roots {
            let mut found = Vec::new();
            walk(Path::new(root), &mut found, &mut budget);
            let baseline = !self.roots.contains_key(root);
            let previous = self.roots.remove(root).unwrap_or_default();
            let mut current = BTreeMap::new();
            for (path, meta) in found {
                let (mode, uid, gid) = owner(&meta);
                let size = meta.len();
                let mt = mtime(&meta);
                let old = previous.get(&path);
                // Reuse the old hash when size and mtime are unchanged (cheap rescans).
                let sha = match old {
                    Some(o) if o.size == size && o.mtime == mt => o.sha256.clone(),
                    _ if size <= MAX_HASH_BYTES => sha256_file(Path::new(&path)).ok(),
                    _ => None,
                };
                let record = FileRecord {
                    size,
                    mtime: mt,
                    mode,
                    uid,
                    gid,
                    sha256: sha,
                };
                if !baseline {
                    let change = match old {
                        None => Some("created"),
                        Some(o)
                            if o.sha256 != record.sha256
                                || (record.sha256.is_none() && o.size != size) =>
                        {
                            Some("modified")
                        }
                        Some(o) if o.mode != mode || o.uid != uid || o.gid != gid => {
                            Some("metadata")
                        }
                        _ => None,
                    };
                    if let Some(change) = change {
                        changes.push(Change {
                            path: path.clone(),
                            change,
                            record: Some(record.clone()),
                            previous_sha256: old.and_then(|o| o.sha256.clone()),
                        });
                    }
                }
                current.insert(path, record);
            }
            if !baseline && budget > 0 {
                // Only report deletions when the walk finished (not cut short by the budget).
                for (path, old) in &previous {
                    if !current.contains_key(path) {
                        changes.push(Change {
                            path: path.clone(),
                            change: "deleted",
                            record: None,
                            previous_sha256: old.sha256.clone(),
                        });
                    }
                }
            }
            self.roots.insert(root.clone(), current);
        }
        changes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_then_created_modified_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_string_lossy().into_owned();
        let a = dir.path().join("a.conf");
        fs::write(&a, "one").unwrap();
        let mut fim = Fim::default();
        assert!(
            fim.scan(std::slice::from_ref(&root)).is_empty(),
            "first scan is a baseline"
        );

        fs::write(&a, "two, longer").unwrap();
        let b = dir.path().join("b.conf");
        fs::write(&b, "new").unwrap();
        let mut changes = fim.scan(std::slice::from_ref(&root));
        changes.sort_by(|x, y| x.path.cmp(&y.path));
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].change, "modified");
        assert_eq!(
            changes[0].previous_sha256.as_deref(),
            Some(sha256_hex("one").as_str())
        );
        assert_eq!(changes[1].change, "created");
        let fields = changes[1].to_fields();
        assert_eq!(fields["kind"], "fim");
        assert_eq!(fields["sha256"], sha256_hex("new"));

        fs::remove_file(&b).unwrap();
        let changes = fim.scan(std::slice::from_ref(&root));
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].change, "deleted");
        assert!(fim.scan(std::slice::from_ref(&root)).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn permission_change_is_metadata_and_symlinks_are_not_followed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), "x").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        let f = dir.path().join("f");
        fs::write(&f, "x").unwrap();
        let root = dir.path().to_string_lossy().into_owned();
        let mut fim = Fim::default();
        fim.scan(std::slice::from_ref(&root));
        assert_eq!(
            fim.roots[&root].len(),
            1,
            "the symlinked directory is not walked"
        );
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        let changes = fim.scan(std::slice::from_ref(&root));
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].change, "metadata");
        assert_eq!(changes[0].to_fields()["mode"], "600");
    }

    #[test]
    fn removed_roots_are_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_string_lossy().into_owned();
        let mut fim = Fim::default();
        fim.scan(std::slice::from_ref(&root));
        fim.scan(&[]);
        assert!(fim.roots.is_empty());
    }

    fn sha256_hex(s: &str) -> String {
        hex::encode(Sha256::digest(s.as_bytes()))
    }
}
